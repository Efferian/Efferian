use std::collections::BTreeMap;

use serde_json::{Map, Value};

use super::{ManagedAccount, ToolDefinition, ToolKind, ToolSpec};
use crate::validation_error::{ToolValidationError, at};
use crate::{
    AccountSecretPayload, ArgBinding, EgressPolicy, EnvBinding, ExecuteReqPayload, ExecutionId,
    IoMode, MAX_RESOLVED_ACTION_BYTES, ProcessInput, RequestKey, ResolvedAction, SecretString,
    ValidationError,
    binding::{copy_text, resolve_json},
    digest::SortedObject,
    validate::*,
    validate_egress_url, validate_egress_url_syntax,
};

/// Remaining resolved-action budget and HTTP URL captured by
/// [`ToolDefinition::check_example`] so the Hub can apply account and egress
/// checks without re-running field substitution.
#[derive(Debug)]
pub struct CheckedExample {
    kind: ToolKind,
    remaining: usize,
    http_url: Option<String>,
}

/// Type-state proof that [`ToolDefinition::validate_managed_policy`] succeeded
/// on a [`CheckedExample`] before account and action-budget checks run.
#[derive(Debug)]
pub struct PolicyCheckedExample {
    kind: ToolKind,
    has_account: bool,
    remaining: usize,
}

/// An action can be fully checked during planning, before execution IDs exist.
struct ResolvedTool {
    action: ResolvedAction,
    env_secrets: BTreeMap<String, SecretString>,
    http_auth_headers: Vec<(String, SecretString)>,
    ssh_key_pem: Option<SecretString>,
    remaining: usize,
}

impl ToolDefinition {
    /// After source and schema validation, check the concrete substitutions and
    /// return the remaining action budget and resolved HTTP URL.
    pub fn check_example(
        &self,
        arguments: &Map<String, Value>,
    ) -> Result<CheckedExample, ToolValidationError> {
        let resolved = self.resolve_fields(arguments, None)?;
        let http_url = match resolved.action {
            ResolvedAction::Http { url, .. } => Some(url),
            _ => None,
        };
        Ok(CheckedExample {
            kind: self.kind(),
            remaining: resolved.remaining,
            http_url,
        })
    }

    /// After source and schema validation, check the concrete substitutions.
    /// No Node access, installation policy or account material is needed here.
    pub fn validate_example(
        &self,
        arguments: &Map<String, Value>,
    ) -> Result<(), ToolValidationError> {
        self.check_example(arguments).map(drop)
    }

    /// Check runtime and HTTP egress policy on a source- and example-checked
    /// managed definition, returning a [`PolicyCheckedExample`] token for
    /// [`ToolDefinition::validate_managed_example_after_source`].
    pub fn validate_managed_policy(
        &self,
        checked: CheckedExample,
        max_runtime_ms: u64,
        policy: &EgressPolicy,
    ) -> Result<PolicyCheckedExample, ToolValidationError> {
        if matches!(self.spec, ToolSpec::UpstreamRef { .. }) || checked.kind != self.kind() {
            return Err(ToolValidationError::new(
                "/spec/kind",
                ValidationError::InvalidField("managed tool kind"),
            ));
        }
        if self.spec.runtime_ms() > max_runtime_ms {
            return Err(ToolValidationError::new(
                "/spec/runtime_ms",
                ValidationError::RuntimeLimit,
            ));
        }
        let has_account = self.spec.account_id().is_some();
        if matches!(self.spec, ToolSpec::Http { .. }) {
            let url = checked.http_url.as_deref().ok_or_else(|| {
                ToolValidationError::new(
                    "/spec/base_url",
                    ValidationError::InvalidField("HTTP URL"),
                )
            })?;
            validate_egress_url(url, policy, http_egress_mode(has_account))
                .map_err(ValidationError::from)
                .map_err(at("/spec/base_url"))?;
        }
        Ok(PolicyCheckedExample {
            kind: checked.kind,
            has_account,
            remaining: checked.remaining,
        })
    }

    /// Apply selector, account-binding, auth-header collision and action-budget
    /// checks after `validate_source`, [`ToolDefinition::check_example`] and
    /// [`ToolDefinition::validate_managed_policy`] have already run.
    pub fn validate_managed_example_after_source(
        &self,
        checked: PolicyCheckedExample,
        account: Option<ManagedAccount<'_>>,
    ) -> Result<(), ToolValidationError> {
        if checked.kind != self.kind() {
            return Err(ToolValidationError::new(
                "/spec/kind",
                ValidationError::InvalidField("managed tool kind"),
            ));
        }
        if checked.has_account != self.spec.account_id().is_some() {
            return Err(ToolValidationError::new(
                "/spec/account_id",
                ValidationError::InvalidAccount,
            ));
        }
        let selector = self.spec.target_selector().ok_or_else(|| {
            ToolValidationError::new(
                "/spec/kind",
                ValidationError::InvalidField("managed tool kind"),
            )
        })?;
        selector.validate().map_err(at("/spec/target_selector"))?;
        let payload = self.validate_managed_account(account)?;
        let mut remaining = checked.remaining;
        match &self.spec {
            ToolSpec::Command { env, .. } | ToolSpec::Script { env, .. } => {
                for (name, binding) in env {
                    if let EnvBinding::Secret { key } = binding {
                        let item = |error| {
                            ToolValidationError::new("", error)
                                .under(name)
                                .under("env")
                                .under("spec")
                        };
                        let Some(AccountSecretPayload::SecretKv { entries }) = payload else {
                            return Err(item(ValidationError::MissingSecret));
                        };
                        let value = entries
                            .get(key)
                            .ok_or_else(|| item(ValidationError::MissingSecret))?;
                        spend_action_bytes(&mut remaining, value.len()).map_err(item)?;
                    }
                }
            }
            ToolSpec::Http { headers, .. } => {
                if let Some(AccountSecretPayload::HttpAuth { auth }) = payload {
                    validate_http_headers_no_auth_collision(headers, Some(auth.header_name()))
                        .map_err(at("/spec/headers"))?;
                    auth.resolve_header(&mut remaining)
                        .map_err(at("/spec/account_id"))?;
                }
            }
            ToolSpec::Ssh { .. } => {
                if let Some(AccountSecretPayload::SshKey { private_key_pem }) = payload {
                    spend_action_bytes(&mut remaining, private_key_pem.len())
                        .map_err(at("/spec/account_id"))?;
                }
            }
            ToolSpec::UpstreamRef { .. } => {
                return Err(ToolValidationError::new(
                    "/spec/kind",
                    ValidationError::InvalidField("managed tool kind"),
                ));
            }
        }
        Ok(())
    }

    /// Resolve a managed definition against user arguments and the authorized account.
    pub fn resolve_managed(
        &self,
        execution_id: ExecutionId,
        request_key: RequestKey,
        arguments: &Map<String, Value>,
        account: Option<ManagedAccount<'_>>,
        max_runtime_ms: u64,
        policy: &EgressPolicy,
    ) -> Result<ExecuteReqPayload, ValidationError> {
        self.resolve_managed_inner(
            execution_id,
            request_key,
            arguments,
            account,
            max_runtime_ms,
            policy,
            true,
        )
    }

    /// Resolve a managed definition whose source invariants have already been
    /// verified by [`ToolDefinition::validate`].
    pub fn resolve_managed_validated(
        &self,
        execution_id: ExecutionId,
        request_key: RequestKey,
        arguments: &Map<String, Value>,
        account: Option<ManagedAccount<'_>>,
        max_runtime_ms: u64,
        policy: &EgressPolicy,
    ) -> Result<ExecuteReqPayload, ValidationError> {
        self.resolve_managed_inner(
            execution_id,
            request_key,
            arguments,
            account,
            max_runtime_ms,
            policy,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_managed_inner(
        &self,
        execution_id: ExecutionId,
        request_key: RequestKey,
        arguments: &Map<String, Value>,
        account: Option<ManagedAccount<'_>>,
        max_runtime_ms: u64,
        policy: &EgressPolicy,
        check_source: bool,
    ) -> Result<ExecuteReqPayload, ValidationError> {
        let resolved = self
            .resolve_bound(arguments, account, max_runtime_ms, policy, check_source)
            .map_err(|issue| issue.error)?;
        Ok(ExecuteReqPayload {
            execution_id,
            request_key,
            action: resolved.action,
            env_secrets: resolved.env_secrets,
            http_auth_headers: resolved.http_auth_headers,
            ssh_key_pem: resolved.ssh_key_pem,
            runtime_ms: self.spec.runtime_ms(),
            max_output_bytes: self
                .spec
                .max_output_bytes()
                .ok_or(ValidationError::InvalidField("managed tool kind"))?,
        })
    }

    fn validate_managed_account<'a>(
        &self,
        account: Option<ManagedAccount<'a>>,
    ) -> Result<Option<&'a AccountSecretPayload>, ToolValidationError> {
        match (self.spec.account_id(), account) {
            (None, None) => Ok(None),
            (Some(id), Some(account))
                if account.account_id == id
                    && account.upstream_id.is_none()
                    && self.spec.expected_account_kind() == Some(account.payload.kind()) =>
            {
                account.payload.validate().map_err(at("/spec/account_id"))?;
                Ok(Some(account.payload))
            }
            _ => Err(ToolValidationError::new(
                "/spec/account_id",
                ValidationError::InvalidAccount,
            )),
        }
    }

    fn resolve_bound(
        &self,
        arguments: &Map<String, Value>,
        account: Option<ManagedAccount<'_>>,
        max_runtime_ms: u64,
        policy: &EgressPolicy,
        check_source: bool,
    ) -> Result<ResolvedTool, ToolValidationError> {
        let expected = self.spec.account_id();
        if check_source {
            self.validate_source(expected.is_some())?;
        }
        if self.spec.runtime_ms() > max_runtime_ms {
            return Err(ToolValidationError::new(
                "/spec/runtime_ms",
                ValidationError::RuntimeLimit,
            ));
        }
        let payload = self.validate_managed_account(account)?;
        let resolved = self.resolve_fields(arguments, payload)?;
        if let ResolvedAction::Http { url, .. } = &resolved.action {
            validate_egress_url(url, policy, http_egress_mode(payload.is_some()))
                .map_err(ValidationError::from)
                .map_err(at("/spec/base_url"))?;
        }
        Ok(resolved)
    }

    // Only the offline example check may omit a referenced account. The Hub
    // verifies its identity and payload in resolve_bound before reaching here.
    fn resolve_fields(
        &self,
        arguments: &Map<String, Value>,
        payload: Option<&AccountSecretPayload>,
    ) -> Result<ResolvedTool, ToolValidationError> {
        let mut values = Substitutions {
            arguments,
            remaining: MAX_RESOLVED_ACTION_BYTES,
        };
        let mut env_secrets = BTreeMap::new();
        let mut http_auth_headers = Vec::new();
        let mut ssh_key_pem = None;

        let action = match &self.spec {
            ToolSpec::Command {
                program,
                args,
                io,
                cwd,
                env,
                ..
            } => ResolvedAction::Command {
                program: values.copy(program, "/spec/program")?,
                io: values.process_input(*io, args)?,
                cwd: values.copy(cwd, "/spec/cwd")?,
                env: values.env(env, payload, &mut env_secrets)?,
            },
            ToolSpec::Script {
                interpreter,
                code,
                args,
                io,
                cwd,
                env,
                ..
            } => ResolvedAction::Script {
                interpreter: values.copy(interpreter, "/spec/interpreter")?,
                code: values.copy(code, "/spec/code")?,
                io: values.process_input(*io, args)?,
                cwd: values.copy(cwd, "/spec/cwd")?,
                env: values.env(env, payload, &mut env_secrets)?,
            },
            ToolSpec::Http {
                method,
                base_url,
                path_segments,
                query,
                headers,
                body,
                ..
            } => {
                if let Some(AccountSecretPayload::HttpAuth { auth }) = payload {
                    validate_http_headers_no_auth_collision(headers, Some(auth.header_name()))
                        .map_err(at("/spec/headers"))?;
                    http_auth_headers.push(
                        auth.resolve_header(&mut values.remaining)
                            .map_err(at("/spec/account_id"))?,
                    );
                }

                // Bound expansion of repeated references before URL encoding.
                // Charge the final URL, including separators and escaping, once.
                let base = validate_egress_url_syntax(base_url)
                    .map_err(ValidationError::from)
                    .map_err(at("/spec/base_url"))?;
                let mut url_values = Substitutions {
                    arguments,
                    remaining: values.remaining,
                };
                let parts = url_values.args(
                    path_segments,
                    "/spec/path_segments",
                    validate_http_path_segment,
                )?;
                let query = url_values.map(query, "query", |_| Ok(()))?;
                let url = resolve_http_url(&base, &parts, &query).map_err(at("/spec/base_url"))?;
                spend_action_bytes(&mut values.remaining, url.as_str().len())
                    .map_err(at("/spec/base_url"))?;

                ResolvedAction::Http {
                    method: *method,
                    url: url.into(),
                    headers: values.map(headers, "headers", validate_http_header_value)?,
                    body: body
                        .as_ref()
                        .map(|body| body.resolve(arguments, &mut values.remaining))
                        .transpose()
                        .map_err(at("/spec/body"))?,
                }
            }
            ToolSpec::Ssh {
                host,
                port,
                user,
                command,
                args,
                known_hosts_file,
                identity_file,
                ..
            } => {
                if let Some(AccountSecretPayload::SshKey { private_key_pem }) = payload {
                    spend_action_bytes(&mut values.remaining, private_key_pem.len())
                        .map_err(at("/spec/account_id"))?;
                    ssh_key_pem = Some(private_key_pem.clone());
                }
                ResolvedAction::Ssh {
                    host: values.copy(host, "/spec/host")?,
                    port: *port,
                    user: values.copy(user, "/spec/user")?,
                    command: values.copy(command, "/spec/command")?,
                    args: values.args(args, "/spec/args", |text| {
                        validate_ssh_command_token(text, true)
                    })?,
                    known_hosts_file: values.copy(known_hosts_file, "/spec/known_hosts_file")?,
                    identity_file: identity_file
                        .as_deref()
                        .map(|path| values.copy(path, "/spec/identity_file"))
                        .transpose()?,
                }
            }
            ToolSpec::UpstreamRef { .. } => {
                return Err(ToolValidationError::new(
                    "/spec/kind",
                    ValidationError::InvalidField("managed tool kind"),
                ));
            }
        };
        Ok(ResolvedTool {
            action,
            env_secrets,
            http_auth_headers,
            ssh_key_pem,
            remaining: values.remaining,
        })
    }
}

/// All literal, argument and credential bytes spend the same action budget.
struct Substitutions<'a> {
    arguments: &'a Map<String, Value>,
    remaining: usize,
}

impl Substitutions<'_> {
    fn copy(&mut self, text: &str, path: &'static str) -> Result<String, ToolValidationError> {
        copy_text(text, &mut self.remaining).map_err(at(path))
    }

    fn text(
        &mut self,
        binding: &ArgBinding,
        validate: impl FnOnce(&str) -> Result<(), ValidationError>,
    ) -> Result<String, ValidationError> {
        let text = binding.resolve_text(self.arguments, &mut self.remaining)?;
        validate(&text)?;
        Ok(text)
    }

    fn args(
        &mut self,
        bindings: &[ArgBinding],
        path: &str,
        validate: impl Fn(&str) -> Result<(), ValidationError>,
    ) -> Result<Vec<String>, ToolValidationError> {
        bindings
            .iter()
            .enumerate()
            .map(|(index, binding)| {
                self.text(binding, &validate)
                    .map_err(|error| ToolValidationError::new(format!("{path}/{index}"), error))
            })
            .collect()
    }

    fn process_input(
        &mut self,
        io: IoMode,
        args: &[ArgBinding],
    ) -> Result<ProcessInput, ToolValidationError> {
        Ok(match io {
            IoMode::Text => ProcessInput::Text {
                args: self.args(args, "/spec/args", validate_process_arg)?,
            },
            IoMode::Json => ProcessInput::Json {
                stdin_json: SecretString::new(
                    resolve_json(&SortedObject(self.arguments), &mut self.remaining)
                        .map_err(at("/spec/io"))?,
                ),
            },
        })
    }

    fn map(
        &mut self,
        bindings: &BTreeMap<String, ArgBinding>,
        section: &str,
        validate: impl Fn(&str) -> Result<(), ValidationError>,
    ) -> Result<BTreeMap<String, String>, ToolValidationError> {
        bindings
            .iter()
            .map(|(name, binding)| {
                let item = |error| {
                    ToolValidationError::new("", error)
                        .under(name)
                        .under(section)
                        .under("spec")
                };
                let name = copy_text(name, &mut self.remaining).map_err(item)?;
                Ok((name, self.text(binding, &validate).map_err(item)?))
            })
            .collect()
    }

    fn env(
        &mut self,
        env: &BTreeMap<String, EnvBinding>,
        payload: Option<&AccountSecretPayload>,
        secrets: &mut BTreeMap<String, SecretString>,
    ) -> Result<BTreeMap<String, String>, ToolValidationError> {
        let mut literals = BTreeMap::new();
        for (name, binding) in env {
            let item = |error| {
                ToolValidationError::new("", error)
                    .under(name)
                    .under("env")
                    .under("spec")
            };
            let name = copy_text(name, &mut self.remaining).map_err(item)?;
            match binding {
                EnvBinding::Literal { value } => {
                    literals.insert(name, copy_text(value, &mut self.remaining).map_err(item)?);
                }
                EnvBinding::Secret { key } => {
                    if let Some(AccountSecretPayload::SecretKv { entries }) = payload {
                        let value = entries
                            .get(key)
                            .ok_or_else(|| item(ValidationError::MissingSecret))?;
                        spend_action_bytes(&mut self.remaining, value.len()).map_err(item)?;
                        secrets.insert(name, value.clone());
                    }
                }
            }
        }
        Ok(literals)
    }
}
