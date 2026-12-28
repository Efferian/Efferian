use crate::wire::{strict_enum, strict_struct};

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use crate::{
    EgressPolicy, ExecuteReqPayload, HttpMethod, IoMode, MAX_OUTPUT_BYTES, SecretString, ToolKind,
    ValidationError, digest::SortedObject, parse_strict_json, validate::*, validate_egress_url,
    validate_ssh_private_key_pem,
};

pub const MAX_RESOLVED_ACTION_BYTES: usize = 256 * 1024;
pub const MAX_RUNTIME_MS: u64 = 86_400_000;

strict_struct! {
    /// Raw byte limits. Each stream has its own reservation, regardless of drain order.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct OutputBudget {
        pub stdout_bytes: u32 => (maximum = 1_048_576),
        pub stderr_bytes: u32 => (maximum = 1_048_576),
    }
}

impl OutputBudget {
    pub const fn for_tool(kind: ToolKind, io: Option<IoMode>, total: u32) -> Self {
        let stderr_bytes = match (kind, io) {
            (ToolKind::Http, _) => 0,
            (_, Some(IoMode::Json)) => total / 4,
            _ => total / 2,
        };
        Self {
            stdout_bytes: total - stderr_bytes,
            stderr_bytes,
        }
    }
}

strict_enum! {
    tag = "kind",
    decode = object,
    #[derive(Clone, PartialEq, Eq)]
    pub enum ProcessInput {
        Text { args: Vec<String> },
        Json { stdin_json: SecretString },
    }
}

impl ProcessInput {
    pub const fn mode(&self) -> IoMode {
        match self {
            Self::Text { .. } => IoMode::Text,
            Self::Json { .. } => IoMode::Json,
        }
    }
}

impl fmt::Debug for ProcessInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProcessInput")
            .field("mode", &self.mode())
            .finish_non_exhaustive()
    }
}

strict_enum! {
    tag = "kind",
    decode = object,
    #[derive(Clone, PartialEq, Eq)]
    pub enum ResolvedAction {
        Command {
            program: String,
            io: ProcessInput,
            cwd: String,
            #[serde(deserialize_with = "crate::wire::deserialize_unique_map")]
            env: BTreeMap<String, String>,
        },
        Script {
            interpreter: String,
            code: String,
            io: ProcessInput,
            cwd: String,
            #[serde(deserialize_with = "crate::wire::deserialize_unique_map")]
            env: BTreeMap<String, String>,
        },
        Http {
            method: HttpMethod,
            url: String,
            #[serde(deserialize_with = "crate::wire::deserialize_unique_map")]
            headers: BTreeMap<String, String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            body: Option<String>,
        },
        Ssh {
            host: String,
            port: u16,
            user: String,
            command: String,
            args: Vec<String>,
            known_hosts_file: String,
            #[serde(skip_serializing_if = "Option::is_none")]
            identity_file: Option<String>,
        },
    }
}

impl ResolvedAction {
    pub const fn io_mode(&self) -> Option<IoMode> {
        match self {
            Self::Command { io, .. } | Self::Script { io, .. } => Some(io.mode()),
            Self::Http { .. } | Self::Ssh { .. } => None,
        }
    }

    pub const fn output_budget(&self, max_output_bytes: u32) -> OutputBudget {
        OutputBudget::for_tool(self.kind(), self.io_mode(), max_output_bytes)
    }

    pub const fn kind(&self) -> ToolKind {
        match self {
            Self::Command { .. } => ToolKind::Command,
            Self::Script { .. } => ToolKind::Script,
            Self::Http { .. } => ToolKind::Http,
            Self::Ssh { .. } => ToolKind::Ssh,
        }
    }
}

impl fmt::Debug for ResolvedAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedAction")
            .field("kind", &self.kind())
            .finish_non_exhaustive()
    }
}

impl ExecuteReqPayload {
    /// Check the complete request with the receiving side's resolved-action limits.
    /// Network and filesystem checks use this validated request at the consumer.
    pub fn validate_resolved(
        &self,
        max_runtime_ms: u64,
        policy: &EgressPolicy,
    ) -> Result<(), ValidationError> {
        validate_runtime_limits(self.runtime_ms, max_runtime_ms, self.max_output_bytes)?;
        let mut remaining = MAX_RESOLVED_ACTION_BYTES;

        match &self.action {
            ResolvedAction::Command {
                program,
                io,
                cwd,
                env,
            } => {
                validate_command_program(program)?;
                spend_action_bytes(&mut remaining, program.len())?;
                self.validate_process_fields(io, cwd, env, &mut remaining)
            }
            ResolvedAction::Script {
                interpreter,
                code,
                io,
                cwd,
                env,
            } => {
                validate_script_interpreter(interpreter)?;
                validate_process_arg(code)?;
                spend_texts(&mut remaining, [interpreter.as_str(), code])?;
                self.validate_process_fields(io, cwd, env, &mut remaining)
            }
            ResolvedAction::Http {
                url, headers, body, ..
            } => {
                if !self.env_secrets.is_empty() || self.ssh_key_pem.is_some() {
                    return Err(ValidationError::InvalidAccount);
                }
                if url.len() > MAX_HTTP_URL_BYTES {
                    return Err(ValidationError::InvalidField("HTTP URL length"));
                }
                spend_texts(
                    &mut remaining,
                    [url.as_str()].into_iter().chain(body.as_deref()),
                )?;
                validate_egress_url(
                    url,
                    policy,
                    http_egress_mode(!self.http_auth_headers.is_empty()),
                )?;
                let mut names = BTreeSet::new();
                for (name, value) in headers {
                    spend_texts(&mut remaining, [name.as_str(), value])?;
                    validate_http_tool_header_name(name)?;
                    validate_http_header_value(value)?;
                    if !names.insert(name.to_ascii_lowercase()) {
                        return Err(ValidationError::HeaderCollision);
                    }
                }
                for (name, value) in &self.http_auth_headers {
                    spend_texts(&mut remaining, [name.as_str(), value.expose_secret()])?;
                    validate_secret_header_name(name)?;
                    validate_http_header_value(value.expose_secret())?;
                    if !names.insert(name.to_ascii_lowercase()) {
                        return Err(ValidationError::HeaderCollision);
                    }
                }
                Ok(())
            }
            ResolvedAction::Ssh {
                host,
                port,
                user,
                command,
                args,
                known_hosts_file,
                identity_file,
            } => {
                if !self.env_secrets.is_empty()
                    || !self.http_auth_headers.is_empty()
                    || identity_file.is_some() == self.ssh_key_pem.is_some()
                {
                    return Err(ValidationError::InvalidAccount);
                }
                spend_texts(
                    &mut remaining,
                    [host.as_str(), user, command, known_hosts_file]
                        .into_iter()
                        .chain(identity_file.as_deref())
                        .chain(args.iter().map(String::as_str)),
                )?;
                validate_ssh_fields(
                    host,
                    *port,
                    user,
                    command,
                    known_hosts_file,
                    identity_file.as_deref(),
                )
                .map_err(|issue| issue.error)?;
                for arg in args {
                    validate_ssh_command_token(arg, true)?;
                }
                if let Some(key) = &self.ssh_key_pem {
                    spend_action_bytes(&mut remaining, key.len())?;
                    validate_ssh_private_key_pem(key.expose_secret())?;
                }
                Ok(())
            }
        }
    }

    fn validate_process_fields(
        &self,
        io: &ProcessInput,
        cwd: &str,
        env: &BTreeMap<String, String>,
        remaining: &mut usize,
    ) -> Result<(), ValidationError> {
        if !self.http_auth_headers.is_empty() || self.ssh_key_pem.is_some() {
            return Err(ValidationError::InvalidAccount);
        }
        spend_action_bytes(remaining, cwd.len())?;
        validate_absolute_path_syntax(cwd)?;
        match io {
            ProcessInput::Text { args } => {
                for arg in args {
                    spend_action_bytes(remaining, arg.len())?;
                    validate_process_arg(arg)?;
                }
            }
            ProcessInput::Json { stdin_json } => {
                if self.max_output_bytes == 0 {
                    return Err(ValidationError::OutputLimit);
                }
                spend_action_bytes(remaining, stdin_json.len())?;
                let bytes = stdin_json.expose_secret().as_bytes();
                let parsed = parse_strict_json(bytes)?;
                let object = parsed
                    .as_object()
                    .ok_or(ValidationError::InvalidField("stdin object"))?;
                if !matches_canonical_object(object, bytes) {
                    return Err(ValidationError::InvalidField("canonical stdin"));
                }
            }
        }
        for (name, value) in env {
            spend_texts(remaining, [name.as_str(), value])?;
            validate_env_var_name(name)?;
            validate_env_var_value(value)?;
        }
        for (name, value) in &self.env_secrets {
            spend_texts(remaining, [name.as_str(), value.expose_secret()])?;
            validate_env_var_name(name)?;
            validate_env_var_value(value.expose_secret())?;
            if env.contains_key(name) {
                return Err(ValidationError::InvalidAccount);
            }
        }
        Ok(())
    }
}

fn matches_canonical_object(
    object: &serde_json::Map<String, serde_json::Value>,
    expected: &[u8],
) -> bool {
    struct SliceMatcher<'a>(&'a [u8]);

    impl std::io::Write for SliceMatcher<'_> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let Some(rest) = self.0.strip_prefix(buf) else {
                return Err(std::io::ErrorKind::InvalidData.into());
            };
            self.0 = rest;
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let mut matcher = SliceMatcher(expected);
    serde_json::to_writer(&mut matcher, &SortedObject(object)).is_ok() && matcher.0.is_empty()
}

fn spend_texts<'a>(
    remaining: &mut usize,
    values: impl IntoIterator<Item = &'a str>,
) -> Result<(), ValidationError> {
    for value in values {
        spend_action_bytes(remaining, value.len())?;
    }
    Ok(())
}

pub(crate) fn validate_runtime_limits(
    runtime_ms: u64,
    max_runtime_ms: u64,
    max_output_bytes: u32,
) -> Result<(), ValidationError> {
    if runtime_ms > max_runtime_ms {
        return Err(ValidationError::RuntimeLimit);
    }
    validate_runtime_structure(runtime_ms, max_output_bytes)
}

pub(crate) fn validate_runtime_structure(
    runtime_ms: u64,
    max_output_bytes: u32,
) -> Result<(), ValidationError> {
    if !(1..=MAX_RUNTIME_MS).contains(&runtime_ms) {
        return Err(ValidationError::RuntimeLimit);
    }
    if max_output_bytes > MAX_OUTPUT_BYTES {
        return Err(ValidationError::OutputLimit);
    }
    Ok(())
}
