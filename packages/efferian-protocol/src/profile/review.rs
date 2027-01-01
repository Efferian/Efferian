//! The same allowlist is used at tool preparation and at profile review.
//! No raw arguments, request bodies, code or provider documents are retained.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::{
    ArgBinding, DEFAULT_UPSTREAM_HARD_TIMEOUT_MS, IoMode, MAX_FIXED_TARGET_NODES,
    MAX_HTTP_URL_BYTES, MAX_OUTPUT_BYTES, MAX_RUNTIME_MS, MAX_TOOL_DEFINITION_BYTES,
    RevisionDetails, RevisionReview, Target, ToolDefinition, ToolRevisionDefinition, ToolSpec,
    Upstream, UpstreamAccountMode, ValidationError, canonical_json_sha256, is_sha256_hex,
    sha256_hex,
    validate::{
        check_http_base_url, resolve_http_url, validate_absolute_path_syntax,
        validate_command_program, validate_script_interpreter, validate_ssh_host,
        validate_ssh_path, validate_ssh_port, validate_ssh_user, validate_upstream_tool_name,
    },
    validate_egress_url_syntax, validate_upstream_address,
};

impl RevisionDetails {
    /// The complete set of redacted fields for this action, in map order.
    pub fn field_digest_keys(&self) -> &'static [&'static str] {
        match self {
            Self::Command { .. } | Self::Script { .. } => {
                &["annotations", "args", "description", "env"]
            }
            Self::Http { .. } => &["annotations", "body", "description", "headers", "query"],
            Self::Ssh { .. } => &["annotations", "args", "command", "description"],
            Self::UpstreamRef { .. } => &["annotations", "description"],
        }
    }
}

fn digest(value: &impl Serialize) -> Result<String, ValidationError> {
    let json = serde_json::to_value(value).map_err(|_| ValidationError::InvalidJson)?;
    canonical_json_sha256(&json).map_err(|_| ValidationError::InvalidJson)
}

fn digest_http_body(body: Option<&crate::HttpBodyBinding>) -> Result<String, ValidationError> {
    let mut hasher = crate::CanonicalHasher::new();
    match body {
        None => hasher.update_raw(b"null"),
        Some(crate::HttpBodyBinding::LiteralJson { value }) => {
            hasher.update_raw(br#"{"kind":"literal_json","value":"#);
            hasher
                .update_value(value)
                .map_err(|_| ValidationError::InvalidJson)?;
            hasher.update_raw(b"}");
        }
        Some(
            other @ (crate::HttpBodyBinding::LiteralText { .. }
            | crate::HttpBodyBinding::ArgText { .. }
            | crate::HttpBodyBinding::ArgJson { .. }),
        ) => {
            // `kind` precedes `name`/`value` lexicographically in every variant.
            hasher
                .update_serialized(other)
                .map_err(|_| ValidationError::InvalidJson)?;
        }
    }
    Ok(hasher.finish())
}

/// Fields an operator can compare independently of the assigned revision ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevisionFields {
    pub details: RevisionDetails,
    pub field_digests: BTreeMap<String, String>,
}

impl RevisionFields {
    /// Project a validated managed tool definition without exposing private
    /// arguments, bodies, credentials or code. Rejects `UpstreamRef`, which
    /// must be projected from a frozen [`ToolRevisionDefinition`].
    pub fn project_managed(definition: &ToolDefinition) -> Result<Self, ValidationError> {
        if matches!(definition.spec, ToolSpec::UpstreamRef { .. }) {
            return Err(ValidationError::MissingUpstreamTool);
        }
        Self::project_inner(definition, None)
    }

    fn project_inner(
        definition: &ToolDefinition,
        upstream: Option<(&Upstream, &crate::DiscoveredUpstreamTool, &str)>,
    ) -> Result<Self, ValidationError> {
        if upstream.is_some() != matches!(definition.spec, ToolSpec::UpstreamRef { .. }) {
            return Err(ValidationError::MissingUpstreamTool);
        }
        let mut field_digests = BTreeMap::new();
        field_digests.insert("description".into(), digest(&definition.description)?);
        field_digests.insert("annotations".into(), digest(&definition.annotations)?);
        let details = match &definition.spec {
            ToolSpec::Command {
                program,
                cwd,
                io,
                args,
                env,
                ..
            } => {
                field_digests.insert("args".into(), digest(args)?);
                field_digests.insert("env".into(), digest(env)?);
                RevisionDetails::Command {
                    program: program.clone(),
                    cwd: cwd.clone(),
                    io: *io,
                }
            }
            ToolSpec::Script {
                interpreter,
                cwd,
                io,
                args,
                env,
                code,
                ..
            } => {
                field_digests.insert("args".into(), digest(args)?);
                field_digests.insert("env".into(), digest(env)?);
                RevisionDetails::Script {
                    interpreter: interpreter.clone(),
                    cwd: cwd.clone(),
                    io: *io,
                    code_sha256: sha256_hex(code.as_bytes()),
                }
            }
            ToolSpec::Http {
                method,
                base_url,
                path_segments,
                query,
                headers,
                body,
                ..
            } => {
                field_digests.insert("query".into(), digest(query)?);
                field_digests.insert("headers".into(), digest(headers)?);
                field_digests.insert("body".into(), digest_http_body(body.as_ref())?);
                RevisionDetails::Http {
                    method: *method,
                    base_url: base_url.clone(),
                    path_segments: path_segments.clone(),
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
                field_digests.insert("args".into(), digest(args)?);
                field_digests.insert("command".into(), digest(command)?);
                RevisionDetails::Ssh {
                    host: host.clone(),
                    port: *port,
                    user: user.clone(),
                    known_hosts_file: known_hosts_file.clone(),
                    identity_file: identity_file.clone(),
                }
            }

            ToolSpec::UpstreamRef {
                upstream_id,
                upstream_tool_name,
                account_mode,
                ..
            } => {
                let (service, tool, contract_digest) = upstream
                    .filter(|(s, t, _)| {
                        s.upstream_id == *upstream_id && &t.name == upstream_tool_name
                    })
                    .ok_or(ValidationError::MissingUpstreamTool)?;
                RevisionDetails::UpstreamRef {
                    upstream_id: *upstream_id,
                    address: service.address.clone(),
                    destination_digest: service.destination_digest.clone(),
                    tool_name: upstream_tool_name.clone(),
                    contract_digest: contract_digest.to_owned(),
                    account_mode: *account_mode,
                    output_schema_sha256: tool
                        .output_schema
                        .as_ref()
                        .map(|schema| {
                            canonical_json_sha256(schema).map_err(|_| ValidationError::InvalidJson)
                        })
                        .transpose()?,
                }
            }
        };
        debug_assert!(
            field_digests
                .keys()
                .map(String::as_str)
                .eq(details.field_digest_keys().iter().copied())
        );
        Ok(Self {
            details,
            field_digests,
        })
    }
}

impl RevisionReview {
    /// Whether this reviewed revision targets `target`.
    pub fn covers(&self, target: Target) -> bool {
        match (&self.details, target) {
            (
                RevisionDetails::UpstreamRef { upstream_id, .. },
                Target::Upstream { upstream_id: id },
            ) => *upstream_id == id,
            (RevisionDetails::UpstreamRef { .. }, Target::Node { .. }) => false,
            (_, Target::Node { node_id }) => self.node_ids.contains(&node_id),
            (_, Target::Upstream { .. }) => false,
        }
    }

    /// Validate every projected review field against the protocol's invariants.
    pub fn validate(&self) -> Result<(), ValidationError> {
        let invalid = ValidationError::InvalidField("revision review");
        let expected_keys = self.details.field_digest_keys();
        if i64::try_from(self.tool_version.get()).is_err()
            || !(1..=MAX_RUNTIME_MS).contains(&self.runtime_ms)
            || !is_sha256_hex(&self.definition_digest)
            || !is_sha256_hex(&self.input_schema_sha256)
            || self
                .field_digests
                .keys()
                .map(String::as_str)
                .ne(expected_keys.iter().copied())
            || !self.field_digests.values().all(|d| is_sha256_hex(d))
        {
            return Err(invalid);
        }
        match &self.details {
            RevisionDetails::UpstreamRef {
                address,
                destination_digest,
                tool_name,
                contract_digest,
                account_mode,
                output_schema_sha256,
                ..
            } => {
                if self.runtime_ms > DEFAULT_UPSTREAM_HARD_TIMEOUT_MS
                    || (*account_mode == UpstreamAccountMode::SharedAccount)
                        != self.account_id.is_some()
                    || self.max_output_bytes.is_some()
                    || !self.node_ids.is_empty()
                    || !is_sha256_hex(destination_digest)
                    || !is_sha256_hex(contract_digest)
                    || !output_schema_sha256.as_deref().is_none_or(is_sha256_hex)
                {
                    return Err(invalid);
                }
                validate_upstream_address(address)?;
                validate_upstream_tool_name(tool_name)?;
                Ok(())
            }
            details => {
                let Some(output_bytes) = self.max_output_bytes else {
                    return Err(invalid);
                };
                if output_bytes > MAX_OUTPUT_BYTES
                    || !(1..=MAX_FIXED_TARGET_NODES).contains(&self.node_ids.len())
                    || !self.node_ids.windows(2).all(|pair| pair[0] < pair[1])
                {
                    return Err(invalid);
                }
                match details {
                    RevisionDetails::Command { program, cwd, io } => {
                        validate_command_program(program)?;
                        validate_absolute_path_syntax(cwd)?;
                        if *io == IoMode::Json && output_bytes == 0 {
                            return Err(invalid);
                        }
                        Ok(())
                    }
                    RevisionDetails::Script {
                        interpreter,
                        cwd,
                        io,
                        code_sha256,
                    } => {
                        validate_script_interpreter(interpreter)?;
                        validate_absolute_path_syntax(cwd)?;
                        if (*io == IoMode::Json && output_bytes == 0) || !is_sha256_hex(code_sha256)
                        {
                            return Err(invalid);
                        }
                        Ok(())
                    }
                    RevisionDetails::Http {
                        base_url,
                        path_segments,
                        ..
                    } => {
                        if base_url.len() > MAX_TOOL_DEFINITION_BYTES
                            || path_segments.len() > MAX_HTTP_URL_BYTES / 2
                        {
                            return Err(invalid);
                        }
                        let parsed = validate_egress_url_syntax(base_url)?;
                        let parsed = check_http_base_url(parsed)?;
                        // Reject oversized path_segments before cloning literal
                        // values and percent-encoding them inside resolve_http_url.
                        let mut min_len = parsed.as_str().trim_end_matches('/').len();
                        for segment in path_segments {
                            let add = match segment {
                                ArgBinding::Literal { value } => 1usize.saturating_add(value.len()),
                                ArgBinding::Arg { .. } => 2,
                            };
                            min_len = min_len.saturating_add(add);
                            if min_len > MAX_HTTP_URL_BYTES {
                                return Err(invalid);
                            }
                        }
                        let parts: Vec<String> = path_segments
                            .iter()
                            .map(|segment| match segment {
                                ArgBinding::Literal { value } => value.clone(),
                                ArgBinding::Arg { .. } => "x".to_owned(),
                            })
                            .collect();
                        resolve_http_url(&parsed, &parts, &BTreeMap::new())?;
                        Ok(())
                    }
                    RevisionDetails::Ssh {
                        host,
                        port,
                        user,
                        known_hosts_file,
                        identity_file,
                    } => {
                        validate_ssh_host(host)?;
                        validate_ssh_port(*port)?;
                        validate_ssh_user(user)?;
                        validate_ssh_path(known_hosts_file)?;
                        if let Some(identity) = identity_file {
                            validate_ssh_path(identity)?;
                        }
                        if self.account_id.is_some() == identity_file.is_some() {
                            return Err(ValidationError::InvalidAccount);
                        }
                        Ok(())
                    }
                    RevisionDetails::UpstreamRef { .. } => Err(invalid),
                }
            }
        }
    }
}

impl ToolRevisionDefinition {
    /// Project redacted review fields from this frozen revision, inheriting
    /// upstream descriptions/annotations accurately even under local overrides.
    pub fn review_fields(
        &self,
        upstream: Option<&Upstream>,
    ) -> Result<RevisionFields, ValidationError> {
        let external = match (upstream, self.upstream(), self.contract_digest()) {
            (Some(service), Some(tool), Some(digest)) => Some((service, tool, digest)),
            (None, None, None) => None,
            _ => return Err(ValidationError::MissingUpstreamTool),
        };
        RevisionFields::project_inner(self.definition(), external)
    }
}
