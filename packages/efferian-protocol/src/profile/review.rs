//! The same allowlist is used at tool preparation and at profile review.
//! No raw arguments, request bodies, code or provider documents are retained.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::{
    AccountKind, AccountTarget, RevisionDetails, ToolDefinition, ToolKind, ToolRevisionDefinition,
    ToolSpec, Upstream, ValidationError, canonical_json_sha256, sha256_hex,
};

impl RevisionDetails {
    pub const fn kind(&self) -> ToolKind {
        match self {
            Self::Command { .. } => ToolKind::Command,
            Self::Script { .. } => ToolKind::Script,
            Self::Http { .. } => ToolKind::Http,
            Self::Ssh { .. } => ToolKind::Ssh,
            Self::UpstreamRef { .. } => ToolKind::UpstreamRef,
        }
    }

    /// Kind and destination required when the revision pins an account.
    pub const fn account_requirement(&self) -> (AccountKind, AccountTarget) {
        match self {
            Self::Command { .. } | Self::Script { .. } => {
                (AccountKind::SecretKv, AccountTarget::Managed)
            }
            Self::Ssh { .. } => (AccountKind::SshKey, AccountTarget::Managed),
            Self::Http { .. } => (AccountKind::HttpAuth, AccountTarget::Managed),
            Self::UpstreamRef { upstream_id, .. } => (
                AccountKind::HttpAuth,
                AccountTarget::Upstream {
                    upstream_id: *upstream_id,
                },
            ),
        }
    }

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
                field_digests.insert("body".into(), digest(body)?);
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
                    output_schema_sha256: tool.output_schema.as_ref().map(digest).transpose()?,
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

impl ToolRevisionDefinition {
    /// Project redacted review fields from this frozen revision, inheriting
    /// upstream descriptions/annotations accurately even under local overrides.
    pub fn review_fields(
        &self,
        upstream: Option<&Upstream>,
    ) -> Result<RevisionFields, ValidationError> {
        let digest = self
            .upstream
            .as_ref()
            .map(|tool| tool.contract_digest())
            .transpose()?;
        self.review_fields_with_contract_digest(upstream, digest.as_deref())
    }

    /// Same as [`Self::review_fields`], reusing an already verified upstream
    /// contract digest to avoid re-hashing the raw contract.
    pub fn review_fields_with_contract_digest(
        &self,
        upstream: Option<&Upstream>,
        contract_digest: Option<&str>,
    ) -> Result<RevisionFields, ValidationError> {
        let external = match (upstream, self.upstream.as_ref(), contract_digest) {
            (Some(service), Some(tool), Some(digest)) => Some((service, tool, digest)),
            (None, None, None) => None,
            _ => return Err(ValidationError::MissingUpstreamTool),
        };
        RevisionFields::project_inner(&self.definition, external)
    }
}
