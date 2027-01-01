use std::path::Path;

use efferian_protocol::{
    CanonicalHasher, HttpMethod, IoMode, NodeId, RevisionDetails, RevisionReview, TargetSelector,
    ToolSpec, deserialize_object, sha256_hex,
};
use serde::{Deserialize, Serialize};

use super::{OperationBody, invalid, visit_operations};
use crate::{Output, Result, support::present};

/// An allowlist of authoring metadata that may appear in check, plan and stage.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum SourceSummary {
    Managed {
        #[serde(deserialize_with = "deserialize_object")]
        action: Action,
        runtime_ms: u64,
        max_output_bytes: u32,
        stdout_bytes: u32,
        stderr_bytes: u32,
    },
    Upstream {
        upstream: String,
        tool_name: String,
        account_mode: efferian_protocol::UpstreamAccountMode,
        runtime_ms: u64,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Action {
    Command {
        program: String,
        io: IoMode,
        cwd: String,
    },
    Script {
        interpreter: String,
        io: IoMode,
        cwd: String,
        code_sha256: String,
    },
    Http {
        method: HttpMethod,
        base_url: String,
    },
    Ssh {
        host: String,
        port: u16,
        user: String,
        command: String,
        known_hosts_file: String,
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        identity_file: Option<String>,
    },
}

impl SourceSummary {
    // The SDK validates the report's shape. Only the CLI has the verified
    // local metadata to compare with the fields shown to the operator.
    pub(crate) fn matches_review(&self, review: &RevisionReview) -> bool {
        match self {
            Self::Managed {
                action,
                runtime_ms,
                max_output_bytes,
                ..
            } => {
                review.runtime_ms == *runtime_ms
                    && review.max_output_bytes == Some(*max_output_bytes)
                    && action.matches_review(review)
            }
            Self::Upstream {
                tool_name,
                account_mode,
                runtime_ms,
                ..
            } => {
                review.runtime_ms == *runtime_ms
                    && review.max_output_bytes.is_none()
                    && matches!(
                        &review.details,
                        RevisionDetails::UpstreamRef { tool_name: name, account_mode: mode, .. }
                            if name == tool_name && mode == account_mode
                    )
            }
        }
    }

    pub(super) fn managed(spec: &ToolSpec) -> Result<Self> {
        let unsupported = || invalid("/spec/kind", "expected a managed action");
        let budget = spec.output_budget().ok_or_else(unsupported)?;
        let action = match spec {
            ToolSpec::Command {
                program, io, cwd, ..
            } => Action::Command {
                program: program.clone(),
                io: *io,
                cwd: cwd.clone(),
            },
            ToolSpec::Script {
                interpreter,
                io,
                code,
                cwd,
                ..
            } => Action::Script {
                interpreter: interpreter.clone(),
                io: *io,
                cwd: cwd.clone(),
                code_sha256: sha256_hex(code.as_bytes()),
            },
            ToolSpec::Http {
                method, base_url, ..
            } => Action::Http {
                method: *method,
                base_url: base_url.clone(),
            },
            ToolSpec::Ssh {
                host,
                port,
                user,
                command,
                known_hosts_file,
                identity_file,
                ..
            } => Action::Ssh {
                host: host.clone(),
                port: *port,
                user: user.clone(),
                command: command.clone(),
                known_hosts_file: known_hosts_file.clone(),
                identity_file: identity_file.clone(),
            },
            ToolSpec::UpstreamRef { .. } => return Err(unsupported()),
        };
        Ok(Self::Managed {
            action,
            runtime_ms: spec.runtime_ms(),
            max_output_bytes: budget.stdout_bytes + budget.stderr_bytes,
            stdout_bytes: budget.stdout_bytes,
            stderr_bytes: budget.stderr_bytes,
        })
    }
}

impl Action {
    fn matches_review(&self, review: &RevisionReview) -> bool {
        let details = &review.details;
        match self {
            Self::Command { program, io, cwd } => matches!(
                details,
                RevisionDetails::Command { program: path, io: mode, cwd: dir }
                    if (path, mode, dir) == (program, io, cwd)
            ),
            Self::Script {
                interpreter,
                io,
                cwd,
                code_sha256,
            } => matches!(
                details,
                RevisionDetails::Script {
                    interpreter: path, io: mode, cwd: dir, code_sha256: digest,
                } if (path, mode, dir, digest) == (interpreter, io, cwd, code_sha256)
            ),
            Self::Http { method, base_url } => matches!(
                details,
                RevisionDetails::Http { method: verb, base_url: url, .. }
                    if (verb, url) == (method, base_url)
            ),
            Self::Ssh {
                host,
                port,
                user,
                command,
                known_hosts_file,
                identity_file,
            } => {
                // SSH commands appear only as canonical JSON digests in the review.
                let mut digest = CanonicalHasher::new();
                digest.update_str(command).is_ok()
                    && review.field_digests.get("command") == Some(&digest.finish())
                    && matches!(
                        details,
                        RevisionDetails::Ssh {
                            host: hostname, port: number, user: login,
                            known_hosts_file: known_hosts, identity_file: identity,
                        } if (hostname, number, login, known_hosts, identity)
                            == (host, port, user, known_hosts_file, identity_file)
                    )
            }
        }
    }
}

#[derive(Serialize)]
struct Checked {
    slug: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    account: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    selector: Option<TargetSelector>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pinned_node_ids: Option<Vec<NodeId>>,
    summary: SourceSummary,
}

#[derive(Serialize)]
struct Report {
    operations: Vec<Checked>,
    deferred_checks: Vec<&'static str>,
}

pub(crate) fn check(path: &Path, output: Output) -> Result<()> {
    let mut operations = Vec::new();
    let mut has_account = false;
    let mut has_managed = false;
    let mut has_upstream = false;
    visit_operations(path, |op| {
        has_account |= op.account.is_some();
        let (selector, pinned_node_ids) = match op.body {
            OperationBody::Managed(source) => {
                has_managed = true;
                (
                    source.definition.spec.target_selector().cloned(),
                    source.pinned_node_ids,
                )
            }
            OperationBody::Upstream(_) => {
                has_upstream = true;
                (None, None)
            }
        };
        operations.push(Checked {
            slug: op.slug,
            account: op.account,
            selector,
            pinned_node_ids,
            summary: op.summary,
        });
        Ok(())
    })?;
    let mut deferred_checks = vec!["target_registration", "hub_policy"];
    if has_managed {
        deferred_checks.push("node_environment");
    }
    if has_upstream {
        deferred_checks.push("upstream_catalog");
    }
    if has_account {
        deferred_checks.push("shared_account");
    }
    output.print_catalog(&Report {
        operations,
        deferred_checks,
    })
}
