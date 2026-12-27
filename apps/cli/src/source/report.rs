use std::path::Path;

use efferian_protocol::{HttpMethod, IoMode, NodeId, TargetSelector, ToolSpec, deserialize_object};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{digest, invalid, load};
use crate::{Output, Result, support::present};

/// An allowlist of authoring metadata that may appear in check, plan and stage.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct SourceSummary {
    #[serde(deserialize_with = "deserialize_object")]
    action: Action,
    runtime_ms: u64,
    max_output_bytes: u32,
    stdout_bytes: u32,
    stderr_bytes: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Command {
        program: String,
        io: IoMode,
        cwd: String,
    },
    Script {
        interpreter: String,
        io: IoMode,
        cwd: String,
        code_digest: String,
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
    pub(super) fn new(spec: &ToolSpec) -> Result<Self> {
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
                code_digest: digest(&Value::String(code.clone()))?,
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
        Ok(Self {
            action,
            runtime_ms: spec.runtime_ms(),
            max_output_bytes: budget.stdout_bytes + budget.stderr_bytes,
            stdout_bytes: budget.stdout_bytes,
            stderr_bytes: budget.stderr_bytes,
        })
    }
}

#[derive(Serialize)]
struct Checked<'a> {
    slug: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    account: Option<&'a str>,
    selector: Option<&'a TargetSelector>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pinned_node_ids: Option<&'a [NodeId]>,
    summary: &'a SourceSummary,
}

#[derive(Serialize)]
struct Report<'a> {
    operations: Vec<Checked<'a>>,
    deferred_checks: Vec<&'static str>,
}

pub(crate) fn check(path: &Path, output: Output) -> Result<()> {
    let source = load(path)?;
    let operations = source
        .operations
        .iter()
        .map(|op| Checked {
            slug: &op.slug,
            account: op.account.as_deref(),
            selector: op.definition.spec.target_selector(),
            pinned_node_ids: op.pinned_node_ids.as_deref(),
            summary: &op.summary,
        })
        .collect();
    let mut deferred_checks = vec!["target_registration", "hub_policy", "node_environment"];
    if source.operations.iter().any(|op| op.account.is_some()) {
        deferred_checks.push("shared_account");
    }
    output.print(&Report {
        operations,
        deferred_checks,
    })
}
