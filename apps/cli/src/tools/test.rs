use std::path::PathBuf;

use clap::{Args, Subcommand};
use efferian_client::ExecutionQuery;
use efferian_protocol::{
    AccountTarget, DEFAULT_INLINE_WAIT_MS, ExecutionDetail, ExecutionId, ExecutionState, IoMode,
    NodeId, RequestId, ResultAccess, StoredResult, ToolKind, ToolPins, ToolSpec, ToolTestRequest,
};

use super::{
    accounts::SharedAccounts,
    artifacts::{Document, Prepared},
};
use crate::{CliError, Result, Runtime};

#[derive(Args)]
pub(crate) struct TestArgs {
    /// Prepared file written by stage.
    #[arg(short = 'f', long, value_name = "PREPARED")]
    file: PathBuf,
    #[arg(long, value_name = "SLUG")]
    tool: String,
    #[arg(long, value_name = "NODE_ID")]
    node: NodeId,
}

impl TestArgs {
    pub(crate) async fn run(self, runtime: &Runtime) -> Result<()> {
        let (entry, operation) = Document::<Prepared>::select_test(
            &self.file,
            &runtime.context,
            &self.tool,
            runtime.local_config_dir.as_deref(),
        )?;
        let ToolPins::Managed { node_ids, account } = entry.pins else {
            return Err(CliError::message("test requires a managed operation"));
        };
        if !node_ids.contains(&self.node) {
            return Err(CliError::message(
                "selected node is outside the prepared revision",
            ));
        }
        runtime.client.verify_identity().await?;
        let spec = &operation.definition.spec;
        if let Some(name) = &entry.account {
            let pin = SharedAccounts::default()
                .resolve(
                    runtime,
                    name,
                    spec.expected_account_kind(),
                    AccountTarget::Managed,
                )
                .await?;
            if account != Some(pin) {
                return Err(CliError::message(
                    "the prepared account changed. Run plan and stage again",
                ));
            }
        }
        let caller_principal_id = runtime.client.me().await?.principal.principal_id;
        let request = ToolTestRequest {
            hub_id: runtime.context.hub_id,
            history_id: runtime.context.history_id,
            caller_principal_id,
            request_id: RequestId::new(),
            tool_id: entry.tool_id,
            tool_version: entry.tool_version,
            definition_digest: entry.definition_digest,
            node_id: self.node,
            account,
            arguments: operation.example,
            wait_ms: Some(DEFAULT_INLINE_WAIT_MS),
        };
        let detail = runtime
            .client
            .test_tool(&self.tool, &request)
            .await
            .map_err(|error| {
                let hint = if definitely_not_admitted(&error) {
                    ""
                } else {
                    " The outcome may be unknown. Do not retry automatically."
                };
                CliError::message(format!(
                    "test request {}: {}.{hint}",
                    request.request_id,
                    crate::support::format_client_error(&error)
                ))
            })?;
        let id = detail.execution_id;
        if detail.runtime_ms != spec.runtime_ms()
            || Some(detail.max_output_bytes) != spec.max_output_bytes()
            || Some(detail.output_budget) != spec.output_budget()
        {
            return Err(CliError::message(format!(
                "test request {}: execution {id} returned inconsistent limits. The outcome may be unknown. Do not retry automatically.",
                request.request_id
            )));
        }
        let (local, selection) = if runtime.local {
            (" --local", "--config-dir")
        } else {
            ("", "--config-dir and --context")
        };
        runtime.output.print(&detail).map_err(|error| {
            let state = serde_json::to_value(detail.state)
                .ok()
                .and_then(|value| value.as_str().map(str::to_owned))
                .unwrap_or_else(|| format!("{:?}", detail.state));
            CliError::message(format!(
                "could not print execution {id} (request {}, state {state}). Read it with 'efferian{local} execution get {id} --sensitive' using the same {selection}. Do not retry automatically. {error}",
                request.request_id
            ))
        })?;
        if !detail.state.is_terminal() {
            return Err(CliError::message(format!(
                "test still active. Read it with 'efferian{local} execution get {id} --sensitive' using the same {selection}"
            )));
        }
        if detail.state == ExecutionState::Unknown {
            return Err(CliError::message(format!(
                "test {id} (request {}) ended with an unknown outcome. External effects may have occurred. Do not retry automatically.",
                request.request_id
            )));
        }
        if detail.state != ExecutionState::Succeeded {
            return Err(CliError::message(format!("test {id} did not succeed")));
        }
        if !complete_result(spec, &detail) {
            return Err(CliError::message(format!("test {id} has no usable result")));
        }
        Ok(())
    }
}

/// Only errors guaranteed to occur before the Hub commits and dispatches the
/// execution may suppress the unknown-outcome retry warning. Post-admission
/// problems during `wait_ms` (e.g. `401`, `403`, `404`, `409 history_changed`,
/// `500`, `503 overloaded`/`admission_closed`) can occur after the Node has
/// already started the action.
fn definitely_not_admitted(error: &efferian_client::ClientError) -> bool {
    if matches!(
        error,
        efferian_client::ClientError::InvalidPathSegment
            | efferian_client::ClientError::InvalidRequest(_)
            | efferian_client::ClientError::MissingApiToken
            | efferian_client::ClientError::MissingHistoryPin
            | efferian_client::ClientError::IncompatibleContract { .. }
    ) {
        return true;
    }
    let (Some(status), Some(problem)) = (error.status(), error.problem()) else {
        return false;
    };
    if problem.status != status.as_u16() {
        return false;
    }
    matches!(
        (status.as_u16(), problem.code.as_str()),
        (400 | 405 | 408 | 413 | 415 | 426, _)
            | (
                409,
                efferian_protocol::error_codes::REVISION_CONFLICT
                    | efferian_protocol::error_codes::REQUEST_ID_CONFLICT
                    | efferian_protocol::error_codes::HUB_IDENTITY_MISMATCH
            )
            | (429, efferian_protocol::error_codes::NODE_BUSY)
            | (
                503,
                efferian_protocol::error_codes::NODE_OFFLINE
                    | efferian_protocol::error_codes::STORAGE_PRESSURE
            )
    )
}

fn complete_result(spec: &ToolSpec, detail: &ExecutionDetail) -> bool {
    let summary_matches_spec = if spec.kind() == ToolKind::Http {
        detail
            .summary
            .http_status
            .is_some_and(|status| (200..=299).contains(&status))
            && detail.summary.exit_code.is_none()
    } else {
        detail.summary.exit_code == Some(0) && detail.summary.http_status.is_none()
    };
    summary_matches_spec
        && match (detail.access, &detail.payload) {
            (ResultAccess::None, None) => spec.io_mode() != Some(IoMode::Json),
            (ResultAccess::Available, Some(StoredResult::Http { .. })) => {
                spec.kind() == ToolKind::Http
            }
            (ResultAccess::Available, Some(StoredResult::TextStreams { .. })) => {
                spec.kind() == ToolKind::Ssh || spec.io_mode() == Some(IoMode::Text)
            }
            (
                ResultAccess::Available,
                Some(StoredResult::JsonValueAndStderr { value: Some(_), .. }),
            ) => spec.io_mode() == Some(IoMode::Json) && !detail.summary.stdout_truncated,
            _ => false,
        }
}

#[derive(Subcommand)]
pub(crate) enum ExecutionCommand {
    /// Read one tool test by ID. Output is withheld unless requested explicitly.
    Get {
        id: ExecutionId,
        /// Include potentially sensitive captured output.
        #[arg(long)]
        sensitive: bool,
    },
}

impl ExecutionCommand {
    pub(crate) async fn run(self, runtime: &Runtime) -> Result<()> {
        let Self::Get { id, sensitive } = self;
        let query = ExecutionQuery {
            sensitive,
            ..ExecutionQuery::default()
        };
        runtime
            .output
            .print(&runtime.client.get_execution(id, &query).await?)
    }
}
