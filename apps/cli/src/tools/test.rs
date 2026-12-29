use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

use clap::{Args, Subcommand};
use efferian_client::ExecutionQuery;
use efferian_protocol::{
    AccountId, AccountPin, DEFAULT_INLINE_WAIT_MS, ExecutionDetail, ExecutionId, ExecutionState,
    IoMode, NodeId, RequestId, ResultAccess, StoredResult, ToolKind, ToolSpec, ToolTestRequest,
};

use super::{
    accounts::SharedAccounts,
    artifacts::{Document, Prepared},
    fixed_digest,
};
use crate::{
    CliError, Result, Runtime,
    source::{Operation, Source},
};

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
        let (prepared, source) = Document::<Prepared>::load(&self.file, &runtime.context, None)?;
        let (entry, operation) = select(prepared, source, &self.tool)?;
        if !entry.pins.node_ids.contains(&self.node) {
            return Err(CliError::message(
                "selected node is outside the prepared revision",
            ));
        }
        let spec = &operation.definition.spec;
        if let Some(name) = &operation.account {
            let pin = SharedAccounts::default()
                .resolve(runtime, name, spec.expected_account_kind())
                .await?;
            if entry.pins.account != Some(pin) {
                return Err(CliError::message(
                    "the prepared account changed. Run plan and stage again",
                ));
            }
        }
        runtime.client.verify_identity().await?;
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
            account: entry.pins.account,
            arguments: operation.example,
            wait_ms: Some(DEFAULT_INLINE_WAIT_MS),
        };
        let detail = runtime
            .client
            .test_tool(&self.tool, &request)
            .await
            .map_err(|error| {
                let hint = if error.problem().is_some() {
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
                "execution {id} returned inconsistent limits"
            )));
        }
        runtime.output.print(&detail).map_err(|error| {
            CliError::message(format!("could not print execution {id}. {error}"))
        })?;
        if !detail.state.is_terminal() {
            return Err(CliError::message(format!(
                "test still active. Read it with 'efferian execution get {id} --sensitive'"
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

fn select(
    prepared: Document<Prepared>,
    source: Source,
    slug: &str,
) -> Result<(Prepared, Operation)> {
    let mut ids = BTreeSet::new();
    let mut accounts_by_slug: BTreeMap<String, AccountPin> = BTreeMap::new();
    let mut slugs_by_account: BTreeMap<AccountId, String> = BTreeMap::new();
    let mut selected = None;
    for (entry, operation) in prepared.entries.into_iter().zip(source.operations) {
        let account_consistent = match (&entry.account, entry.pins.account) {
            (Some(name), Some(pin)) => {
                accounts_by_slug
                    .insert(name.clone(), pin)
                    .is_none_or(|prev| prev == pin)
                    && slugs_by_account
                        .insert(pin.account_id, name.clone())
                        .is_none_or(|prev| prev == *name)
            }
            (None, None) => true,
            _ => false,
        };
        if entry.slug != operation.slug
            || entry.account != operation.account
            || entry.example_digest != operation.example_digest
            || entry.summary != operation.summary
            || !account_consistent
            || entry.pins.account.map(|pin| pin.kind)
                != operation
                    .account
                    .as_ref()
                    .and_then(|_| operation.definition.spec.expected_account_kind())
            || !ids.insert(entry.tool_id)
            || entry.definition_digest
                != fixed_digest(
                    &operation.definition,
                    operation.pinned_node_ids.as_deref(),
                    &entry.pins,
                )?
        {
            return Err(CliError::message(format!(
                "{}: prepared revision does not match the deployment",
                operation.slug
            )));
        }
        if entry.slug == slug {
            selected = Some((entry, operation));
        }
    }
    selected.ok_or_else(|| CliError::message("tool is absent from the prepared deployment"))
}

fn complete_result(spec: &ToolSpec, detail: &ExecutionDetail) -> bool {
    match (detail.access, &detail.payload) {
        (ResultAccess::None, None) => spec.io_mode() != Some(IoMode::Json),
        (ResultAccess::Available, Some(StoredResult::Http { .. })) => spec.kind() == ToolKind::Http,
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
