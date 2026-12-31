use std::{num::NonZeroU64, path::PathBuf};

use clap::Args;
use efferian_protocol::{
    DEFAULT_INLINE_WAIT_MS, Outcome, PrincipalId, RequestId, ToolCandidate, ToolExpected, ToolId,
    ToolPlanRequest, ToolPutRequest, ToolTestRequest,
};

use super::{
    accounts::SharedAccounts,
    artifacts::{Destination, Document, Planned, Prepared},
    check_body, fixed_digest,
};
use crate::{
    CliError, Result, Runtime,
    source::{self, Operation},
};

#[derive(Args)]
pub(crate) struct PlanArgs {
    #[arg(short = 'f', long, value_name = "DEPLOYMENT")]
    file: PathBuf,
    /// New file to create atomically. Existing files are never replaced.
    #[arg(long, value_name = "FILE")]
    out: PathBuf,
}

#[derive(Args)]
pub(crate) struct StageArgs {
    #[command(flatten)]
    input: PlanArgs,
    /// Plan file produced for this deployment.
    #[arg(long, value_name = "FILE")]
    plan: PathBuf,
}

impl PlanArgs {
    pub(crate) async fn run(self, runtime: &Runtime) -> Result<()> {
        let snapshot = source::load_snapshot(&self.file)?;
        let out = Destination::reserve(&self.out)?;
        runtime.client.verify_identity().await?;
        let mut entries = Vec::with_capacity(snapshot.operations.len());
        let mut accounts = SharedAccounts::default();
        let mut seen_existing_ids = std::collections::BTreeSet::new();
        for frozen in snapshot.operations {
            let operation = frozen.decode()?;
            let slug = operation.slug.clone();
            let (entry, _) = inspect(runtime, &mut accounts, operation)
                .await
                .map_err(|error| format_inspect_error(&slug, error, false))?;
            if let ToolExpected::Existing { tool_id, .. } = entry.expected
                && !seen_existing_ids.insert(tool_id)
            {
                return Err(CliError::message(format!(
                    "{slug}: Hub returned duplicate tool_id {tool_id}"
                )));
            }
            entries.push(entry);
        }
        let plan = Document::new(
            &runtime.context,
            &self.file,
            snapshot.fingerprint,
            entries,
            &out,
        )?;
        out.publish(&plan)?;
        runtime.output.print(&plan)
    }
}

fn is_revision_conflict(error: &CliError) -> bool {
    matches!(
        error,
        CliError::Client(client_error)
            if client_error.status().is_some_and(|status| status.as_u16() == 409)
                && client_error.diagnostic_code()
                    == Some(efferian_protocol::error_codes::REVISION_CONFLICT)
    )
}

fn is_retryable_stage_error(error: &CliError) -> bool {
    matches!(
        error,
        CliError::Client(client_error)
            if client_error.is_transport()
                || client_error.problem().is_some_and(|problem| problem.retryable)
                || (client_error.problem().is_none()
                    && client_error.status().is_some_and(|status| {
                        status.is_server_error() || matches!(status.as_u16(), 408 | 429)
                    }))
    )
}

fn format_cli_detail(error: &CliError) -> String {
    match error {
        CliError::Client(client_error) => crate::support::format_client_error(client_error),
        other => other.to_string(),
    }
}

fn format_inspect_error(slug: &str, error: CliError, suggest_replan_on_conflict: bool) -> CliError {
    let detail = format_cli_detail(&error);
    if suggest_replan_on_conflict && is_revision_conflict(&error) {
        CliError::message(format!(
            "{slug}: Run plan again and review the changes. {detail}"
        ))
    } else {
        CliError::message(format!("{slug}: {detail}"))
    }
}

async fn inspect(
    runtime: &Runtime,
    accounts: &mut SharedAccounts,
    operation: Operation,
) -> Result<(Planned, ToolCandidate)> {
    let Operation {
        slug,
        account,
        mut definition,
        pinned_node_ids,
        example,
        example_digest,
        summary,
    } = operation;
    let pin = match &account {
        Some(name) => Some(
            accounts
                .resolve(runtime, name, definition.spec.expected_account_kind())
                .await?,
        ),
        None => None,
    };
    definition
        .spec
        .set_account_id(pin.map(|account| account.account_id))
        .map_err(|_| CliError::message("invalid account reference"))?;
    let request = ToolPlanRequest {
        candidate: ToolCandidate {
            definition,
            example,
            pinned_node_ids,
            account: pin,
        },
    };
    let plan = runtime.client.plan_tool(&slug, &request).await?;
    let candidate = request.candidate;
    let spec = &candidate.definition.spec;
    let digest = fixed_digest(
        &candidate.definition,
        candidate.pinned_node_ids.as_deref(),
        &plan.pins,
    )?;
    if plan.definition_digest != digest
        || plan.runtime_ms != spec.runtime_ms()
        || Some(plan.max_output_bytes) != spec.max_output_bytes()
        || Some(plan.output_budget) != spec.output_budget()
        || !valid_change(plan.expected, plan.change, plan.proposed_version)
    {
        return Err(CliError::message("inconsistent plan response"));
    }
    Ok((
        Planned {
            slug,
            account,
            example_digest,
            summary,
            definition_digest: digest,
            pins: plan.pins,
            expected: plan.expected,
            change: plan.change,
            proposed_version: plan.proposed_version,
        },
        candidate,
    ))
}

fn valid_change(expected: ToolExpected, change: Outcome, version: NonZeroU64) -> bool {
    match (expected, change) {
        (ToolExpected::Absent {}, Outcome::Created) => version == NonZeroU64::MIN,
        (ToolExpected::Existing { last_version, .. }, Outcome::Unchanged) => {
            last_version == version
        }
        (ToolExpected::Existing { last_version, .. }, Outcome::Updated) => {
            last_version.checked_add(1) == Some(version)
        }
        _ => false,
    }
}

impl Planned {
    // A previous attempt may already have reached the reviewed revision.
    // In that case the fresh plan says unchanged. Keep the original write
    // condition even when the acknowledgement of a creation was lost.
    fn allows(&self, current: &Self) -> bool {
        let same_base = self.expected == current.expected && self.change == current.change;
        let reached = current.change == Outcome::Unchanged
            && match (self.expected, current.expected) {
                (ToolExpected::Absent {}, ToolExpected::Existing { .. }) => true,
                (
                    ToolExpected::Existing {
                        tool_id: original, ..
                    },
                    ToolExpected::Existing { tool_id, .. },
                ) => original == tool_id,
                _ => false,
            };
        (same_base || reached)
            && valid_change(self.expected, self.change, self.proposed_version)
            && self.slug == current.slug
            && self.account == current.account
            && self.example_digest == current.example_digest
            && self.summary == current.summary
            && self.definition_digest == current.definition_digest
            && self.pins == current.pins
            && self.proposed_version == current.proposed_version
    }
}

struct Write {
    observed: Planned,
    // Compact validated JSON bytes (<= 256 KiB per op) instead of retaining
    // expanded `ToolCandidate` ASTs across all operations in a deployment.
    request_json: Vec<u8>,
}

impl Write {
    fn reference(observed: &Planned, tool_id: ToolId, tool_version: NonZeroU64) -> Prepared {
        Prepared {
            slug: observed.slug.clone(),
            account: observed.account.clone(),
            example_digest: observed.example_digest.clone(),
            summary: observed.summary.clone(),
            definition_digest: observed.definition_digest.clone(),
            pins: observed.pins.clone(),
            tool_id,
            tool_version,
        }
    }

    async fn submit(self, runtime: &Runtime) -> Result<Prepared> {
        let p = &self.observed;
        let request: ToolPutRequest = serde_json::from_slice(&self.request_json)?;
        let answer = runtime.client.put_tool(&p.slug, &request).await?;
        drop(request);
        if answer.tool_version != p.proposed_version
            || answer.definition_digest != p.definition_digest
            || (answer.outcome != p.change && answer.outcome != Outcome::Unchanged)
            || matches!(p.expected, ToolExpected::Existing { tool_id, .. } if answer.tool_id != tool_id)
        {
            return Err(CliError::message("inconsistent stage response"));
        }
        Ok(Self::reference(p, answer.tool_id, answer.tool_version))
    }
}

impl StageArgs {
    pub(crate) async fn run(self, runtime: &Runtime) -> Result<()> {
        let (plan, deployment) =
            Document::<Planned>::load_header(&self.plan, &runtime.context, Some(&self.input.file))?;
        let snapshot = source::load_snapshot(&deployment)?;
        if plan.fingerprint != snapshot.fingerprint {
            return Err(CliError::message(
                "deployment changed. Run plan and stage again",
            ));
        }
        if plan.entries.len() != snapshot.operations.len() {
            return Err(CliError::message("plan does not match the deployment"));
        }
        let out = Destination::reserve(&self.input.out)?;
        runtime.client.verify_identity().await?;
        let mut writes = Vec::with_capacity(plan.entries.len());
        let mut preview_entries = Vec::with_capacity(plan.entries.len());
        let mut accounts = SharedAccounts::default();
        let mut known_existing_ids = std::collections::BTreeMap::new();
        // IDs have fixed widths. Use the longest principal prefix and the
        // planned version to verify wire sizes before any write.
        let caller_principal_id = PrincipalId::new_user();
        let request_id = RequestId::new();
        for (reviewed, frozen) in plan.entries.into_iter().zip(snapshot.operations) {
            let operation = frozen.decode()?;
            let slug = operation.slug.clone();
            let (observed, candidate) = inspect(runtime, &mut accounts, operation)
                .await
                .map_err(|error| format_inspect_error(&slug, error, true))?;
            if !reviewed.allows(&observed) {
                return Err(CliError::message(format!(
                    "{}: the deployment or its dependencies changed. Review a new plan",
                    observed.slug
                )));
            }
            if let ToolExpected::Existing { tool_id, .. } = observed.expected
                && known_existing_ids
                    .insert(tool_id, observed.slug.clone())
                    .is_some()
            {
                return Err(CliError::message(format!(
                    "{}: Hub returned duplicate tool_id {tool_id}",
                    observed.slug
                )));
            }
            let request = ToolPutRequest {
                candidate,
                expected: reviewed.expected,
                pins: reviewed.pins,
            };
            check_body(&observed.slug, "stage", &request)?;
            let request_json = serde_json::to_vec(&request)?;
            let preview = Write::reference(&observed, ToolId::new(), observed.proposed_version);
            let test = ToolTestRequest {
                hub_id: runtime.context.hub_id,
                history_id: runtime.context.history_id,
                caller_principal_id,
                request_id,
                tool_id: preview.tool_id,
                tool_version: preview.tool_version,
                definition_digest: preview.definition_digest.clone(),
                node_id: *observed
                    .pins
                    .node_ids
                    .first()
                    .ok_or_else(|| CliError::message("missing node"))?,
                account: observed.pins.account,
                arguments: request.candidate.example,
                wait_ms: Some(DEFAULT_INLINE_WAIT_MS),
            };
            check_body(&observed.slug, "test", &test)?;
            preview_entries.push(preview);
            writes.push(Write {
                observed,
                request_json,
            });
        }

        let mut prepared = Document::new(
            &runtime.context,
            &self.input.file,
            snapshot.fingerprint,
            preview_entries,
            &out,
        )?;
        prepared.check_size()?;
        prepared.entries.clear();
        let mut seen_tool_ids = std::collections::BTreeSet::new();
        for (index, write) in writes.into_iter().enumerate() {
            let slug = write.observed.slug.clone();
            match write.submit(runtime).await {
                Ok(entry) => {
                    let collides_other = known_existing_ids
                        .get(&entry.tool_id)
                        .is_some_and(|other_slug| other_slug != &entry.slug);
                    if !seen_tool_ids.insert(entry.tool_id) || collides_other {
                        report_saved(&prepared.entries);
                        return Err(CliError::message(format!(
                            "stage failed at position {} ({}): Hub returned duplicate tool_id {}",
                            index + 1,
                            entry.slug,
                            entry.tool_id
                        )));
                    }
                    prepared.entries.push(entry);
                }
                Err(error) => {
                    report_saved(&prepared.entries);
                    let detail = format_cli_detail(&error);
                    let guidance = if is_revision_conflict(&error) {
                        " Run plan again and review the changes."
                    } else if is_retryable_stage_error(&error) {
                        " Retry with the original plan."
                    } else {
                        ""
                    };
                    return Err(CliError::message(format!(
                        "stage failed at position {} ({slug}).{guidance} {detail}",
                        index + 1,
                    )));
                }
            }
        }

        if let Err(error) = out.publish(&prepared) {
            report_saved(&prepared.entries);
            return Err(CliError::message(format!(
                "could not publish prepared file. Retry with the original plan and a new --out path. {error}"
            )));
        }
        runtime.output.print(&prepared)
    }
}

fn report_saved(entries: &[Prepared]) {
    use std::fmt::Write as _;
    let mut notice = String::new();
    for entry in entries {
        let _ = writeln!(
            notice,
            "Staged {} at {} version {} ({})",
            entry.slug, entry.tool_id, entry.tool_version, entry.definition_digest
        );
    }
    efferian_platform::stderr::write_stderr_bounded(&notice, std::time::Duration::from_millis(100));
}
