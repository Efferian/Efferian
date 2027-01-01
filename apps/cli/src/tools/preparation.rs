use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    num::NonZeroU64,
    path::PathBuf,
};

use clap::Args;
use efferian_protocol::{
    AccountTarget, DEFAULT_INLINE_WAIT_MS, DEFAULT_UPSTREAM_HARD_TIMEOUT_MS, EgressPolicy,
    MAX_RUNTIME_MS, Outcome, PrincipalId, RequestId, ToolCandidate, ToolExpected, ToolId, ToolPins,
    ToolPlanRequest, ToolPutRequest, ToolSummary, ToolTestRequest, Upstream, UpstreamContract,
};

use super::{
    accounts::SharedAccounts,
    artifacts::{Destination, Document, Planned, Prepared, managed_review_digest, review_digest},
    check_body,
    upstreams::CONTEXT_APPROVAL,
};
use crate::{
    CliError, Result, Runtime,
    source::{self, FrozenOperation, Operation, OperationBody},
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
        let entries =
            inspect_deployment(runtime, snapshot.operations, false, |_, entry, _| Ok(entry))
                .await?;
        let plan = Document::new(
            &runtime.context,
            &self.file,
            snapshot.fingerprint,
            entries,
            &out,
        )?;
        plan.check_size()?;
        // A failed review output (such as EPIPE) must not leave a plan file on disk.
        runtime.output.print(&plan)?;
        out.publish(&plan)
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

// Read each selected upstream once, even when its operations are interleaved.
// Release the full catalog before fetching the next. Artifacts and writes
// always follow the original deployment order.
async fn inspect_deployment<T>(
    runtime: &Runtime,
    operations: Vec<FrozenOperation>,
    staging: bool,
    mut capture: impl FnMut(usize, Planned, ToolCandidate) -> Result<T>,
) -> Result<Vec<T>> {
    let mut groups = BTreeMap::new();
    for (index, mut operation) in operations.into_iter().enumerate() {
        groups
            .entry(operation.upstream.take())
            .or_insert_with(Vec::new)
            .push((index, operation));
    }
    let mut entries = Vec::new();
    let mut accounts = SharedAccounts::default();
    let mut tools = BTreeSet::new();
    let mut upstreams = BTreeSet::new();
    for (upstream, members) in groups {
        let catalog = if let Some(slug) = upstream {
            let detail = runtime
                .client
                .get_upstream(&slug)
                .await
                .map_err(|error| CliError::message(format!("upstream {slug}: {error}")))?;
            if !detail.upstream.available {
                return Err(CliError::message(format!("upstream {slug} is unavailable")));
            }
            if !upstreams.insert(detail.upstream.upstream_id) {
                return Err(CliError::message(format!(
                    "upstream {slug}: Hub returned a duplicate upstream_id {}",
                    detail.upstream.upstream_id
                )));
            }
            if !detail.upstream.context_approved {
                crate::support::write_stderr_safe(&format!(
                    "Publication is blocked for upstream {slug} (context_approved=false). {CONTEXT_APPROVAL}\n"
                ));
            }
            Some(detail)
        } else {
            None
        };
        let indexed: Option<(Upstream, HashMap<String, UpstreamContract>)> =
            catalog.map(|detail| {
                let map = detail
                    .tools
                    .into_iter()
                    .map(|entry| (entry.tool.name.clone(), entry))
                    .collect();
                (detail.upstream, map)
            });
        for (index, frozen) in members {
            let operation = frozen.decode()?;
            let slug = operation.slug.clone();
            let (entry, candidate) = inspect(runtime, &mut accounts, operation, indexed.as_ref())
                .await
                .map_err(|error| format_inspect_error(&slug, error, staging))?;
            if let ToolExpected::Existing { tool_id, .. } = entry.expected
                && !tools.insert(tool_id)
            {
                return Err(CliError::message(format!(
                    "{slug}: Hub returned duplicate tool_id {tool_id}"
                )));
            }
            entries.push((index, capture(index, entry, candidate)?));
        }
    }
    entries.sort_unstable_by_key(|(index, _)| *index);
    Ok(entries.into_iter().map(|(_, entry)| entry).collect())
}

async fn inspect(
    runtime: &Runtime,
    accounts: &mut SharedAccounts,
    operation: Operation,
    catalog: Option<&(Upstream, HashMap<String, UpstreamContract>)>,
) -> Result<(Planned, ToolCandidate)> {
    let Operation {
        slug,
        account,
        body,
        summary,
    } = operation;
    let pin = if let Some(name) = &account {
        let target = match catalog {
            Some((upstream, _)) => AccountTarget::Upstream {
                upstream_id: upstream.upstream_id,
            },
            None => AccountTarget::Managed,
        };
        Some(
            accounts
                .resolve(runtime, name, body.account_kind(), target)
                .await?,
        )
    } else {
        None
    };
    let (candidate, example_digest, contract) = match (body, catalog) {
        (OperationBody::Managed(mut source), None) => {
            source
                .definition
                .spec
                .set_account_id(pin.map(|account| account.account_id))
                .map_err(|_| CliError::message("invalid account reference"))?;
            (
                ToolCandidate::Managed {
                    definition: source.definition,
                    example: source.example,
                    pinned_node_ids: source.pinned_node_ids,
                    account: pin,
                },
                Some(source.example_digest),
                None,
            )
        }
        (OperationBody::Upstream(source), Some((upstream, tools))) => {
            let upstream_id = upstream.upstream_id;
            let selected = tools.get(&source.tool_name).ok_or_else(|| {
                CliError::message("selected method is absent from the upstream catalog")
            })?;
            (
                source.candidate(upstream_id, selected.contract_digest.clone(), pin),
                None,
                Some((upstream, selected)),
            )
        }
        _ => return Err(CliError::message("inconsistent operation source")),
    };
    let request = ToolPlanRequest { candidate };
    let plan = runtime.client.plan_tool(&slug, &request).await?;
    let candidate = request.candidate;
    let inconsistent = || CliError::message("inconsistent plan response");
    // The SDK validates the complete managed revision. For an upstream
    // reference, only this caller has the catalog used to select the method.
    let (context_approved, review_digest) = match (contract, &plan.summary) {
        (None, ToolSummary::Managed { .. }) => {
            (None, managed_review_digest(candidate.definition())?)
        }
        (
            Some((service, selected)),
            ToolSummary::Upstream {
                context_approved, ..
            },
        ) if service.context_approved == *context_approved => {
            let frozen = candidate
                .definition()
                .freeze_revision(
                    Some((service.upstream_id, &selected.tool)),
                    MAX_RUNTIME_MS,
                    DEFAULT_UPSTREAM_HARD_TIMEOUT_MS,
                    &EgressPolicy::default(),
                )
                .map_err(|_| inconsistent())?;
            if frozen.definition_digest().map_err(|_| inconsistent())? != plan.definition_digest {
                return Err(inconsistent());
            }
            let fields = frozen
                .review_fields(Some(service))
                .map_err(|_| inconsistent())?;
            let digest = review_digest(
                frozen.input_schema_sha256(),
                frozen.definition().spec.runtime_ms(),
                frozen.definition().spec.max_output_bytes(),
                &fields.details,
                &fields.field_digests,
            )?;
            (Some(*context_approved), digest)
        }
        _ => return Err(inconsistent()),
    };
    Ok((
        Planned {
            slug,
            account,
            example_digest,
            context_approved,
            summary,
            review_digest,
            definition_digest: plan.definition_digest,
            pins: plan.pins,
            expected: plan.expected,
            change: plan.change,
            proposed_version: plan.proposed_version,
        },
        candidate,
    ))
}

impl Planned {
    // A previous attempt may already have reached the reviewed revision.
    // In that case the fresh plan says unchanged. Keep the original write
    // condition even when the acknowledgement of a creation was lost.
    fn allows(&self, current: &Self) -> bool {
        let same_base = self.expected == current.expected && self.change == current.change;
        let reached = current.change == Outcome::Unchanged
            && match (self.expected, current.expected) {
                (ToolExpected::Absent, ToolExpected::Existing { .. }) => true,
                (
                    ToolExpected::Existing {
                        tool_id: original, ..
                    },
                    ToolExpected::Existing { tool_id, .. },
                ) => original == tool_id,
                _ => false,
            };
        (same_base || reached)
            && self.expected.predicts(self.change, self.proposed_version)
            && self.slug == current.slug
            && self.account == current.account
            && self.example_digest == current.example_digest
            && self.context_approved == current.context_approved
            && self.summary == current.summary
            && self.definition_digest == current.definition_digest
            && self.review_digest == current.review_digest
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
            review_digest: observed.review_digest.clone(),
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
        let mut known_existing_ids = BTreeMap::new();
        // IDs have fixed widths. Use the longest principal prefix and the
        // reviewed version to check the full wire costs before any write.
        let caller_principal_id = PrincipalId::new_user();
        let request_id = RequestId::new();
        let writes = inspect_deployment(
            runtime,
            snapshot.operations,
            true,
            |index, observed, candidate| {
                let reviewed = &plan.entries[index];
                if !reviewed.allows(&observed) {
                    return Err(CliError::message(format!(
                        "{}: the deployment or its dependencies changed. Review a new plan",
                        observed.slug
                    )));
                }
                if let ToolExpected::Existing { tool_id, .. } = observed.expected {
                    known_existing_ids.insert(tool_id, observed.slug.clone());
                }
                let request = ToolPutRequest {
                    candidate,
                    expected: reviewed.expected,
                    pins: reviewed.pins.clone(),
                    proposed_version: reviewed.proposed_version,
                };
                check_body(&observed.slug, "stage", &request)?;
                let request_json = serde_json::to_vec(&request)?;
                if let ToolCandidate::Managed { example, .. } = request.candidate {
                    let ToolPins::Managed { node_ids, account } = &observed.pins else {
                        return Err(CliError::message("invalid managed pins"));
                    };
                    let test = ToolTestRequest {
                        hub_id: runtime.context.hub_id,
                        history_id: runtime.context.history_id,
                        caller_principal_id,
                        request_id,
                        tool_id: ToolId::new(),
                        tool_version: reviewed.proposed_version,
                        definition_digest: observed.definition_digest.clone(),
                        node_id: *node_ids
                            .first()
                            .ok_or_else(|| CliError::message("missing node"))?,
                        account: *account,
                        arguments: example,
                        wait_ms: Some(DEFAULT_INLINE_WAIT_MS),
                    };
                    check_body(&observed.slug, "test", &test)?;
                }
                Ok(Write {
                    observed,
                    request_json,
                })
            },
        )
        .await?;
        drop(plan);
        let preview_entries = writes
            .iter()
            .map(|write| {
                Write::reference(
                    &write.observed,
                    ToolId::new(),
                    write.observed.proposed_version,
                )
            })
            .collect();

        let mut prepared = Document::new(
            &runtime.context,
            &self.input.file,
            snapshot.fingerprint,
            preview_entries,
            &out,
        )?;
        prepared.check_size()?;
        prepared.entries.clear();
        let mut seen_tool_ids = BTreeSet::new();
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

        if let Err(error) = prepared.seal().and_then(|()| out.publish(&prepared)) {
            report_saved(&prepared.entries);
            return Err(CliError::message(format!(
                "could not publish prepared file. Retry with the original plan and a new --out path. {error}"
            )));
        }
        let digest = prepared.prepared_digest().unwrap_or("unknown");
        runtime.output.print(&prepared).map_err(|error| {
            CliError::message(format!(
                "staged revisions were saved to {:?} ({digest}), but output failed: {error}",
                self.input.out
            ))
        })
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
    crate::support::write_stderr_safe(&notice);
}
