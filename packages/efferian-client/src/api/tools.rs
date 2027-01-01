use std::num::NonZeroU64;

use efferian_protocol::{
    AccountKind, AccountTarget, ExecutionId, ExecutionState, ExecutionSummary, InvokeKind,
    MAX_OUTPUT_BYTES, MAX_RUNTIME_MS, MAX_WAIT_MS, Outcome, ResultAccess, StoredResult,
    TerminalExecutionState, ToolCandidate, ToolPins, ToolSpec, ToolSummary, UpstreamAccountMode,
    ValidationError, is_sha256_hex, validate_terminal_summary,
};
use reqwest::{Method, StatusCode as Status};

use super::{OK, UPSERT, check_slug};
use crate::{
    AccountExpected, AccountPutRequest, AccountPutResponse, ClientError, ExecutionDetail,
    ExecutionQuery, HubClient, SharedAccount, ToolExpected, ToolPlan, ToolPlanRequest,
    ToolPutRequest, ToolPutResponse, ToolTestRequest, transport::Auth,
};

const SHARED: &[(&str, &str)] = &[("visibility", "shared")];

impl HubClient {
    /// Read shared account metadata. The response never contains credential material.
    pub async fn get_shared_account(&self, slug: &str) -> Result<SharedAccount, ClientError> {
        check_slug(slug)?;
        let request = self
            .request(Method::GET, &["accounts", slug], Auth::PinnedApi)
            .await?
            .query(SHARED);
        let account: SharedAccount = self.json(request, OK).await?;
        if account.slug != slug || !compatible_account(account.target, account.kind) {
            return Err(ClientError::ResponseMismatch("account metadata"));
        }
        Ok(account)
    }

    /// Create a shared account or rotate its credential at an explicit version.
    /// After an uncertain response, read the metadata before choosing another write.
    pub async fn put_shared_account(
        &self,
        slug: &str,
        body: &AccountPutRequest,
    ) -> Result<AccountPutResponse, ClientError> {
        check_slug(slug)?;
        body.validate().map_err(ClientError::InvalidRequest)?;
        let request = self
            .catalog_request(Method::PUT, &["accounts", slug], body)
            .await?
            .query(SHARED);
        let (status, result): (_, AccountPutResponse) =
            self.json_with_status(request, UPSERT).await?;
        let expected_matches = match body.expected {
            AccountExpected::Absent => {
                result.outcome == Outcome::Created
                    && result.account.secret_version == NonZeroU64::MIN
            }
            AccountExpected::Existing {
                account_id,
                secret_version,
            } => {
                result.account.account_id == account_id
                    && match result.outcome {
                        Outcome::Unchanged => result.account.secret_version == secret_version,
                        Outcome::Updated => {
                            secret_version.checked_add(1) == Some(result.account.secret_version)
                        }
                        Outcome::Created => false,
                    }
            }
        };
        if result.account.slug != slug
            || result.account.kind != body.secret.kind()
            || result.account.target != body.target
            || !result.account.available
            || (status == Status::CREATED) != (result.outcome == Outcome::Created)
            || !expected_matches
        {
            return Err(ClientError::ResponseMismatch("account write outcome"));
        }
        Ok(result)
    }

    /// Validate one candidate and resolve its targets without staging or running it.
    pub async fn plan_tool(
        &self,
        slug: &str,
        body: &ToolPlanRequest,
    ) -> Result<ToolPlan, ClientError> {
        check_slug(slug)?;
        validate_candidate_wire(&body.candidate)?;
        let request = self
            .catalog_request(Method::POST, &["tools", slug, "plan"], body)
            .await?;
        let plan: ToolPlan = self.json(request, OK).await?;
        let spec = &body.candidate.definition().spec;
        if plan.slug != slug
            || !plan.expected.predicts(plan.change, plan.proposed_version)
            || !revision_matches(&body.candidate, &plan.pins, &plan.definition_digest)
            || plan.runtime_ms != spec.runtime_ms()
            || !summary_matches(spec, &plan.summary)
        {
            return Err(ClientError::ResponseMismatch("tool plan"));
        }
        Ok(plan)
    }

    /// Stage a revision using the base and dependency pins from the reviewed plan.
    pub async fn put_tool(
        &self,
        slug: &str,
        body: &ToolPutRequest,
    ) -> Result<ToolPutResponse, ClientError> {
        check_slug(slug)?;
        validate_candidate_wire(&body.candidate)?;
        let predicts_any = body
            .expected
            .predicts(Outcome::Created, body.proposed_version)
            || body
                .expected
                .predicts(Outcome::Updated, body.proposed_version)
            || body
                .expected
                .predicts(Outcome::Unchanged, body.proposed_version);
        let pins_ok = match (&body.candidate, &body.pins) {
            (ToolCandidate::Managed { .. }, ToolPins::Managed { node_ids, .. }) => {
                (1..=efferian_protocol::MAX_FIXED_TARGET_NODES).contains(&node_ids.len())
                    && node_ids.windows(2).all(|pair| pair[0] < pair[1])
            }
            (
                ToolCandidate::Upstream {
                    definition,
                    contract_digest: candidate_digest,
                    ..
                },
                ToolPins::Upstream {
                    upstream_id,
                    contract_digest,
                    ..
                },
            ) => {
                contract_digest == candidate_digest
                    && matches!(
                        &definition.spec,
                        ToolSpec::UpstreamRef {
                            upstream_id: spec_id,
                            ..
                        } if spec_id == upstream_id
                    )
            }
            _ => false,
        };
        if !predicts_any || !pins_ok || body.pins.account() != body.candidate.account() {
            return Err(ClientError::InvalidRequest(ValidationError::InvalidField(
                "tool write request",
            )));
        }
        let request = self
            .catalog_request(Method::PUT, &["tools", slug], body)
            .await?;
        let (status, result): (_, ToolPutResponse) = self.json_with_status(request, UPSERT).await?;
        let predicts = |change| body.expected.predicts(change, body.proposed_version);
        // A replay of a committed write can return unchanged only at the
        // version that the original plan predicted.
        let retry = result.outcome == Outcome::Unchanged
            && (predicts(Outcome::Created) || predicts(Outcome::Updated));
        if result.slug != slug
            || result.pins != body.pins
            || matches!(body.expected, ToolExpected::Existing {tool_id, ..} if result.tool_id != tool_id)
            || result.tool_version != body.proposed_version
            || (status == Status::CREATED) != (result.outcome == Outcome::Created)
            || !(predicts(result.outcome) || retry)
            || !revision_matches(&body.candidate, &result.pins, &result.definition_digest)
        {
            return Err(ClientError::ResponseMismatch("tool write outcome"));
        }
        Ok(result)
    }

    /// Execute a specific revision on one node. This can have external effects.
    ///
    /// The client sends at most one POST. Keep the request ID if the outcome is
    /// unclear. A new ID requests a new execution. Inspect the returned state to
    /// distinguish an active test (202) from a terminal result (200).
    pub async fn test_tool(
        &self,
        slug: &str,
        body: &ToolTestRequest,
    ) -> Result<ExecutionDetail, ClientError> {
        check_slug(slug)?;
        check_wait(body.wait_ms.unwrap_or_default())?;
        self.check_identity(body.hub_id, body.history_id)?;
        if i64::try_from(body.tool_version.get()).is_err()
            || !is_sha256_hex(&body.definition_digest)
            || body
                .account
                .is_some_and(|pin| i64::try_from(pin.secret_version.get()).is_err())
        {
            return Err(ClientError::InvalidRequest(ValidationError::InvalidField(
                "tool test request",
            )));
        }
        let request = self
            .catalog_request(Method::POST, &["tools", slug, "test"], body)
            .await?;
        let (status, detail): (_, ExecutionDetail) = self
            .json_with_status(request, &[Status::OK, Status::ACCEPTED])
            .await?;
        let terminal = status == Status::OK;
        self.check_execution(&detail, true)?;
        if detail.state.is_terminal() != terminal
            || detail.origin_history_id != body.history_id
            || detail.caller_principal_id != body.caller_principal_id
            || detail.request_id != body.request_id
            || detail.public_name != slug
            || detail.tool_id != body.tool_id
            || detail.tool_version != body.tool_version
            || detail.definition_digest != body.definition_digest
            || detail.node_id != body.node_id
            || detail.account_id != body.account.map(|pin| pin.account_id)
            || detail.account_kind != body.account.map(|pin| pin.kind)
            || detail.credential_version != body.account.map(|pin| pin.secret_version)
        {
            return Err(ClientError::ResponseMismatch("tool test identity"));
        }
        Ok(detail)
    }

    /// Read a tool test by ID. The default query requests metadata only.
    pub async fn get_execution(
        &self,
        id: ExecutionId,
        query: &ExecutionQuery,
    ) -> Result<ExecutionDetail, ClientError> {
        check_wait(query.wait_ms)?;
        let request = self
            .request(
                Method::GET,
                &["executions", &id.to_string()],
                Auth::PinnedApi,
            )
            .await?
            .query(query);
        let detail: ExecutionDetail = self.json(request, OK).await?;
        self.check_execution(&detail, query.sensitive)?;
        if detail.execution_id != id {
            return Err(ClientError::ResponseMismatch("execution id"));
        }
        Ok(detail)
    }

    fn check_execution(
        &self,
        detail: &ExecutionDetail,
        sensitive: bool,
    ) -> Result<(), ClientError> {
        self.check_identity(detail.hub_id, detail.history_id)?;
        let account_metadata_consistent = (detail.account_id.is_some()
            == detail.account_kind.is_some())
            && (detail.account_id.is_some() == detail.credential_version.is_some());
        let budget_valid = (1..=MAX_RUNTIME_MS).contains(&detail.runtime_ms)
            && detail.max_output_bytes <= MAX_OUTPUT_BYTES
            && detail
                .output_budget
                .stdout_bytes
                .checked_add(detail.output_budget.stderr_bytes)
                == Some(detail.max_output_bytes);
        if detail.invoke_kind != InvokeKind::ToolTest
            || detail.preview_truncated
            || !is_sha256_hex(&detail.definition_digest)
            || !account_metadata_consistent
            || !budget_valid
            || detail.payload.is_some() != (detail.access == ResultAccess::Available)
            || (!sensitive && detail.payload.is_some())
            || (sensitive && detail.access == ResultAccess::Withheld)
            || (detail.access == ResultAccess::Lost) != detail.summary.loss_reason.is_some()
            || (detail.effect_may_have_occurred == Some(false)
                && detail.access != ResultAccess::None)
            || detail.error_code != detail.summary.error_code
            || detail.effect_may_have_occurred != detail.summary.effect_may_have_occurred
        {
            return Err(ClientError::ResponseMismatch("execution metadata"));
        }
        let terminal_state = match detail.state {
            ExecutionState::Accepted | ExecutionState::Running => None,
            ExecutionState::Succeeded => Some(TerminalExecutionState::Succeeded),
            ExecutionState::Failed => Some(TerminalExecutionState::Failed),
            ExecutionState::TimedOut => Some(TerminalExecutionState::TimedOut),
            ExecutionState::Cancelled => Some(TerminalExecutionState::Cancelled),
            ExecutionState::Unknown => Some(TerminalExecutionState::Unknown),
        };
        if let Some(terminal_state) = terminal_state {
            let has_result = matches!(
                detail.access,
                ResultAccess::Available | ResultAccess::Withheld
            );
            if validate_terminal_summary(terminal_state, &detail.summary, has_result).is_err() {
                return Err(ClientError::ResponseMismatch("execution summary"));
            }
            // A succeeded tool test must carry an explicit process exit code 0
            // or HTTP 2xx confirmation (`validate_terminal_summary` already
            // forbids setting both or non-zero/non-2xx values on Succeeded).
            if terminal_state == TerminalExecutionState::Succeeded
                && detail.summary.exit_code.is_none()
                && detail.summary.http_status.is_none()
            {
                return Err(ClientError::ResponseMismatch("execution success status"));
            }
        } else if detail.access != ResultAccess::None
            || detail.summary != ExecutionSummary::default()
        {
            return Err(ClientError::ResponseMismatch("active execution result"));
        }
        match &detail.payload {
            Some(StoredResult::Http { .. })
                if detail.summary.http_status.is_none() || detail.summary.exit_code.is_some() =>
            {
                return Err(ClientError::ResponseMismatch("http payload summary"));
            }
            Some(StoredResult::TextStreams { .. })
                if detail.summary.http_status.is_some()
                    || (detail.state == ExecutionState::Succeeded
                        && detail.summary.exit_code != Some(0)) =>
            {
                return Err(ClientError::ResponseMismatch("text payload summary"));
            }
            Some(StoredResult::JsonValueAndStderr { value, .. })
                if detail.summary.http_status.is_some()
                    || (detail.state == ExecutionState::Succeeded
                        && detail.summary.exit_code != Some(0))
                    || value.is_some() != (detail.state == ExecutionState::Succeeded)
                    || (value.is_some() && detail.summary.stdout_truncated) =>
            {
                return Err(ClientError::ResponseMismatch("json payload summary"));
            }
            _ => {}
        }
        Ok(())
    }
}

fn compatible_account(target: AccountTarget, kind: AccountKind) -> bool {
    matches!(target, AccountTarget::Managed) || kind == AccountKind::HttpAuth
}

fn summary_matches(spec: &ToolSpec, summary: &ToolSummary) -> bool {
    match (spec, summary) {
        (
            _,
            ToolSummary::Managed {
                max_output_bytes,
                output_budget,
            },
        ) => {
            spec.max_output_bytes() == Some(*max_output_bytes)
                && spec.output_budget() == Some(*output_budget)
        }
        (
            ToolSpec::UpstreamRef {
                upstream_tool_name,
                account_mode,
                ..
            },
            ToolSummary::Upstream {
                tool_name,
                account_mode: mode,
                ..
            },
        ) => upstream_tool_name == tool_name && account_mode == mode,
        _ => false,
    }
}

fn validate_candidate_wire(candidate: &ToolCandidate) -> Result<(), ClientError> {
    if candidate
        .account()
        .is_some_and(|pin| i64::try_from(pin.secret_version.get()).is_err())
    {
        return Err(ClientError::InvalidRequest(ValidationError::InvalidField(
            "account secret version",
        )));
    }
    let spec = &candidate.definition().spec;
    if candidate
        .account()
        .is_some_and(|pin| spec.expected_account_kind() != Some(pin.kind))
        || spec.account_id() != candidate.account().map(|pin| pin.account_id)
        || matches!(
            spec,
            ToolSpec::UpstreamRef {
                account_mode: UpstreamAccountMode::SharedAccount,
                shared_account_id: None,
                ..
            }
        )
    {
        return Err(ClientError::InvalidRequest(ValidationError::InvalidAccount));
    }
    match candidate {
        ToolCandidate::Managed { definition, .. } => {
            if matches!(definition.spec, ToolSpec::UpstreamRef { .. }) {
                return Err(ClientError::InvalidRequest(ValidationError::InvalidField(
                    "tool candidate kind",
                )));
            }
        }
        ToolCandidate::Upstream {
            definition,
            contract_digest,
            ..
        } => {
            if !matches!(definition.spec, ToolSpec::UpstreamRef { .. })
                || definition.input_schema.is_some()
                || !is_sha256_hex(contract_digest)
            {
                return Err(ClientError::InvalidRequest(ValidationError::InvalidField(
                    "upstream tool candidate",
                )));
            }
        }
    }
    Ok(())
}

fn revision_matches(candidate: &ToolCandidate, pins: &ToolPins, digest: &str) -> bool {
    let spec = &candidate.definition().spec;
    if pins.account() != candidate.account()
        || spec.account_id() != pins.account().map(|pin| pin.account_id)
    {
        return false;
    }
    match (candidate, pins) {
        (
            ToolCandidate::Managed {
                definition,
                pinned_node_ids,
                ..
            },
            ToolPins::Managed { .. },
        ) => pins
            .fixed_digest(definition, pinned_node_ids.as_deref())
            .is_ok_and(|computed| computed == digest),
        (
            ToolCandidate::Upstream {
                definition,
                contract_digest,
                ..
            },
            ToolPins::Upstream {
                upstream_id,
                contract_digest: selected,
                account,
            },
        ) => {
            // The SDK receives the chosen contract digest, without the provider
            // schemas needed to reconstruct the entire frozen definition.
            matches!(spec, ToolSpec::UpstreamRef { upstream_id: id, .. } if upstream_id == id)
                && definition.validate_structure().is_ok()
                && account.is_none_or(|pin| spec.expected_account_kind() == Some(pin.kind))
                && contract_digest == selected
                && is_sha256_hex(selected)
                && is_sha256_hex(digest)
        }
        _ => false,
    }
}

fn check_wait(wait_ms: u32) -> Result<(), ClientError> {
    if wait_ms > MAX_WAIT_MS {
        return Err(ClientError::InvalidRequest(ValidationError::InvalidField(
            "wait_ms",
        )));
    }
    Ok(())
}
