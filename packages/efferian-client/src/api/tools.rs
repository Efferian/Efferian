use std::num::NonZeroU64;

use bytes::Bytes;
use efferian_protocol::{
    ExecutionId, ExecutionState, ExecutionSummary, InvokeKind, MAX_OUTPUT_BYTES, MAX_RUNTIME_MS,
    MAX_WAIT_MS, Outcome, ResultAccess, StoredResult, TerminalExecutionState, ValidationError,
    encode_api_body, validate_slug, validate_terminal_summary,
};
use reqwest::{Method, RequestBuilder, StatusCode as Status, header::CONTENT_TYPE};
use serde::Serialize;

use super::{OK, UPSERT};
use crate::{
    AccountExpected, AccountPutRequest, AccountPutResponse, ClientError, ExecutionDetail,
    ExecutionQuery, HubClient, SharedAccount, ToolExpected, ToolPlan, ToolPlanRequest,
    ToolPutRequest, ToolPutResponse, ToolTestRequest,
    transport::{Auth, RequestTimeout, decode_json, expect_status},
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
        if account.slug != slug {
            return Err(ClientError::ResponseMismatch);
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
        let request = self
            .tool_request(Method::PUT, &["accounts", slug], body)
            .await?
            .query(SHARED);
        let result: AccountPutResponse = self.json(request, UPSERT).await?;
        let expected_matches = match body.expected {
            AccountExpected::Absent {} => {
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
            || !expected_matches
        {
            return Err(ClientError::ResponseMismatch);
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
        let request = self
            .tool_request(Method::POST, &["tools", slug, "plan"], body)
            .await?;
        let plan: ToolPlan = self.json(request, OK).await?;
        if plan.slug != slug || plan.pins.account != body.candidate.account {
            return Err(ClientError::ResponseMismatch);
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
        let request = self
            .tool_request(Method::PUT, &["tools", slug], body)
            .await?;
        let result: ToolPutResponse = self.json(request, UPSERT).await?;
        let transition_ok = match body.expected {
            ToolExpected::Absent {} => {
                matches!(result.outcome, Outcome::Created | Outcome::Unchanged)
                    && result.tool_version == NonZeroU64::MIN
            }
            ToolExpected::Existing {
                tool_id,
                last_version,
            } => {
                result.tool_id == tool_id
                    && match result.outcome {
                        Outcome::Unchanged => {
                            result.tool_version == last_version
                                || last_version.checked_add(1) == Some(result.tool_version)
                        }
                        Outcome::Updated => {
                            last_version.checked_add(1) == Some(result.tool_version)
                        }
                        Outcome::Created => false,
                    }
            }
        };
        if result.slug != slug || result.pins != body.pins || !transition_ok {
            return Err(ClientError::ResponseMismatch);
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
        let request = self
            .tool_request(Method::POST, &["tools", slug, "test"], body)
            .await?;
        let response = self.send(request, RequestTimeout::Json).await?;
        let response = expect_status(response, &[Status::OK, Status::ACCEPTED]).await?;
        let terminal = response.status() == Status::OK;
        let detail: ExecutionDetail = decode_json(response).await?;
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
            return Err(ClientError::ResponseMismatch);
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
            return Err(ClientError::ResponseMismatch);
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
            return Err(ClientError::ResponseMismatch);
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
                return Err(ClientError::ResponseMismatch);
            }
            // A succeeded tool test must carry an explicit process exit code 0
            // or HTTP 2xx confirmation (`validate_terminal_summary` already
            // forbids setting both or non-zero/non-2xx values on Succeeded).
            if terminal_state == TerminalExecutionState::Succeeded
                && detail.summary.exit_code.is_none()
                && detail.summary.http_status.is_none()
            {
                return Err(ClientError::ResponseMismatch);
            }
        } else if detail.access != ResultAccess::None
            || detail.summary != ExecutionSummary::default()
        {
            return Err(ClientError::ResponseMismatch);
        }
        match &detail.payload {
            Some(StoredResult::Http { .. })
                if detail.summary.http_status.is_none() || detail.summary.exit_code.is_some() =>
            {
                return Err(ClientError::ResponseMismatch);
            }
            Some(StoredResult::TextStreams { .. })
                if detail.summary.http_status.is_some()
                    || (detail.state == ExecutionState::Succeeded
                        && detail.summary.exit_code != Some(0)) =>
            {
                return Err(ClientError::ResponseMismatch);
            }
            Some(StoredResult::JsonValueAndStderr { value, .. })
                if detail.summary.http_status.is_some()
                    || (detail.state == ExecutionState::Succeeded
                        && detail.summary.exit_code != Some(0))
                    || value.is_some() != (detail.state == ExecutionState::Succeeded)
                    || (value.is_some() && detail.summary.stdout_truncated) =>
            {
                return Err(ClientError::ResponseMismatch);
            }
            _ => {}
        }
        Ok(())
    }

    async fn tool_request(
        &self,
        method: Method,
        path: &[&str],
        body: &impl Serialize,
    ) -> Result<RequestBuilder, ClientError> {
        // Check the final JSON byte count before any network call. Keep the
        // zeroizing buffer as the owner of the actual bytes sent to the Hub.
        let bytes = encode_api_body(body).map_err(ClientError::InvalidRequest)?;
        Ok(self
            .request(method, path, Auth::PinnedApi)
            .await?
            .header(CONTENT_TYPE, "application/json")
            .body(Bytes::from_owner(bytes)))
    }
}

fn check_slug(slug: &str) -> Result<(), ClientError> {
    validate_slug(slug).map_err(|_| ClientError::InvalidPathSegment)
}

fn check_wait(wait_ms: u32) -> Result<(), ClientError> {
    if wait_ms > MAX_WAIT_MS {
        return Err(ClientError::InvalidRequest(ValidationError::InvalidField(
            "wait_ms",
        )));
    }
    Ok(())
}
