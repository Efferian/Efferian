//! One read path for a new test, its replay and an explicit ID lookup.

use std::{num::NonZeroU64, sync::Arc, time::Duration};

use axum::{
    body::Bytes,
    response::{IntoResponse, Response},
};
use efferian_protocol::{
    AccountId, AccountKind, ExecutionDetail, ExecutionId, ExecutionState, ExecutionSummary,
    HistoryId, HubId, InvokeKind, MAX_API_BODY_BYTES, MAX_TOOL_DEFINITION_BYTES, MAX_WAIT_MS,
    NodeId, PrincipalId, RequestId, ResultAccess, ResultStatus, TokenId, ToolId, ToolKind,
    ValidationError,
};
use http::{StatusCode, header::CONTENT_TYPE};
use rusqlite::{OptionalExtension, Row, params};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    time::{Instant, sleep_until},
};

use super::results::{OutputSpec, serialize_detail_with_payload};
use crate::{
    config::Config,
    http::{ApiError, ApiResult, AppState, SlotMap, refresh_admin},
    storage::{
        ExecutionSnapshot, InvokeOutcome, MAX_WORK_BYTES, id, opt_id, optional_scalar, scalar,
    },
    vault::{ExecutionAad, auth::VerifiedCredential},
};

type Credential = VerifiedCredential<TokenId>;
type Waiter = watch::Receiver<ExecutionSnapshot>;

/// Count actual observers, independently of the storage actor's subscription queue.
#[derive(Clone)]
pub(crate) struct WaiterLimits {
    global: Arc<Semaphore>,
    per_principal: Arc<SlotMap<PrincipalId>>,
    #[cfg(test)]
    detail_progress: watch::Sender<(usize, usize)>,
}

impl WaiterLimits {
    #[cfg(test)]
    pub(crate) fn available_permits(&self) -> usize {
        self.global.available_permits()
    }

    #[cfg(test)]
    pub(crate) fn subscribe_detail_progress(&self) -> watch::Receiver<(usize, usize)> {
        self.detail_progress.subscribe()
    }

    pub(crate) fn new(config: &Config) -> Self {
        Self {
            global: Arc::new(Semaphore::new(config.max_concurrent_waiters)),
            per_principal: Arc::new(SlotMap::new(config.max_concurrent_waiters_per_principal)),
            #[cfg(test)]
            detail_progress: watch::channel((0, 0)).0,
        }
    }
}

pub(crate) struct DetailResponse {
    state: ExecutionState,
    body: Bytes,
}

impl DetailResponse {
    pub(crate) fn state(&self) -> ExecutionState {
        self.state
    }

    pub(crate) fn into_json_response(self, status: StatusCode) -> Response {
        (status, [(CONTENT_TYPE, "application/json")], self.body).into_response()
    }

    #[cfg(test)]
    pub(crate) fn body(&self) -> &[u8] {
        &self.body
    }
}

pub(crate) async fn after_admission(
    state: &AppState,
    credential: &Credential,
    outcome: InvokeOutcome,
    wait_ms: u32,
) -> ApiResult<DetailResponse> {
    if !outcome.snapshot.state.is_terminal() {
        wait(
            state,
            credential,
            outcome.execution_id,
            wait_ms,
            outcome.waiter,
        )
        .await?;
    }
    read(state, credential, outcome.execution_id, true).await
}

pub(crate) async fn get(
    state: &AppState,
    credential: &Credential,
    execution_id: ExecutionId,
    wait_ms: u32,
    sensitive: bool,
) -> ApiResult<DetailResponse> {
    wait(state, credential, execution_id, wait_ms, None).await?;
    read(state, credential, execution_id, sensitive).await
}

async fn wait(
    state: &AppState,
    credential: &Credential,
    execution_id: ExecutionId,
    wait_ms: u32,
    waiter: Option<Waiter>,
) -> ApiResult<()> {
    if wait_ms > MAX_WAIT_MS {
        return Err(ApiError::bad_input()
            .with_extension("path", "/wait_ms".into())
            .with_validation_error(ValidationError::InvalidField("wait_ms")));
    }
    if wait_ms == 0 || !state.is_accepting() {
        return Ok(());
    }

    // Subscribe before the opening snapshot so a concurrent revocation cannot
    // fall between a successful check and registration of the observer.
    let mut shutdown = state.shutdown_receiver();
    let mut revocations = state.storage.subscribe_revocations()?;
    let deadline = Instant::now() + Duration::from_millis(wait_ms.into());
    let proof = credential.clone();
    let clock = Arc::clone(&state.clock);
    let (active, principal, expiry) = state.storage.read_snapshot(move |conn| {
        let ctx = refresh_admin(conn, &proof, clock.wall_now_ms())?;
        let active: bool = conn.prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM executions WHERE execution_id = ?1
             AND invoke_kind = 'tool_test' AND executor_kind = 'node' AND state IN ('accepted', 'running'))"
        )?.query_row([execution_id.to_string()], |row| row.get(0))?;
        Ok::<_, ApiError>((active, ctx.caller.principal_id, ctx.token.expires_at_ms))
    }).await?;
    if !active {
        return Ok(());
    }
    let Ok(_global) = state.waiters.global.try_acquire() else {
        return Ok(());
    };
    let Ok(_principal) = state.waiters.per_principal.reserve(principal) else {
        return Ok(());
    };

    let terminal = async {
        let mut receiver = match waiter {
            Some(receiver) => receiver,
            None => match state.storage.subscribe_waiter(execution_id).await {
                Ok(Some(receiver)) => receiver,
                // Missing, closed or saturated subscriptions use one fresh read.
                _ => return,
            },
        };
        // wait_for inspects the current value first, including on closed channels.
        let _ = receiver
            .wait_for(|snapshot| snapshot.state.is_terminal())
            .await;
    };
    let wait_deadline = deadline;
    let next_deadline = |now_ms: i64| match expiry {
        Some(expires_at) => {
            let remaining = expires_at.saturating_sub(now_ms).max(0) as u64;
            wait_deadline
                .min(Instant::now() + Duration::from_millis(remaining.min(u64::from(wait_ms))))
        }
        None => wait_deadline,
    };
    let timeout = sleep_until(next_deadline(state.clock.wall_now_ms()));
    tokio::pin!(terminal, timeout);
    loop {
        tokio::select! {
            biased;
            _ = shutdown.wait_for(|stopped| *stopped) => break,
            () = &mut timeout => {
                let now_ms = state.clock.wall_now_ms();
                if Instant::now() >= wait_deadline || expiry.is_some_and(|exp| now_ms >= exp) {
                    break;
                }
                timeout.as_mut().reset(next_deadline(now_ms));
            }
            () = &mut terminal => break,
            event = revocations.recv() => {
                if event.map_or(true, |s| s.affects_identity(principal, credential.id())) {
                    break;
                }
            }
        }
    }
    Ok(())
}

fn access(status: ResultStatus, expired: bool, sensitive: bool) -> ResultAccess {
    match status {
        ResultStatus::Available if expired => ResultAccess::Expired,
        ResultStatus::Available if !sensitive => ResultAccess::Withheld,
        ResultStatus::Available => ResultAccess::Available,
        ResultStatus::None => ResultAccess::None,
        ResultStatus::Expired => ResultAccess::Expired,
        ResultStatus::Lost => ResultAccess::Lost,
    }
}

fn version(row: &Row<'_>, column: usize) -> rusqlite::Result<NonZeroU64> {
    NonZeroU64::new(row.get(column)?).ok_or(rusqlite::Error::IntegralValueOutOfRange(column, 0))
}

struct RawDetail {
    hub_id: HubId,
    history_id: HistoryId,
    origin_history_id: HistoryId,
    caller_principal_id: PrincipalId,
    request_id: RequestId,
    execution_id: ExecutionId,
    tool_id: ToolId,
    tool_version: NonZeroU64,
    definition_digest: String,
    public_name: String,
    node_id: NodeId,
    account_id: Option<AccountId>,
    account_kind: Option<AccountKind>,
    credential_version: Option<NonZeroU64>,
    revision: u64,
    state: ExecutionState,
    cancel_requested_at_ms: Option<i64>,
    raw_summary: String,
    access: ResultAccess,
    tool_kind: ToolKind,
    raw_definition: String,
}

impl RawDetail {
    fn parse(self) -> ApiResult<(ExecutionDetail, OutputSpec)> {
        let summary: ExecutionSummary =
            serde_json::from_str(&self.raw_summary).map_err(|_| ApiError::internal())?;
        let output = OutputSpec::parse(self.tool_kind, &self.raw_definition)
            .map_err(|()| ApiError::internal())?;
        let detail = ExecutionDetail {
            hub_id: self.hub_id,
            history_id: self.history_id,
            origin_history_id: self.origin_history_id,
            caller_principal_id: self.caller_principal_id,
            request_id: self.request_id,
            execution_id: self.execution_id,
            invoke_kind: InvokeKind::ToolTest,
            tool_id: self.tool_id,
            tool_version: self.tool_version,
            definition_digest: self.definition_digest,
            public_name: self.public_name,
            node_id: self.node_id,
            account_id: self.account_id,
            account_kind: self.account_kind,
            credential_version: self.credential_version,
            runtime_ms: output.runtime_ms,
            max_output_bytes: output.max_output_bytes,
            output_budget: output.budget,
            revision: self.revision,
            state: self.state,
            error_code: summary.error_code.clone(),
            effect_may_have_occurred: summary.effect_may_have_occurred,
            cancel_requested_at_ms: self.cancel_requested_at_ms,
            summary,
            access: self.access,
            payload: None,
            preview_truncated: false,
        };
        Ok((detail, output))
    }
}

struct HeldDetail<T> {
    value: T,
    _permit: Option<OwnedSemaphorePermit>,
}

async fn read(
    state: &AppState,
    credential: &Credential,
    execution_id: ExecutionId,
    sensitive: bool,
) -> ApiResult<DetailResponse> {
    // Bound concurrent sensitive payload reads without aborting graceful-shutdown
    // drains of already-admitted executions or active long-poll waiters.
    let permit = if sensitive {
        Some(
            Arc::clone(&state.catalog_reads)
                .acquire_owned()
                .await
                .map_err(|_| ApiError::internal())?,
        )
    } else {
        None
    };
    let proof = credential.clone();
    let clock = Arc::clone(&state.clock);
    let hub_id = *state.storage.hub_id();
    let history_id = *state.storage.history_id();
    let held = state
        .storage
        .read_snapshot(move |conn| {
            let now = clock.wall_now_ms();
            refresh_admin(conn, &proof, now)?;
            let key = execution_id.to_string();
            let (raw_detail, raw_summary, raw_definition) = conn.prepare_cached(
            "SELECT e.origin_history_id, e.caller_principal_id, e.request_id, e.tool_id,
                    e.tool_version, r.definition_digest, e.public_name, e.node_id, e.account_id,
                    a.kind, e.credential_version, e.revision, e.state, e.cancel_requested_at_ms,
                    CASE WHEN octet_length(e.summary_json) <= ?2 THEN e.summary_json END,
                    e.result_status, e.result_expires_at_ms, t.kind,
                    CASE WHEN octet_length(r.definition_json) <= ?3 THEN r.definition_json END
             FROM executions e
             JOIN tools t USING(tool_id)
             JOIN tool_revisions r ON r.tool_id = e.tool_id AND r.version = e.tool_version
             LEFT JOIN accounts a ON a.account_id = e.account_id
             WHERE e.execution_id = ?1 AND e.invoke_kind = 'tool_test' AND e.executor_kind = 'node'"
        )?.query_row(params![&key, MAX_API_BODY_BYTES, MAX_TOOL_DEFINITION_BYTES], |row| {
            let account_id = opt_id(row, 8)?;
            let raw_summary: Option<String> = row.get(14)?;
            let raw_definition: Option<String> = row.get(18)?;
            let raw = RawDetail {
                hub_id,
                history_id,
                origin_history_id: id(row, 0)?,
                caller_principal_id: id(row, 1)?,
                request_id: id(row, 2)?,
                execution_id,
                tool_id: id(row, 3)?,
                tool_version: version(row, 4)?,
                definition_digest: row.get(5)?,
                public_name: row.get(6)?,
                node_id: id(row, 7)?,
                account_id,
                account_kind: optional_scalar(row, 9)?,
                credential_version: account_id.map(|_| version(row, 10)).transpose()?,
                revision: row.get(11)?,
                state: scalar(row, 12)?,
                cancel_requested_at_ms: row.get(13)?,
                raw_summary: String::new(),
                access: access(scalar(row, 15)?, row.get::<_, i64>(16)? <= now, sensitive),
                tool_kind: scalar(row, 17)?,
                raw_definition: String::new(),
            };
            Ok((raw, raw_summary, raw_definition))
        }).optional()?.ok_or_else(ApiError::not_found)?;
            let raw_detail = RawDetail {
                raw_summary: raw_summary.ok_or_else(ApiError::internal)?,
                raw_definition: raw_definition.ok_or_else(ApiError::internal)?,
                ..raw_detail
            };

            // This is a separate statement so metadata reads never select the blob.
            let sealed = if raw_detail.access == ResultAccess::Available {
                let blob: Option<Vec<u8>> = conn
                    .prepare_cached(
                        "SELECT CASE WHEN typeof(sealed_result_blob) = 'blob'
                              AND octet_length(sealed_result_blob) <= ?2
                             THEN sealed_result_blob END
                 FROM executions WHERE execution_id = ?1 AND result_bytes <= ?2",
                    )?
                    .query_row(params![key, MAX_WORK_BYTES], |row| row.get(0))?;
                Some(blob.ok_or_else(ApiError::internal)?)
            } else {
                None
            };
            Ok::<_, ApiError>(HeldDetail {
                value: (raw_detail, sealed),
                _permit: permit,
            })
        })
        .await?;

    let HeldDetail {
        value: (raw_detail, sealed),
        _permit: permit,
    } = held;
    let parse_bytes = raw_detail
        .raw_definition
        .len()
        .saturating_add(raw_detail.raw_summary.len());
    let held_parsed = if parse_bytes >= crate::http::JSON_OFFLOAD_BYTES {
        let held_raw = HeldDetail {
            value: (raw_detail, sealed),
            _permit: permit,
        };
        state
            .run_cpu(move || {
                let permit = held_raw._permit;
                let (raw_detail, sealed) = held_raw.value;
                let (detail, output) = raw_detail.parse()?;
                Ok::<_, ApiError>(HeldDetail {
                    value: (detail, output, sealed),
                    _permit: permit,
                })
            })
            .await??
    } else {
        let (detail, output) = raw_detail.parse()?;
        HeldDetail {
            value: (detail, output, sealed),
            _permit: permit,
        }
    };
    let _permit = held_parsed._permit;
    let (detail, output, sealed) = held_parsed.value;

    if let Some(sealed) = sealed {
        let aad = ExecutionAad {
            execution_id,
            caller_principal_id: detail.caller_principal_id,
        };
        let state_flag = detail.state;
        let recheck = || {
            let proof = credential.clone();
            let clock = Arc::clone(&state.clock);
            state.storage.read_snapshot(move |conn| {
                let now = clock.wall_now_ms();
                refresh_admin(conn, &proof, now)?;
                let (revision, raw_summary, current): (u64, Option<String>, ResultAccess) = conn
                    .prepare_cached(
                        "SELECT revision,
                                CASE WHEN octet_length(summary_json) <= ?2 THEN summary_json END,
                                result_status, result_expires_at_ms
                         FROM executions
                         WHERE execution_id = ?1 AND invoke_kind = 'tool_test' AND executor_kind = 'node'",
                    )?
                    .query_row(params![execution_id.to_string(), MAX_API_BODY_BYTES], |row| {
                        Ok((
                            row.get::<_, u64>(0)?,
                            row.get(1)?,
                            access(scalar(row, 2)?, row.get::<_, i64>(3)? <= now, true),
                        ))
                    })
                    .optional()?
                    .ok_or_else(ApiError::not_found)?;
                let raw_summary = raw_summary.ok_or_else(ApiError::internal)?;
                Ok::<_, ApiError>((revision, raw_summary, current))
            })
        };

        // Decrypt, validate/serialize directly into a `ZeroizingBytes` buffer
        // (avoiding a multi-megabyte `serde_json::Value` AST for JSON outputs),
        // and drop plaintext before the post-decrypt recheck on BOTH inline
        // (< 4 KiB) and CPU-offloaded (>= 4 KiB) paths.
        let offload = sealed.len() >= crate::http::JSON_OFFLOAD_BYTES;
        let sealed = Arc::new(sealed);
        let mut metadata = detail.clone();
        let mut candidate = detail;
        for attempt in 0..2 {
            let expected_revision = candidate.revision;
            let vault = Arc::clone(&state.vault);
            let sealed_ref = Arc::clone(&sealed);
            let build = move || {
                let plaintext = vault.open_execution(&aad, &sealed_ref)?;
                let bytes =
                    serialize_detail_with_payload(&candidate, &plaintext, output, state_flag)
                        .map_err(|_| ApiError::internal())?;
                drop(plaintext);
                Ok::<_, ApiError>(bytes)
            };
            let pre_serialized = if offload {
                #[cfg(test)]
                state
                    .waiters
                    .detail_progress
                    .send_modify(|(offloads, _)| *offloads += 1);
                state.run_cpu(build).await??
            } else {
                build()?
            };

            // Opening and parsing can yield. Recheck both the caller and
            // retention after every attempt before disclosure, including TTL
            // expiry before the next GC pass.
            let (revision, raw_summary, current) = recheck().await?;
            let summary: ExecutionSummary = if raw_summary.len() >= crate::http::JSON_OFFLOAD_BYTES
            {
                state
                    .run_cpu(move || {
                        serde_json::from_str(&raw_summary).map_err(|_| ApiError::internal())
                    })
                    .await??
            } else {
                serde_json::from_str(&raw_summary).map_err(|_| ApiError::internal())?
            };
            #[cfg(test)]
            if offload {
                state
                    .waiters
                    .detail_progress
                    .send_modify(|(_, rechecks)| *rechecks += 1);
            }
            if current == ResultAccess::Available && revision == expected_revision {
                return Ok(DetailResponse {
                    state: state_flag,
                    body: Bytes::from_owner(pre_serialized),
                });
            }
            drop(pre_serialized);
            metadata.access = current;
            metadata.revision = revision;
            metadata.error_code = summary.error_code.clone();
            metadata.effect_may_have_occurred = summary.effect_may_have_occurred;
            metadata.summary = summary;
            if current != ResultAccess::Available {
                let body = serde_json::to_vec(&metadata).map_err(|_| ApiError::internal())?;
                return Ok(DetailResponse {
                    state: state_flag,
                    body: Bytes::from(body),
                });
            }
            if attempt == 0 {
                candidate = metadata.clone();
            } else {
                break;
            }
        }
        return Err(ApiError::overloaded());
    }
    let body = serde_json::to_vec(&detail).map_err(|_| ApiError::internal())?;
    Ok(DetailResponse {
        state: detail.state,
        body: Bytes::from(body),
    })
}

#[cfg(test)]
mod tests;
