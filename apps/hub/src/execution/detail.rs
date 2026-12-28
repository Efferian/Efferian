//! One read path for a new test, its replay and an explicit ID lookup.

use std::{num::NonZeroU64, sync::Arc, time::Duration};

use efferian_protocol::{
    ExecutionDetail, ExecutionId, ExecutionSummary, InvokeKind, MAX_WAIT_MS, PrincipalId,
    ResultAccess, ResultStatus, TokenId,
};
use rusqlite::{OptionalExtension, Row, params};
use tokio::{
    sync::{Semaphore, watch},
    time::{Instant, sleep_until},
};

use super::results::{OutputSpec, decode_result_bytes};
use crate::{
    config::Config,
    http::{ApiError, ApiResult, AppState, SlotMap, refresh_admin},
    storage::{
        ExecutionSnapshot, InvokeOutcome, MAX_WORK_BYTES, id, json, opt_id, optional_scalar, scalar,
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
}

impl WaiterLimits {
    #[cfg(test)]
    pub(crate) fn available_permits(&self) -> usize {
        self.global.available_permits()
    }

    pub(crate) fn new(config: &Config) -> Self {
        Self {
            global: Arc::new(Semaphore::new(config.max_concurrent_waiters)),
            per_principal: Arc::new(SlotMap::new(config.max_concurrent_waiters_per_principal)),
        }
    }
}

pub(crate) async fn after_admission(
    state: &AppState,
    credential: &Credential,
    outcome: InvokeOutcome,
    wait_ms: u32,
) -> ApiResult<ExecutionDetail> {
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
) -> ApiResult<ExecutionDetail> {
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
        return Err(ApiError::bad_input().with_extension("path", "/wait_ms".into()));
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

async fn read(
    state: &AppState,
    credential: &Credential,
    execution_id: ExecutionId,
    sensitive: bool,
) -> ApiResult<ExecutionDetail> {
    let proof = credential.clone();
    let clock = Arc::clone(&state.clock);
    let hub_id = *state.storage.hub_id();
    let history_id = *state.storage.history_id();
    let (mut detail, output, sealed) = state.storage.read_snapshot(move |conn| {
        let now = clock.wall_now_ms();
        refresh_admin(conn, &proof, now)?;
        let key = execution_id.to_string();
        let (detail, output) = conn.prepare_cached(
            "SELECT e.origin_history_id, e.caller_principal_id, e.request_id, e.tool_id,
                    e.tool_version, r.definition_digest, e.public_name, e.node_id, e.account_id,
                    a.kind, e.credential_version, e.revision, e.state, e.cancel_requested_at_ms,
                    e.summary_json, e.result_status, e.result_expires_at_ms, t.kind, r.definition_json
             FROM executions e
             JOIN tools t USING(tool_id)
             JOIN tool_revisions r ON r.tool_id = e.tool_id AND r.version = e.tool_version
             LEFT JOIN accounts a ON a.account_id = e.account_id
             WHERE e.execution_id = ?1 AND e.invoke_kind = 'tool_test' AND e.executor_kind = 'node'"
        )?.query_row([&key], |row| {
            let summary: ExecutionSummary = json(row, 14)?;
            let output = OutputSpec::read(row, 17)?;
            let account_id = opt_id(row, 8)?;
            let detail = ExecutionDetail {
                hub_id,
                history_id,
                origin_history_id: id(row, 0)?,
                caller_principal_id: id(row, 1)?,
                request_id: id(row, 2)?,
                execution_id,
                invoke_kind: InvokeKind::ToolTest,
                tool_id: id(row, 3)?,
                tool_version: version(row, 4)?,
                definition_digest: row.get(5)?,
                public_name: row.get(6)?,
                node_id: id(row, 7)?,
                account_id,
                account_kind: optional_scalar(row, 9)?,
                credential_version: account_id.map(|_| version(row, 10)).transpose()?,
                runtime_ms: output.runtime_ms,
                max_output_bytes: output.max_output_bytes,
                output_budget: output.budget,
                revision: row.get(11)?,
                state: scalar(row, 12)?,
                error_code: summary.error_code.clone(),
                effect_may_have_occurred: summary.effect_may_have_occurred,
                cancel_requested_at_ms: row.get(13)?,
                summary,
                access: access(scalar(row, 15)?, row.get::<_, i64>(16)? <= now, sensitive),
                payload: None,
                preview_truncated: false,
            };
            Ok((detail, output))
        }).optional()?.ok_or_else(ApiError::not_found)?;

        // This is a separate statement so metadata reads never select the blob.
        let sealed = if detail.access == ResultAccess::Available {
            Some(
                conn.prepare_cached(
                    "SELECT sealed_result_blob FROM executions WHERE execution_id = ?1 AND result_bytes <= ?2"
                )?
                .query_row(params![key, MAX_WORK_BYTES], |row| row.get::<_, Vec<u8>>(0))?,
            )
        } else {
            None
        };
        Ok::<_, ApiError>((detail, output, sealed))
    }).await?;

    if let Some(sealed) = sealed {
        let aad = ExecutionAad {
            execution_id,
            caller_principal_id: detail.caller_principal_id,
        };
        let state_flag = detail.state;
        let payload = if sealed.len() < crate::vault::CRYPTO_OFFLOAD_BYTES {
            let plaintext = state.vault.open_execution(&aad, &sealed)?;
            decode_result_bytes(&plaintext, output, state_flag).map_err(|_| ApiError::internal())?
        } else {
            let vault = Arc::clone(&state.vault);
            state
                .run_cpu(move || {
                    let plaintext = vault.open_execution(&aad, &sealed)?;
                    decode_result_bytes(&plaintext, output, state_flag)
                        .map_err(|_| ApiError::internal())
                })
                .await??
        };

        // Opening and parsing can yield. Recheck both the caller and retention
        // before disclosure, including TTL expiry before the next GC pass.
        let proof = credential.clone();
        let clock = Arc::clone(&state.clock);
        let (revision, summary, current) = state.storage.read_snapshot(move |conn| {
            let now = clock.wall_now_ms();
            refresh_admin(conn, &proof, now)?;
            conn.prepare_cached(
                "SELECT revision, summary_json, result_status, result_expires_at_ms FROM executions
                 WHERE execution_id = ?1 AND invoke_kind = 'tool_test' AND executor_kind = 'node'"
            )?.query_row([execution_id.to_string()], |row| {
                Ok((row.get(0)?, json(row, 1)?, access(scalar(row, 2)?, row.get::<_, i64>(3)? <= now, true)))
            }).optional()?.ok_or_else(ApiError::not_found)
        }).await?;
        detail.access = current;
        detail.revision = revision;
        detail.summary = summary;
        if current == ResultAccess::Available {
            detail.payload = Some(payload);
        }
    }
    Ok(detail)
}

#[cfg(test)]
mod tests;
