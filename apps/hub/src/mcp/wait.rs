use std::{future::pending, time::Duration};

use efferian_protocol::ExecutionId;
use http::StatusCode;
use rmcp::model::ProgressNotificationParam;
use tokio::{
    sync::{broadcast::error::TryRecvError, watch},
    time::{Instant, MissedTickBehavior},
};
use tokio_util::sync::CancellationToken;

use crate::execution::{
    invoke::AdmittedExecution,
    state::{ExecutionDetail, ReadViewError, Sensitive, read_view, render_detail},
};
use crate::http::{ApiError, AppState};
use crate::storage::{
    ExecutionSnapshot, RevocationReason, RevocationSignal, RevocationWatch, StorageError,
};

use super::{Context, RouteContext, ToolFailure, internal, revoked};

const PROGRESS_PERIOD: Duration = Duration::from_secs(5);

pub(super) async fn execution_detail(
    state: &AppState,
    route: &RouteContext,
    ctx: &Context,
    id: ExecutionId,
    wait_ms: u64,
    sensitive: Sensitive,
    admission: Option<AdmittedExecution>,
) -> Result<ExecutionDetail, ToolFailure> {
    let mut access = if wait_ms == 0 {
        None
    } else {
        Some(wait_for_result(state, route, ctx, id, wait_ms, admission).await?)
    };
    if let Some(access) = access.as_mut() {
        access.drain(state, route, &ctx.ct).await?;
    }
    let result = tokio::select! {
        biased;
        () = ctx.ct.cancelled() => return Err(disconnected()),
        result = read_view(state, route.caller.clone(), id, sensitive, Some(route.target)) => result,
    };
    if let Some(access) = access.as_mut() {
        access.drain(state, route, &ctx.ct).await?;
    }
    let (_, view) = result.map_err(|error| {
        if access.is_some() {
            view_failure(error)
        } else {
            ApiError::from(error).into()
        }
    })?;
    let detail = tokio::select! {
        biased;
        () = ctx.ct.cancelled() => return Err(disconnected()),
        result = render_detail(state, view) => result?,
    };
    if let Some(access) = access.as_mut() {
        access.drain(state, route, &ctx.ct).await?;
    }
    Ok(detail)
}

async fn wait_for_result(
    state: &AppState,
    route: &RouteContext,
    ctx: &Context,
    id: ExecutionId,
    wait_ms: u64,
    admission: Option<AdmittedExecution>,
) -> Result<Watch, ToolFailure> {
    let (mut access, receiver) = match admission {
        Some(admitted) => (
            Watch {
                events: admitted.revocations,
                expires_at_ms: admitted.caller_context.token.expires_at_ms,
                version: admitted
                    .route_edition
                    .map_or(route.version, |(_, version)| version),
            },
            admitted.outcome.waiter,
        ),
        None => (
            Watch {
                events: state
                    .storage
                    .subscribe_revocations()
                    .map_err(ApiError::from)?,
                expires_at_ms: route.expires_at_ms,
                version: route.version,
            },
            None,
        ),
    };
    let Some(_permit) = state.execution.reserve_waiter(route.caller.0.principal_id) else {
        return Ok(access);
    };
    let mut receiver = match receiver {
        Some(receiver) => receiver,
        None => {
            let watcher = tokio::select! {
                biased;
                () = ctx.ct.cancelled() => return Err(disconnected()),
                receiver = state.storage.subscribe_waiter(id) => receiver,
            };
            match watcher {
                Ok(Some(receiver)) => receiver,
                Ok(None) | Err(StorageError::Overloaded) => return Ok(access),
                Err(error) => return Err(ApiError::from(error).into()),
            }
        }
    };
    access.drain(state, route, &ctx.ct).await?;
    let view = tokio::select! {
        biased;
        () = ctx.ct.cancelled() => return Err(disconnected()),
        result = read_view(state, route.caller.clone(), id, Sensitive::Requested(false), Some(route.target)) => result,
    };
    // A revocation can commit after the waiter is registered but before the
    // first snapshot. Keep its protocol error distinct from a missing row.
    access.drain(state, route, &ctx.ct).await?;
    let (_, view) = view.map_err(view_failure)?;
    access.version = access.version.max(view.route_version.ok_or_else(internal)?);
    if !view.is_terminal() {
        park(state, route, ctx, &mut access, &mut receiver, id, wait_ms).await?;
    }
    Ok(access)
}

async fn park(
    state: &AppState,
    route: &RouteContext,
    ctx: &Context,
    access: &mut Watch,
    receiver: &mut watch::Receiver<ExecutionSnapshot>,
    id: ExecutionId,
    wait_ms: u64,
) -> Result<(), ToolFailure> {
    let mut shutdown = state.execution.shutdown_receiver();
    let wait_ms = access.expires_at_ms.map_or(wait_ms, |expiry| {
        wait_ms.min(expiry.saturating_sub(state.clock.wall_now_ms()).max(0) as u64)
    });
    let deadline = tokio::time::sleep(Duration::from_millis(wait_ms));
    tokio::pin!(deadline);
    let token = ctx.meta.get_progress_token();
    let mut progress = token.as_ref().map(|_| {
        let mut interval =
            tokio::time::interval_at(Instant::now() + PROGRESS_PERIOD, PROGRESS_PERIOD);
        interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
        interval
    });
    let mut tick = 0;
    loop {
        tokio::select! {
            biased;
            () = async { let _ = shutdown.wait_for(|&stopping| stopping).await; } => return Ok(()),
            () = ctx.ct.cancelled() => return Err(disconnected()),
            event = access.events.recv() => {
                let event = event.map_err(|_| revoked())?;
                access.event(state, route, &ctx.ct, &event).await?;
            }
            () = async { let _ = receiver.wait_for(|snapshot| snapshot.state.is_terminal()).await; } => return Ok(()),
            () = &mut deadline => return Ok(()),
            () = async {
                if let Some(interval) = &mut progress { interval.tick().await; } else { pending::<()>().await; }
            } => {
                access.drain(state, route, &ctx.ct).await?;
                let read = tokio::select! {
                    biased;
                    _ = shutdown.wait_for(|&stopping| stopping) => return Ok(()),
                    () = ctx.ct.cancelled() => return Err(disconnected()),
                    result = read_view(state, route.caller.clone(), id, Sensitive::Requested(false), Some(route.target)) => result,
                };
                access.drain(state, route, &ctx.ct).await?;
                let (_, view) = read.map_err(view_failure)?;
                access.version = access.version.max(view.route_version.ok_or_else(internal)?);
                if view.is_terminal() || receiver.borrow().state.is_terminal() || deadline.is_elapsed() {
                    return Ok(());
                }
                if let Some(token) = &token {
                    tick += 1;
                    let progress = ProgressNotificationParam::new(token.clone(), f64::from(tick)).with_message("waiting");
                    tokio::select! {
                        biased;
                        _ = shutdown.wait_for(|&stopping| stopping) => return Ok(()),
                        () = ctx.ct.cancelled() => return Err(disconnected()),
                        sent = ctx.peer.notify_progress(progress) => sent.map_err(|_| disconnected())?,
                    }
                }
            }
        }
    }
}

struct Watch {
    events: RevocationWatch,
    expires_at_ms: Option<i64>,
    version: u64,
}

impl Watch {
    async fn drain(
        &mut self,
        state: &AppState,
        route: &RouteContext,
        ct: &CancellationToken,
    ) -> Result<(), ToolFailure> {
        loop {
            if ct.is_cancelled() {
                return Err(disconnected());
            }
            if self
                .expires_at_ms
                .is_some_and(|expiry| state.clock.wall_now_ms() >= expiry)
            {
                return Err(revoked().into());
            }
            match self.events.try_recv() {
                Ok(event) => self.event(state, route, ct, &event).await?,
                Err(TryRecvError::Empty) => return Ok(()),
                Err(TryRecvError::Lagged(_) | TryRecvError::Closed) => return Err(revoked().into()),
            }
        }
    }

    async fn event(
        &mut self,
        state: &AppState,
        route: &RouteContext,
        ct: &CancellationToken,
        event: &RevocationSignal,
    ) -> Result<(), ToolFailure> {
        if event.affects_identity(route.caller.0.principal_id, route.caller.0.credential.id()) {
            return Err(revoked().into());
        }
        match event.reason {
            RevocationReason::ProfileDisabled(profile)
            | RevocationReason::ProfileDeleted(profile)
                if profile == route.target.profile_id =>
            {
                Err(revoked().into())
            }
            RevocationReason::EditionDisabled {
                profile_id,
                version,
            } if profile_id == route.target.profile_id => {
                if let Some(pinned) = route.target.pinned_version {
                    if pinned.get() == version {
                        return Err(revoked().into());
                    }
                } else if version >= self.version {
                    self.version = tokio::select! {
                        biased;
                        () = ct.cancelled() => return Err(disconnected()),
                        result = route.snapshot(state, |_, _, version| Ok(version)) => result
                            .map_err(route_failure)?,
                    };
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

fn view_failure(error: ReadViewError) -> ToolFailure {
    match error {
        ReadViewError::Route(error) => route_failure(error),
        ReadViewError::Other(error) => error.into(),
    }
}

fn route_failure(error: ApiError) -> ToolFailure {
    if matches!(
        error.status(),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
    ) {
        revoked().into()
    } else {
        error.into()
    }
}

fn disconnected() -> ToolFailure {
    rmcp::ErrorData::internal_error("MCP request disconnected", None).into()
}
