//! HTTP authorization, admission and wire framing for the Hub API.

mod admission;
mod catalog_schemas;
mod error;
mod extract;
mod headers;
mod pagination;
mod profiles;
mod system;
mod tools;
mod upstreams;

use std::sync::{Arc, OnceLock};

pub(crate) use admission::SlotMap;
use axum::{
    Extension, Router,
    extract::DefaultBodyLimit,
    middleware::from_fn_with_state,
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use efferian_authz::{AuthContext, AuthzError, authorize_admin};
use efferian_protocol::{PrincipalKind, error_codes as code};
use http::{StatusCode, header::CONTENT_TYPE};
use tokio::sync::{Semaphore, watch};
use utoipa_axum::router::OpenApiRouter;

use crate::{
    config::Config,
    node_bridge::NodeDispatcher,
    storage::{StorageClock, StorageHandle, WriteTx, WriteTxError},
    vault::Vault,
};

use admission::{Admission, ApiLane};
use extract::{BodyTier, NoQuery};
use headers::{HeaderPolicy, single_header};

pub use error::{ApiError, ApiResult};
pub use extract::{
    API_LIMIT, ApiCaller, ApiJson, ApiPath, ApiQuery, ENROLLMENT_LIMIT, EmptyBody,
    EnrollmentCaller, NodeCaller,
};
pub(crate) use extract::{
    Admin, ApiResourceName, ApiSlug, CandidateRawJson, NodeOperatorCaller, SizedApiJson,
    SubjectOperatorCaller, TestRawJson, TokenMintCaller, decode_raw_api_json,
};
pub(crate) use pagination::{
    Page, PagePosition, PageQuery, PageScope, checked_page_limit, cursor_schema,
};

/// Maximum concurrent Application-lane CPU jobs on Tokio's blocking pool.
/// Combined with `LiveNodeBridge` (16), `ReadPool` (10), catalog GC (1), and
/// shutdown (1), total blocking tasks stay strictly below
/// `HUB_MAX_BLOCKING_THREADS` (64), guaranteeing Control/Auth `ReadPool`
/// snapshots never queue behind app bursts.
pub(crate) const MAX_APP_CPU_OFFLOAD: usize = 16;

/// Maximum concurrent large (`>= JSON_OFFLOAD_BYTES`) `ApiJson`/`SizedApiJson`
/// decodes on `cpu_offload`. Bounds transient memory from buffered
/// non-kind-first tagged enums or large account payloads without affecting
/// small (`< 4 KiB`) requests.
pub(crate) const MAX_LARGE_JSON_DECODES: usize = 4;

/// Maximum queued large (`>= JSON_OFFLOAD_BYTES`) `ApiJson`/`SizedApiJson`
/// requests per decode bulkhead before failing fast with `503 overloaded`.
/// Matches `candidate_pending` and `test_prepare_pending` (`64 * 256 KiB <= 16 MiB`).
pub(crate) const MAX_PENDING_LARGE_JSON_DECODES: usize = 64;

/// Offload JSON parsing, sensitive detail serialization, and large JSON AST
/// drops to `cpu_offload` once a payload reaches 4 KiB so dense sub-16 KiB
/// bursts never stall Tokio workers on 2-vCPU hosts.
pub(crate) const JSON_OFFLOAD_BYTES: usize = 4 * 1024;

#[derive(Clone)]
pub(crate) struct DecodeBulkhead {
    pending: Arc<Semaphore>,
    active: Arc<Semaphore>,
}

impl DecodeBulkhead {
    fn new(active: usize, pending: usize) -> Self {
        Self {
            pending: Arc::new(Semaphore::new(pending)),
            active: Arc::new(Semaphore::new(active)),
        }
    }

    pub(crate) fn try_reserve_pending(&self) -> ApiResult<tokio::sync::OwnedSemaphorePermit> {
        Arc::clone(&self.pending)
            .try_acquire_owned()
            .map_err(|_| ApiError::overloaded())
    }

    pub(crate) async fn acquire_active(&self) -> ApiResult<tokio::sync::OwnedSemaphorePermit> {
        Arc::clone(&self.active)
            .acquire_owned()
            .await
            .map_err(|_| ApiError::internal())
    }
}

/// Maximum concurrent heavy profile plan/publish inspections so bursts cannot
/// saturate all 6 `GENERAL_READERS` and starve execution/event/GC reads.
pub(crate) const MAX_CONCURRENT_PROFILE_REVIEWS: usize = 4;

/// Maximum concurrent heavy catalog detail reads (`GET /v1/upstreams/{slug}`,
/// `GET /v1/profiles/{slug}`, and upstream tool-refresh snapshots) so bursts
/// cannot saturate `GENERAL_READERS` or queue large raw blobs ahead of
/// `cpu_offload`.
pub(crate) const MAX_CONCURRENT_CATALOG_READS: usize = 4;

/// Maximum concurrent active upstream discoveries per Hub instance (within the
/// v0 physical-client cap of 512, bounded to keep resident buffers predictable).
pub(crate) const MAX_CONCURRENT_DISCOVERIES: usize = 64;

#[derive(Clone)]
pub(crate) struct AppState {
    pub storage: StorageHandle,
    pub vault: Arc<Vault>,
    pub clock: Arc<dyn StorageClock>,
    pub config: Arc<Config>,
    pub bridge: Arc<dyn NodeDispatcher>,
    pub schemas: Arc<crate::catalog::SchemaCache>,
    pub waiters: crate::execution::detail::WaiterLimits,
    pub cpu_offload: Arc<Semaphore>,
    #[cfg(test)]
    cpu_offload_waiters: Arc<std::sync::atomic::AtomicUsize>,
    pub profile_reviews: Arc<Semaphore>,
    pub catalog_reads: Arc<Semaphore>,
    pub discovery_slots: Arc<Semaphore>,
    egress: Arc<std::sync::OnceLock<crate::egress::EgressClient>>,
    pub large_json_decodes: DecodeBulkhead,
    pub admin_large_json_decodes: DecodeBulkhead,
    shutdown: watch::Sender<bool>,
}

impl AppState {
    pub(crate) fn new(
        storage: StorageHandle,
        vault: Arc<Vault>,
        clock: Arc<dyn StorageClock>,
        config: Arc<Config>,
        bridge: Arc<dyn NodeDispatcher>,
    ) -> Self {
        Self {
            schemas: Arc::default(),
            waiters: crate::execution::detail::WaiterLimits::new(&config),
            cpu_offload: Arc::new(Semaphore::new(MAX_APP_CPU_OFFLOAD)),
            #[cfg(test)]
            cpu_offload_waiters: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            profile_reviews: Arc::new(Semaphore::new(MAX_CONCURRENT_PROFILE_REVIEWS)),
            catalog_reads: Arc::new(Semaphore::new(MAX_CONCURRENT_CATALOG_READS)),
            discovery_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_DISCOVERIES)),
            egress: Arc::new(std::sync::OnceLock::new()),
            large_json_decodes: DecodeBulkhead::new(
                MAX_LARGE_JSON_DECODES,
                MAX_PENDING_LARGE_JSON_DECODES,
            ),
            admin_large_json_decodes: DecodeBulkhead::new(
                MAX_LARGE_JSON_DECODES,
                MAX_PENDING_LARGE_JSON_DECODES,
            ),
            storage,
            vault,
            clock,
            config,
            bridge,
            shutdown: watch::channel(false).0,
        }
    }

    /// Acquire one bulkhead permit while waking immediately on Hub shutdown.
    pub(crate) async fn acquire_permit(
        &self,
        semaphore: &Arc<Semaphore>,
    ) -> ApiResult<tokio::sync::OwnedSemaphorePermit> {
        let mut shutdown = self.shutdown_receiver();
        if *shutdown.borrow() {
            return Err(ApiError::overloaded());
        }
        tokio::select! {
            biased;
            _ = shutdown.wait_for(|shutting_down| *shutting_down) => Err(ApiError::overloaded()),
            permit = Arc::clone(semaphore).acquire_owned() => {
                permit.map_err(|_| ApiError::internal())
            }
        }
    }

    /// Return the shared per-Hub `EgressClient`, building it once on the CPU
    /// offload pool so TLS trust-store construction never runs on async workers.
    pub(crate) async fn egress_client(&self) -> ApiResult<crate::egress::EgressClient> {
        if let Some(client) = self.egress.get() {
            return Ok(client.clone());
        }
        let policy = self.config.egress_policy();
        let slot = Arc::clone(&self.egress);
        self.run_cpu(move || {
            if let Some(client) = slot.get() {
                return Ok(client.clone());
            }
            let built =
                crate::egress::EgressClient::new(policy).map_err(|_| ApiError::internal())?;
            Ok(slot.get_or_init(|| built).clone())
        })
        .await?
    }

    /// Runs Application-lane CPU work on Tokio's blocking pool behind a bounded
    /// permit moved into the blocking task so Control/Auth `ReadPool` reads
    /// never queue behind app bursts and disconnected clients cannot pile up
    /// detached blocking jobs.
    pub(crate) async fn run_cpu<T, F>(&self, work: F) -> ApiResult<T>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        #[cfg(test)]
        struct WaiterGuard(Arc<std::sync::atomic::AtomicUsize>);
        #[cfg(test)]
        impl Drop for WaiterGuard {
            fn drop(&mut self) {
                self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
        #[cfg(test)]
        let _waiter = {
            self.cpu_offload_waiters
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            WaiterGuard(Arc::clone(&self.cpu_offload_waiters))
        };
        let permit = Arc::clone(&self.cpu_offload)
            .acquire_owned()
            .await
            .map_err(|_| ApiError::internal())?;
        #[cfg(test)]
        drop(_waiter);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work()
        })
        .await
        .map_err(|_| ApiError::internal())
    }

    #[cfg(test)]
    pub(crate) fn cpu_offload_waiters(&self) -> usize {
        self.cpu_offload_waiters
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Drops heavy JSON ASTs on the bounded CPU-offload pool when `size_hint`
    /// reaches the offload threshold so Tokio workers do not stall freeing
    /// thousands of heap allocations.
    pub(crate) async fn drop_cpu<T: Send + 'static>(&self, value: T, size_hint: usize) {
        if size_hint < JSON_OFFLOAD_BYTES {
            drop(value);
        } else {
            let _ = self.run_cpu(move || drop(value)).await;
        }
    }

    pub(crate) fn is_accepting(&self) -> bool {
        !*self.shutdown.borrow()
    }

    pub(crate) fn shutdown_receiver(&self) -> watch::Receiver<bool> {
        self.shutdown.subscribe()
    }

    pub(crate) fn stop(&self) {
        self.shutdown.send_replace(true);
    }
}

/// Owns a value alongside its bulkhead permit so `value` is always dropped
/// strictly before `permit` is released — including on `?` errors, panics,
/// drift retries, and `.await` cancellations.
pub(crate) struct Held<T, P = tokio::sync::OwnedSemaphorePermit> {
    pub(crate) value: T,
    pub(crate) permit: P,
}

impl<T, P> Held<T, P> {
    pub(crate) fn new(value: T, permit: P) -> Self {
        Self { value, permit }
    }

    pub(crate) fn map<U>(self, f: impl FnOnce(T) -> U) -> Held<U, P> {
        let permit = self.permit;
        let value = f(self.value);
        Held { value, permit }
    }

    pub(crate) fn try_map<U>(self, f: impl FnOnce(T) -> ApiResult<U>) -> ApiResult<Held<U, P>> {
        let permit = self.permit;
        let value = f(self.value)?;
        Ok(Held { value, permit })
    }

    pub(crate) fn finish<U>(self, f: impl FnOnce(T) -> ApiResult<U>) -> ApiResult<U> {
        let _permit = self.permit;
        f(self.value)
    }

    /// Return `(permit, value)` so destructuring `let (permit, value) = ...`
    /// still drops `value` before `permit` under Rust's reverse local drop order.
    pub(crate) fn into_parts(self) -> (P, T) {
        (self.permit, self.value)
    }
}

fn catalog_json(status: StatusCode, bytes: Vec<u8>) -> Response {
    (status, [(CONTENT_TYPE, "application/json")], bytes).into_response()
}

/// Recheck operational admission inside the write transaction.
pub(crate) fn require_live(tx: &WriteTx<'_>) -> Result<(), WriteTxError<ApiError>> {
    if !is_live(tx.conn())? {
        return Err(WriteTxError::Domain(ApiError::admission_closed()));
    }
    Ok(())
}

fn is_live(conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
    conn.prepare_cached("SELECT EXISTS(SELECT 1 FROM hub_meta WHERE id = 1 AND mode = 'live')")?
        .query_row([], |row| row.get(0))
}

#[derive(Default)]
pub(crate) struct RouteGroups {
    pub application: OpenApiRouter<AppState>,
    pub control: OpenApiRouter<AppState>,
    pub small_application: OpenApiRouter<AppState>,
    pub enrollment_exchange: OpenApiRouter<AppState>,
    pub node_handshake: OpenApiRouter<AppState>,
    pub event_stream: OpenApiRouter<AppState>,
}

impl RouteGroups {
    fn into_router(self) -> OpenApiRouter<AppState> {
        system::routes()
            .merge(self.application)
            .merge(self.control)
            .merge(self.small_application)
            .merge(self.enrollment_exchange)
            .merge(self.node_handshake)
            .merge(self.event_stream)
    }

    pub(crate) fn merge(self, other: Self) -> Self {
        Self {
            application: self.application.merge(other.application),
            control: self.control.merge(other.control),
            small_application: self.small_application.merge(other.small_application),
            enrollment_exchange: self.enrollment_exchange.merge(other.enrollment_exchange),
            node_handshake: self.node_handshake.merge(other.node_handshake),
            event_stream: self.event_stream.merge(other.event_stream),
        }
    }
}

pub(crate) use efferian_protocol::Outcome;

pub(crate) const fn outcome_status(outcome: Outcome) -> StatusCode {
    match outcome {
        Outcome::Created => StatusCode::CREATED,
        Outcome::Updated | Outcome::Unchanged => StatusCode::OK,
    }
}

/// Check access and live mode against the same snapshot or transaction as the
/// catalog or execution record, preserving non-local SQLite failures as fatal
/// `WriteTxError::Sqlite`.
pub(crate) fn refresh_admin(
    conn: &rusqlite::Connection,
    credential: &crate::vault::auth::VerifiedCredential<efferian_protocol::TokenId>,
    now_ms: i64,
) -> Result<AuthContext, WriteTxError<ApiError>> {
    let ctx = crate::vault::auth::refresh_api(conn, credential, now_ms)?;
    authorize_admin(&ctx)?;
    if !is_live(conn)? {
        return Err(WriteTxError::Domain(ApiError::admission_closed()));
    }
    Ok(ctx)
}

pub(crate) fn point_missing(ctx: &AuthContext, mutating: bool) -> ApiError {
    match authorize_admin(ctx) {
        Ok(()) => ApiError::not_found(),
        Err(error @ AuthzError::UnrestrictedTokenRequired) if mutating => error.into(),
        Err(_) => ApiError::forbidden(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OperatorScope {
    /// Global admin, Member, or Orchestrator (principal and token-revoke mutations).
    SubjectOperator,
    /// Global admin or Member (non-orchestrator token mint; orchestrator may use a narrowed token).
    TokenMint,
    /// Global admin or Orchestrator (node revoke and delete).
    NodeOperator,
}

/// Reject narrowed tokens or ineligible roles before loading a target row so
/// callers cannot distinguish hidden owned resources from foreign or missing IDs.
pub(crate) fn require_unrestricted_operator(
    ctx: &AuthContext,
    scope: OperatorScope,
) -> ApiResult<()> {
    check_operator_scope(
        authorize_admin(ctx),
        ctx.caller.kind,
        ctx.caller.is_orchestrator,
        ctx.token.is_unrestricted(),
        scope,
    )
}

pub(crate) fn require_authenticated_operator(
    caller: &crate::vault::auth::AuthenticatedApi,
    scope: OperatorScope,
) -> ApiResult<()> {
    check_operator_scope(
        caller.admin_authz.clone(),
        caller.caller_kind,
        caller.is_orchestrator,
        caller.unrestricted_token,
        scope,
    )
}

fn check_operator_scope(
    admin_authz: Result<(), AuthzError>,
    caller_kind: PrincipalKind,
    is_orchestrator: bool,
    unrestricted_token: bool,
    scope: OperatorScope,
) -> ApiResult<()> {
    match admin_authz {
        Ok(()) => return Ok(()),
        Err(error @ AuthzError::UnrestrictedTokenRequired) => return Err(error.into()),
        Err(_) => {}
    }
    let eligible = match scope {
        OperatorScope::SubjectOperator => caller_kind == PrincipalKind::Member || is_orchestrator,
        OperatorScope::TokenMint => {
            if is_orchestrator {
                return Ok(());
            }
            caller_kind == PrincipalKind::Member
        }
        OperatorScope::NodeOperator => is_orchestrator,
    };
    if !eligible {
        return Err(ApiError::forbidden());
    }
    if !unrestricted_token {
        return Err(AuthzError::UnrestrictedTokenRequired.into());
    }
    Ok(())
}

fn production_routes() -> RouteGroups {
    system::admin_routes()
        .merge(tools::routes())
        .merge(upstreams::routes())
        .merge(profiles::routes())
        .merge(crate::principals::routes())
        .merge(crate::tokens::routes())
        .merge(crate::nodes::routes())
        .merge(crate::event_bus::routes())
        .merge(super::node_bridge::routes())
}

fn openapi_doc() -> Result<utoipa::openapi::OpenApi, &'static str> {
    let (_, mut doc) = production_routes().into_router().split_for_parts();
    system::complete_operations(&mut doc, true)?;
    Ok(doc)
}

pub fn openapi_bytes() -> Result<Bytes, serde_json::Error> {
    Ok(production_openapi()?.bytes.clone())
}

fn production_openapi() -> Result<Arc<system::OpenApiArtifact>, serde_json::Error> {
    static ARTIFACT: OnceLock<Result<Arc<system::OpenApiArtifact>, String>> = OnceLock::new();
    ARTIFACT
        .get_or_init(|| {
            let doc = openapi_doc().map_err(str::to_owned)?;
            system::OpenApiArtifact::build(&doc)
                .map(Arc::new)
                .map_err(|error| error.to_string())
        })
        .as_ref()
        .map(Arc::clone)
        .map_err(|message| serde_json::Error::io(std::io::Error::other(message.clone())))
}

pub(crate) fn router(state: AppState, bound_port: u16) -> Result<Router, serde_json::Error> {
    assemble_routes(
        state,
        bound_port,
        production_routes(),
        Some(production_openapi()?),
    )
}

#[cfg(test)]
fn assemble(
    state: AppState,
    bound_port: u16,
    routes: RouteGroups,
) -> Result<Router, serde_json::Error> {
    assemble_routes(state, bound_port, routes, None)
}

fn assemble_routes(
    state: AppState,
    bound_port: u16,
    routes: RouteGroups,
    artifact: Option<Arc<system::OpenApiArtifact>>,
) -> Result<Router, serde_json::Error> {
    let policy = Arc::new(HeaderPolicy {
        hub_id: *state.storage.hub_id(),
        history_id: *state.storage.history_id(),
        allowed_hosts: state.config.allowed_hosts_for_port(bound_port),
        allowed_origins: state.config.allowed_origins.clone(),
    });
    let admission = Admission::new(state.clone());

    let application = limited(routes.application, API_LIMIT).layer(from_fn_with_state(
        (Arc::clone(&admission), ApiLane::Application),
        admission::api,
    ));
    let control = limited(routes.control, API_LIMIT).layer(from_fn_with_state(
        (Arc::clone(&admission), ApiLane::Control),
        admission::api,
    ));
    let small_application =
        limited(routes.small_application, ENROLLMENT_LIMIT).layer(from_fn_with_state(
            (Arc::clone(&admission), ApiLane::Application),
            admission::api,
        ));
    let enrollment_exchange = limited(routes.enrollment_exchange, ENROLLMENT_LIMIT).layer(
        from_fn_with_state(Arc::clone(&admission), admission::enrollment),
    );
    let node_handshake = routes
        .node_handshake
        .layer(from_fn_with_state(Arc::clone(&admission), admission::node));
    let event_stream = routes.event_stream.layer(from_fn_with_state(
        (admission, ApiLane::EventStream),
        admission::api,
    ));
    let (router, mut doc) = RouteGroups {
        application,
        control,
        small_application,
        enrollment_exchange,
        node_handshake,
        event_stream,
    }
    .into_router()
    .split_for_parts();

    let artifact = match artifact {
        Some(artifact) => artifact,
        None => {
            system::complete_operations(&mut doc, false)
                .map_err(|message| serde_json::Error::io(std::io::Error::other(message)))?;
            Arc::new(system::OpenApiArtifact::build(&doc)?)
        }
    };
    let inner = router
        .fallback(|| async { ApiError::not_found() })
        .method_not_allowed_fallback(|| async {
            ApiError::new(StatusCode::METHOD_NOT_ALLOWED, code::METHOD_NOT_ALLOWED)
        })
        .layer(Extension(artifact))
        .with_state(state);
    // Run `headers::guard` outside `inner` so pre-routing 400/403/409/426
    // rejections on disallowed methods never pass through `MethodRouter`'s
    // `method_not_allowed_fallback` wrapper and never leak an `Allow` header.
    Ok(Router::new()
        .fallback_service(inner)
        .layer(from_fn_with_state(policy, headers::guard)))
}

fn limited(router: OpenApiRouter<AppState>, bytes: usize) -> OpenApiRouter<AppState> {
    router
        .layer(DefaultBodyLimit::max(bytes))
        .layer(Extension(BodyTier(bytes)))
}

#[cfg(test)]
mod tests;
