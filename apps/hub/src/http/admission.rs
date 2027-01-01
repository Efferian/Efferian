use std::collections::{HashMap, hash_map::Entry};
use std::hash::Hash;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};

use axum::{
    body::Body,
    extract::{Request, State},
    middleware::Next,
    response::Response,
};
use bytes::Bytes;
use efferian_protocol::{EnrollmentId, HubMode, PrincipalId, error_codes};
use http::{Method, StatusCode};
use hyper::body::{Body as HttpBody, Frame, SizeHint};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::vault::auth::{
    AuthenticatedApi, ParsedBearer, authenticate_api, authenticate_enrollment, authenticate_node,
};

use super::headers::requires_pins;
use super::{
    ApiCaller, ApiError, ApiResult, AppState, EnrollmentCaller, NodeCaller, OperatorScope,
    require_authenticated_operator,
};

const MAX_CONCURRENT_EXCHANGES_PER_ENROLLMENT: usize = 4;

pub(super) struct Admission {
    state: AppState,
    pre_auth: Arc<Semaphore>,
    control_pre_auth: Arc<Semaphore>,
    application: Arc<Semaphore>,
    control: Arc<Semaphore>,
    control_non_admin: Option<Arc<Semaphore>>,
    control_per_principal: Arc<SlotMap<PrincipalId>>,
    per_principal: Arc<SlotMap<PrincipalId>>,
    per_enrollment: Arc<SlotMap<EnrollmentId>>,
    event_streams: Arc<Semaphore>,
    streams_per_principal: Arc<SlotMap<PrincipalId>>,
}

impl Admission {
    pub fn new(state: AppState) -> Arc<Self> {
        let config = &state.config;
        let control_non_admin = (config.max_control_requests >= 2)
            .then(|| Arc::new(Semaphore::new(config.max_control_requests / 2)));
        let control_per_principal = (config.max_control_requests / 4).max(1);
        Arc::new(Self {
            pre_auth: Arc::new(Semaphore::new(config.max_pre_auth_in_flight)),
            control_pre_auth: Arc::new(Semaphore::new(config.max_control_requests)),
            application: Arc::new(Semaphore::new(config.max_app_requests)),
            control: Arc::new(Semaphore::new(config.max_control_requests)),
            control_non_admin,
            control_per_principal: Arc::new(SlotMap::new(control_per_principal)),
            per_principal: Arc::new(SlotMap::new(config.max_requests_per_principal)),
            per_enrollment: Arc::new(SlotMap::new(MAX_CONCURRENT_EXCHANGES_PER_ENROLLMENT)),
            event_streams: Arc::new(Semaphore::new(config.max_event_streams)),
            streams_per_principal: Arc::new(SlotMap::new(config.max_event_streams_per_principal)),
            state,
        })
    }

    fn acquire(semaphore: &Arc<Semaphore>) -> ApiResult<OwnedSemaphorePermit> {
        Arc::clone(semaphore)
            .try_acquire_owned()
            .map_err(|_| ApiError::overloaded())
    }
}

#[derive(Clone, Copy)]
pub(super) enum ApiLane {
    Application,
    Control,
    EventStream,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RouteAuth {
    Any,
    Admin,
    NodeList,
    NodeRead,
    Operator(OperatorScope),
}

impl RouteAuth {
    fn check(self, caller: &AuthenticatedApi) -> ApiResult<()> {
        match self {
            Self::Any => Ok(()),
            Self::Admin => caller.admin_authz.clone().map_err(ApiError::from),
            Self::NodeList => caller
                .node_list_scope
                .clone()
                .map(|_| ())
                .map_err(ApiError::from),
            Self::NodeRead => match &caller.node_list_scope {
                Ok(
                    efferian_authz::NodeReadScope::All
                    | efferian_authz::NodeReadScope::ManagedBy(_),
                ) => Ok(()),
                Ok(efferian_authz::NodeReadScope::None) => {
                    Err(efferian_authz::AuthzError::ScopeNarrowedOut.into())
                }
                Err(error) => Err(error.clone().into()),
            },
            Self::Operator(scope) => require_authenticated_operator(caller, scope),
        }
    }
}

pub(super) fn explicit_route_auth(method: &Method, path: &str) -> Option<RouteAuth> {
    let tail = path.strip_prefix("/v1/")?;
    let mut parts = tail.split('/');
    let s0 = parts.next().filter(|s| !s.is_empty())?;
    let s1 = parts.next();
    let s2 = parts.next();
    if parts.next().is_some() || s1.is_some_and(str::is_empty) || s2.is_some_and(str::is_empty) {
        return None;
    }
    let is_get = matches!(*method, Method::GET | Method::HEAD);
    match (s0, s1, s2) {
        ("admin", Some("status"), None) if is_get => Some(RouteAuth::Admin),
        ("accounts" | "upstreams", Some(_), None) if is_get || *method == Method::PUT => {
            Some(RouteAuth::Admin)
        }
        ("tools", Some(_), Some("plan" | "test"))
        | ("upstreams", Some(_), Some("discover"))
        | ("profiles", Some(_), Some("plan" | "publish" | "disable"))
            if *method == Method::POST =>
        {
            Some(RouteAuth::Admin)
        }
        ("tools", Some(_), None) if *method == Method::PUT => Some(RouteAuth::Admin),
        ("profiles" | "executions", Some(_), None) if is_get => Some(RouteAuth::Admin),
        ("nodes", Some(_), Some("reenroll-tokens")) if *method == Method::POST => {
            Some(RouteAuth::Admin)
        }
        ("me" | "principals" | "events", None, None) if is_get => Some(RouteAuth::Any),
        ("nodes", None, None) if is_get => Some(RouteAuth::NodeList),
        ("events", Some("stream"), None) if is_get => Some(RouteAuth::Any),
        ("tokens", None, None) if is_get => Some(RouteAuth::Any),
        ("tokens", None, None) if *method == Method::POST => {
            Some(RouteAuth::Operator(OperatorScope::TokenMint))
        }
        ("tokens", Some(_), Some("revoke")) if *method == Method::POST => {
            Some(RouteAuth::Operator(OperatorScope::SubjectOperator))
        }
        ("principals", Some(_), None) if is_get => Some(RouteAuth::Any),
        ("principals", Some(_), None) if matches!(*method, Method::PUT | Method::DELETE) => {
            Some(RouteAuth::Operator(OperatorScope::SubjectOperator))
        }
        ("principals", Some(_), Some("disable" | "enable")) if *method == Method::POST => {
            Some(RouteAuth::Operator(OperatorScope::SubjectOperator))
        }
        ("nodes", Some(_), None) if is_get => Some(RouteAuth::NodeRead),
        ("nodes", Some(_), None) if *method == Method::DELETE => {
            Some(RouteAuth::Operator(OperatorScope::NodeOperator))
        }
        ("nodes", Some(_), Some("revoke")) if *method == Method::POST => {
            Some(RouteAuth::Operator(OperatorScope::NodeOperator))
        }
        ("enrollment", Some("tokens"), None) if *method == Method::POST => {
            Some(RouteAuth::Operator(OperatorScope::NodeOperator))
        }
        _ => None,
    }
}

pub(super) fn requires_live(method: &Method, path: &str) -> bool {
    if *method == Method::POST {
        let revoke_token = path
            .strip_prefix("/v1/tokens/")
            .and_then(|tail| tail.strip_suffix("/revoke"))
            .is_some_and(|id| !id.is_empty() && !id.contains('/'));
        return path != "/v1/tokens" && !revoke_token;
    }
    requires_pins(method, path)
}

pub(super) async fn api(
    State((admission, lane)): State<(Arc<Admission>, ApiLane)>,
    mut request: Request,
    next: Next,
) -> ApiResult<Response> {
    let pre_auth = if matches!(lane, ApiLane::Control) {
        Admission::acquire(&admission.control_pre_auth)?
    } else {
        Admission::acquire(&admission.pre_auth)?
    };
    let bearer = ParsedBearer::from_headers(request.headers())?;
    let clock = Arc::clone(&admission.state.clock);
    let vault = Arc::clone(&admission.state.vault);
    let authenticated = if matches!(lane, ApiLane::Control) {
        admission
            .state
            .storage
            .read_control_snapshot(move |conn| {
                // Keep the slot even if the HTTP request disappears while SQLite is running.
                let _permit = pre_auth;
                authenticate_api(&vault, conn, bearer, clock.wall_now_ms())
            })
            .await?
    } else {
        admission
            .state
            .storage
            .read_auth_snapshot(move |conn| {
                let _permit = pre_auth;
                authenticate_api(&vault, conn, bearer, clock.wall_now_ms())
            })
            .await?
    };
    // Enforce already-computed route authorization before recovery-mode gating
    // and lane or per-principal slots so unauthorized or narrowed callers
    // consistently get `403` instead of `503` (matching `refresh_admin`).
    if let Some(policy) = explicit_route_auth(request.method(), request.uri().path()) {
        policy.check(&authenticated)?;
    }
    if admission.state.storage.hub_mode() != HubMode::Live
        && requires_live(request.method(), request.uri().path())
    {
        return Err(ApiError::admission_closed());
    }
    let principal_id = authenticated.principal_id;
    let is_global_admin = authenticated.is_global_admin();
    if is_global_admin {
        request
            .extensions_mut()
            .insert(super::extract::AdminDecodeTier);
    }
    request.extensions_mut().insert(ApiCaller(authenticated));

    if matches!(lane, ApiLane::Control) {
        let principal = admission.control_per_principal.reserve(principal_id)?;
        let non_admin = if !is_global_admin {
            admission
                .control_non_admin
                .as_ref()
                .map(Admission::acquire)
                .transpose()?
        } else {
            None
        };
        let global = Admission::acquire(&admission.control)?;
        return Ok(attach_permit(
            next.run(request).await,
            (global, non_admin, principal),
        ));
    }
    if matches!(lane, ApiLane::EventStream) {
        let exhausted =
            |_| ApiError::new(StatusCode::TOO_MANY_REQUESTS, error_codes::OVERLOADED).retryable();
        let global = Admission::acquire(&admission.event_streams).map_err(exhausted)?;
        let principal = admission
            .streams_per_principal
            .reserve(principal_id)
            .map_err(exhausted)?;
        return Ok(attach_permit(next.run(request).await, (global, principal)));
    }
    let application = Admission::acquire(&admission.application)?;
    let principal = admission.per_principal.reserve(principal_id)?;
    Ok(attach_permit(
        next.run(request).await,
        (application, principal),
    ))
}

pub(super) async fn enrollment(
    State(admission): State<Arc<Admission>>,
    mut request: Request,
    next: Next,
) -> ApiResult<Response> {
    if admission.state.storage.hub_mode() != HubMode::Live {
        return Err(ApiError::admission_closed());
    }
    let pre_auth = Admission::acquire(&admission.pre_auth)?;
    let bearer = ParsedBearer::from_headers(request.headers())?;
    let clock = Arc::clone(&admission.state.clock);
    let vault = Arc::clone(&admission.state.vault);
    let authenticated = admission
        .state
        .storage
        .read_auth_snapshot(move |conn| {
            let _permit = pre_auth;
            authenticate_enrollment(&vault, conn, bearer, clock.wall_now_ms())
        })
        .await?;
    let enrollment_permit = admission
        .per_enrollment
        .reserve(authenticated.credential.id())?;
    let application = Admission::acquire(&admission.application)?;
    request
        .extensions_mut()
        .insert(EnrollmentCaller(authenticated));
    Ok(attach_permit(
        next.run(request).await,
        (application, enrollment_permit),
    ))
}

pub(super) async fn node(
    State(admission): State<Arc<Admission>>,
    mut request: Request,
    next: Next,
) -> ApiResult<Response> {
    if admission.state.storage.hub_mode() != HubMode::Live {
        return Err(ApiError::admission_closed());
    }
    let pre_auth = Admission::acquire(&admission.pre_auth)?;
    let bearer = ParsedBearer::from_headers(request.headers())?;
    let vault = Arc::clone(&admission.state.vault);
    let authenticated = admission
        .state
        .storage
        .read_auth_snapshot(move |conn| {
            let _permit = pre_auth;
            authenticate_node(&vault, conn, bearer)
        })
        .await?;
    request.extensions_mut().insert(NodeCaller(authenticated));
    Ok(next.run(request).await)
}

fn attach_permit<P: Send + Unpin + 'static>(response: Response, permit: P) -> Response {
    response.map(|inner| {
        Body::new(PermitBody {
            inner,
            permit: Some(permit),
        })
    })
}

struct PermitBody<P> {
    inner: Body,
    permit: Option<P>,
}

impl<P: Send + Unpin + 'static> HttpBody for PermitBody<P> {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let body = self.get_mut();
        let frame = Pin::new(&mut body.inner).poll_frame(cx);
        if matches!(frame, Poll::Ready(None | Some(Err(_)))) || body.inner.is_end_stream() {
            body.permit.take();
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

pub(crate) struct SlotMap<K> {
    limit: usize,
    slots: Mutex<HashMap<K, usize>>,
}

impl<K: Copy + Eq + Hash> SlotMap<K> {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            limit,
            slots: Mutex::default(),
        }
    }

    pub(crate) fn reserve(self: &Arc<Self>, key: K) -> ApiResult<SlotPermit<K>> {
        let mut slots = self.counts();
        let count = slots.entry(key).or_default();
        if *count == self.limit {
            return Err(ApiError::overloaded());
        }
        *count += 1;
        Ok(SlotPermit {
            slots: Arc::clone(self),
            key,
        })
    }

    fn counts(&self) -> MutexGuard<'_, HashMap<K, usize>> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub(crate) struct SlotPermit<K: Copy + Eq + Hash> {
    slots: Arc<SlotMap<K>>,
    key: K,
}

impl<K: Copy + Eq + Hash> Drop for SlotPermit<K> {
    fn drop(&mut self) {
        let mut slots = self.slots.counts();
        if let Entry::Occupied(mut count) = slots.entry(self.key) {
            if *count.get() == 1 {
                count.remove();
            } else {
                *count.get_mut() -= 1;
            }
        }
    }
}
