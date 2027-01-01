#![allow(clippy::unwrap_used, reason = "fixtures and requests must be valid")]

use std::{
    convert::Infallible,
    fs,
    path::PathBuf,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::Poll,
    time::Duration,
};

use axum::{
    Extension,
    body::Body,
    extract::Request,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use bytes::Bytes;
use efferian_protocol::{
    API_CONTRACT_VERSION, EnrollmentId, GrantId, HEADER_CONTRACT_VERSION, HEADER_HISTORY_ID,
    HEADER_HUB_ID, HubId, HubMode, NodeId, PrincipalId, PrincipalKind, ProblemDetails, TokenId,
};
use futures_util::StreamExt;
use http::{
    HeaderName, HeaderValue, Method,
    header::{
        ALLOW, AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, ETAG, HOST,
        IF_NONE_MATCH, ORIGIN, TRANSFER_ENCODING,
    },
};
use http_body_util::BodyExt;
use rusqlite::params;
use serde::Deserialize;
use tokio::sync::Notify;
use tower_service::Service;
use zeroize::Zeroizing;

use super::*;
use crate::{
    http_transport::ReadIdleTimeout,
    node_bridge::OfflineNodeBridge,
    storage::{
        OpenMode, ShutdownReport, StorageError, StorageRuntime, SystemStorageClock,
        acquire_state_lock, create_staged, open_existing,
    },
    vault::VaultKeys,
};

const HUB: HeaderName = HeaderName::from_static(HEADER_HUB_ID);
const HISTORY: HeaderName = HeaderName::from_static(HEADER_HISTORY_ID);
const CONTRACT: HeaderName = HeaderName::from_static(HEADER_CONTRACT_VERSION);

struct Fixture {
    state: AppState,
    runtime: StorageRuntime,
    dir: DbDir,
    admin_id: PrincipalId,
    api: HeaderValue,
    enrollment: HeaderValue,
    node: HeaderValue,
}

struct DbDir(PathBuf);

impl Drop for DbDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Fixture {
    fn new() -> Self {
        Self::with_mode(HubMode::Live)
    }

    fn with_mode(mode: HubMode) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let hub_id = HubId::new();
        let dir = DbDir(std::env::temp_dir().join(format!("efferian-http-{hub_id}")));
        let mut config = Config::default();
        config
            .allowed_origins
            .push("https://console.example".parse().unwrap());
        config.max_app_requests = 1;
        config.max_requests_per_principal = 1;
        config.max_control_requests = 1;
        let config = Arc::new(config);
        let storage_config = config.storage_config();
        let clock: Arc<dyn StorageClock> = Arc::new(SystemStorageClock::new().unwrap());
        let keys = VaultKeys::derive(Zeroizing::new([42; 32])).unwrap();
        let mut identity = keys.new_hub_identity(hub_id);
        identity.mode = mode;
        let history = identity.history_id.to_string();
        let expected = keys.expected_hub_identity();
        let vault = Arc::new(keys.bind_hub(hub_id));
        let admin = PrincipalId::new_for_kind(PrincipalKind::Admin);
        let token = TokenId::new_for_kind(PrincipalKind::Admin);
        let enrollment_id = EnrollmentId::new();
        let node_id = NodeId::new();
        let api = vault.issue_token(token).unwrap();
        let enrollment = vault.issue_enrollment(enrollment_id).unwrap();
        let node = vault.issue_node(node_id).unwrap();
        let now = clock.wall_now_ms();
        let mut lock = acquire_state_lock(&dir.0).unwrap();
        create_staged(&mut lock, identity, &storage_config, clock.as_ref(), |tx| {
            tx.execute(
                "INSERT INTO principals(principal_id, name, kind, created_at_ms, updated_at_ms)
                 VALUES (?1, 'admin', 'admin', ?2, ?2)",
                params![admin.to_string(), now],
            )?;
            tx.execute(
                "INSERT INTO grants(grant_id, principal_id, capability, created_by, created_at_ms)
                 VALUES (?1, ?2, 'admin', ?2, ?3)",
                params![GrantId::new().to_string(), admin.to_string(), now],
            )?;
            tx.execute(
                "INSERT INTO auth_tokens(token_id, principal_id, created_by, label, verifier_hmac, created_at_ms)
                 VALUES (?1, ?2, ?2, 'operator', ?3, ?4)",
                params![token.to_string(), admin.to_string(), api.verifier.as_str(), now],
            )?;
            tx.execute(
                "INSERT INTO node_enrollments(enrollment_id, verifier_hmac, target_node_name, created_by, expires_at_ms, created_at_ms, history_id)
                 VALUES (?1, ?2, 'fresh', ?3, ?4, ?5, ?6)",
                params![enrollment_id.to_string(), enrollment.verifier.as_str(), admin.to_string(), now + 60_000, now, history],
            )?;
            tx.execute(
                "INSERT INTO nodes(node_id, name, credential_hmac, created_at_ms, updated_at_ms, history_id)
                 VALUES (?1, 'active', ?2, ?3, ?3, ?4)",
                params![node_id.to_string(), node.verifier.as_str(), now, history],
            )?;
            Ok::<_, StorageError>(())
        }, || Ok(())).unwrap();
        let opened = open_existing(
            lock,
            OpenMode::Serve,
            expected,
            &storage_config,
            Arc::clone(&clock),
        )
        .unwrap();
        let (storage, runtime) = opened.start_runtime().unwrap();
        let state = AppState::new(storage, vault, clock, config, Arc::new(OfflineNodeBridge));
        let bearer = |secret: efferian_protocol::SecretString| {
            let mut value =
                HeaderValue::from_str(&format!("Bearer {}", secret.expose_secret())).unwrap();
            value.set_sensitive(true);
            value
        };
        Self {
            state,
            runtime,
            dir,
            admin_id: admin,
            api: bearer(api.secret),
            enrollment: bearer(enrollment.secret),
            node: bearer(node.secret),
        }
    }

    fn router(&self, gate: Arc<Gate>) -> Router {
        assemble(self.state.clone(), 8101, routes_for_tests(gate)).unwrap()
    }

    async fn finish(self) {
        assert!(matches!(
            self.runtime.shutdown().await,
            ShutdownReport::Complete
        ));
        drop(self.dir);
    }
}

#[derive(Default)]
struct Gate {
    entered: Notify,
    release: Notify,
}

struct BlockingClock {
    now: i64,
    entered: Notify,
    released: Mutex<bool>,
    resume: Condvar,
}

impl StorageClock for BlockingClock {
    fn wall_now_ms(&self) -> i64 {
        self.entered.notify_one();
        drop(
            self.resume
                .wait_timeout_while(
                    self.released.lock().unwrap(),
                    Duration::from_secs(5),
                    |released| !*released,
                )
                .unwrap(),
        );
        self.now
    }

    fn monotonic_now(&self) -> Result<Duration, StorageError> {
        Ok(Duration::ZERO)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonInput {}

async fn app_json(ApiCaller(_): ApiCaller, ApiJson(_): ApiJson<JsonInput>) -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn enrollment_json(
    EnrollmentCaller(_): EnrollmentCaller,
    ApiJson(_): ApiJson<JsonInput>,
) -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn node_only(NodeCaller(_): NodeCaller) -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn control(ApiCaller(_): ApiCaller, _: EmptyBody) -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn hold(Extension(gate): Extension<Arc<Gate>>, ApiCaller(_): ApiCaller) -> StatusCode {
    gate.entered.notify_one();
    gate.release.notified().await;
    StatusCode::NO_CONTENT
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QueryInput {
    mode: String,
}

async fn checked_parameters(
    ApiCaller(_): ApiCaller,
    ApiPath(name): ApiPath<u32>,
    ApiQuery(query): ApiQuery<QueryInput>,
) -> String {
    format!("{name}: {}", query.mode)
}

fn routes_for_tests(gate: Arc<Gate>) -> RouteGroups {
    RouteGroups {
        application: OpenApiRouter::default()
            .route("/v1/test/json", post(app_json))
            .route("/v1/test/params/{id}", get(checked_parameters))
            .route("/v1/test/hold", post(hold).layer(Extension(gate))),
        control: OpenApiRouter::default().route("/v1/test/control", post(control).delete(control)),
        small_application: OpenApiRouter::default().route("/v1/enrollment/tokens", post(app_json)),
        enrollment_exchange: OpenApiRouter::default()
            .route("/v1/enrollment/exchange", post(enrollment_json)),
        node_handshake: OpenApiRouter::default().route("/v1/bridge/connect", get(node_only)),
        ..RouteGroups::default()
    }
}

impl Fixture {
    fn request(
        &self,
        method: Method,
        path: &str,
        bearer: Option<&HeaderValue>,
        body: Body,
    ) -> Request {
        let mut request = http::Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, "localhost:8101")
            .header(CONTRACT, API_CONTRACT_VERSION)
            .header(HUB, self.state.storage.hub_id().to_string())
            .header(HISTORY, self.state.storage.history_id().to_string())
            .body(body)
            .unwrap();
        if let Some(bearer) = bearer {
            request.headers_mut().insert(AUTHORIZATION, bearer.clone());
        }
        request
    }
}

async fn send(mut router: Router, request: Request) -> Response {
    router.call(request).await.unwrap()
}

fn value(raw: &str) -> HeaderValue {
    HeaderValue::from_str(raw).unwrap()
}

async fn problem(response: Response, status: StatusCode, code: &str) -> ProblemDetails {
    assert_eq!(response.status(), status);
    assert_eq!(response.headers()[CONTENT_TYPE], "application/problem+json");
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let problem: ProblemDetails = serde_json::from_slice(&body).unwrap();
    assert_eq!(problem.status, status.as_u16());
    assert_eq!(problem.code, code);
    problem
}

fn json_body(size: usize, chunked: bool) -> Body {
    let mut bytes = vec![b' '; size];
    bytes[..2].copy_from_slice(b"{}");
    if chunked {
        // Send the final byte separately to cross the limit mid-stream.
        let last = bytes.pop().unwrap();
        Body::from_stream(futures_util::stream::iter([
            Ok::<_, Infallible>(Bytes::from(bytes)),
            Ok(Bytes::from(vec![last])),
        ]))
    } else {
        Body::from(bytes)
    }
}

fn counted_body() -> (Arc<AtomicUsize>, Body) {
    let calls = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&calls);
    let body = Body::from_stream(futures_util::stream::poll_fn(move |_| {
        count.fetch_add(1, Ordering::Relaxed);
        Poll::Ready(None::<Result<Bytes, Infallible>>)
    }));
    (calls, body)
}

#[tokio::test]
async fn headers_are_checked_before_credentials_with_health_exception() {
    let fixture = Fixture::new();
    let router = fixture.router(Arc::new(Gate::default()));
    for (path, host, status) in [
        ("/v1/health", "192.0.2.45:8101", StatusCode::OK),
        ("/v1/info", "192.0.2.45:8101", StatusCode::FORBIDDEN),
        ("/v1/openapi.json", "192.0.2.45:8101", StatusCode::FORBIDDEN),
        (
            "/v1/health",
            "person@localhost:8101",
            StatusCode::BAD_REQUEST,
        ),
        ("/v1/info", "localhost:", StatusCode::BAD_REQUEST),
        ("/v1/info", "localhost:0", StatusCode::BAD_REQUEST),
        ("/v1/info", "localhost:08101", StatusCode::BAD_REQUEST),
        ("/v1/info", "localhost.:8101", StatusCode::BAD_REQUEST),
        ("/v1/info", "[0::1]:8101", StatusCode::OK),
        (
            "http://LOCALHOST:8101/v1/info",
            "localhost:8101",
            StatusCode::OK,
        ),
        (
            "http://elsewhere:8101/v1/info",
            "localhost:8101",
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let mut req = fixture.request(Method::GET, path, None, Body::empty());
        req.headers_mut().insert(HOST, value(host));
        let response = send(router.clone(), req).await;
        assert_eq!(response.status(), status, "{path} with {host}");
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    }
    for (origin, status) in [
        ("HTTPS://CONSOLE.EXAMPLE", StatusCode::OK),
        ("https://console.example:443", StatusCode::OK),
        ("https://console.example:80", StatusCode::FORBIDDEN),
        ("https://console.example:0443", StatusCode::BAD_REQUEST),
        ("https://console.example/", StatusCode::BAD_REQUEST),
        ("null", StatusCode::FORBIDDEN),
        ("https://attacker.example", StatusCode::FORBIDDEN),
    ] {
        let mut req = fixture.request(Method::GET, "/v1/health", None, Body::empty());
        req.headers_mut().insert(ORIGIN, value(origin));
        assert_eq!(send(router.clone(), req).await.status(), status, "{origin}");
    }
    for (name, item) in [
        (HOST, "localhost:8101".to_owned()),
        (ORIGIN, "https://console.example".to_owned()),
        (HUB, fixture.state.storage.hub_id().to_string()),
    ] {
        let mut req = fixture.request(Method::GET, "/v1/health", None, Body::empty());
        req.headers_mut().insert(name.clone(), value(&item));
        req.headers_mut().append(name, value(&item));
        problem(
            send(router.clone(), req).await,
            StatusCode::BAD_REQUEST,
            code::INVALID_INPUT,
        )
        .await;
    }
    let (polls, body) = counted_body();
    let mut req = fixture.request(Method::POST, "/v1/test/json", None, body);
    req.headers_mut()
        .insert(HUB, value(&HubId::new().to_string()));
    problem(
        send(router.clone(), req).await,
        StatusCode::CONFLICT,
        code::HUB_IDENTITY_MISMATCH,
    )
    .await;
    assert_eq!(polls.load(Ordering::Relaxed), 0);
    let mut req = fixture.request(Method::GET, "/v1/health", None, Body::empty());
    req.headers_mut().insert(HUB, value("malformed id"));
    problem(
        send(router, req).await,
        StatusCode::BAD_REQUEST,
        code::INVALID_INPUT,
    )
    .await;
    fixture.finish().await;
}

#[tokio::test]
async fn credentials_and_admission_are_separate_from_body_and_control_routes() {
    let fixture = Fixture::new();
    let gate = Arc::new(Gate::default());
    let router = fixture.router(Arc::clone(&gate));
    let in_progress = tokio::spawn(send(
        router.clone(),
        fixture.request(
            Method::POST,
            "/v1/test/hold",
            Some(&fixture.api),
            Body::empty(),
        ),
    ));
    tokio::time::timeout(Duration::from_secs(5), gate.entered.notified())
        .await
        .unwrap();
    for bad in [None, Some(&fixture.enrollment), Some(&fixture.node)] {
        let (polls, body) = counted_body();
        let response = send(
            router.clone(),
            fixture.request(Method::POST, "/v1/test/json", bad, body),
        )
        .await;
        problem(response, StatusCode::UNAUTHORIZED, code::UNAUTHENTICATED).await;
        assert_eq!(polls.load(Ordering::Relaxed), 0);
    }
    let (polls, body) = counted_body();
    let response = send(
        router.clone(),
        fixture.request(Method::POST, "/v1/test/json", Some(&fixture.api), body),
    )
    .await;
    assert!(
        problem(response, StatusCode::SERVICE_UNAVAILABLE, code::OVERLOADED)
            .await
            .retryable
    );
    assert_eq!(polls.load(Ordering::Relaxed), 0);

    let res = send(
        router.clone(),
        fixture.request(
            Method::POST,
            "/v1/test/control",
            Some(&fixture.api),
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    let res = send(
        router.clone(),
        fixture.request(Method::GET, "/v1/info", None, Body::empty()),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let res = send(
        router.clone(),
        fixture.request(
            Method::GET,
            "/v1/bridge/connect",
            Some(&fixture.node),
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    gate.release.notify_one();
    assert_eq!(in_progress.await.unwrap().status(), StatusCode::NO_CONTENT);
    let mut req = fixture.request(
        Method::POST,
        "/v1/enrollment/exchange",
        Some(&fixture.enrollment),
        Body::from("{}"),
    );
    req.headers_mut()
        .insert(CONTENT_TYPE, value("application/json"));
    assert_eq!(
        send(router.clone(), req).await.status(),
        StatusCode::NO_CONTENT
    );
    for (method, path, credential) in [
        (Method::GET, "/v1/bridge/connect", &fixture.api),
        (Method::GET, "/v1/bridge/connect", &fixture.enrollment),
        (Method::POST, "/v1/enrollment/exchange", &fixture.api),
        (Method::POST, "/v1/enrollment/exchange", &fixture.node),
    ] {
        let (polls, body) = counted_body();
        let res = send(
            router.clone(),
            fixture.request(method, path, Some(credential), body),
        )
        .await;
        problem(res, StatusCode::UNAUTHORIZED, code::UNAUTHENTICATED).await;
        assert_eq!(polls.load(Ordering::Relaxed), 0);
    }
    let mut dup = fixture.request(
        Method::POST,
        "/v1/test/json",
        Some(&fixture.api),
        Body::empty(),
    );
    dup.headers_mut().append(AUTHORIZATION, fixture.api.clone());
    problem(
        send(router, dup).await,
        StatusCode::UNAUTHORIZED,
        code::UNAUTHENTICATED,
    )
    .await;
    fixture.finish().await;
}

#[tokio::test]
async fn malformed_credentials_do_not_need_a_database_reader() {
    let fixture = Fixture::new();
    let router = fixture.router(Arc::new(Gate::default()));
    let malformed = [
        fixture.request(Method::POST, "/v1/test/json", None, Body::empty()),
        fixture.request(
            Method::POST,
            "/v1/enrollment/exchange",
            Some(&fixture.api),
            Body::empty(),
        ),
        fixture.request(
            Method::GET,
            "/v1/bridge/connect",
            Some(&fixture.api),
            Body::empty(),
        ),
    ];
    let valid = fixture.request(
        Method::POST,
        "/v1/test/json",
        Some(&fixture.api),
        Body::empty(),
    );
    fixture.finish().await;
    for req in malformed {
        let response = send(router.clone(), req).await;
        problem(response, StatusCode::UNAUTHORIZED, code::UNAUTHENTICATED).await;
    }
    let response = send(router, valid).await;
    problem(response, StatusCode::SERVICE_UNAVAILABLE, code::OVERLOADED).await;
}

#[tokio::test]
async fn canceled_http_request_keeps_pre_auth_slot_until_sqlite_finishes() {
    let fixture = Fixture::new();
    let mut state = fixture.state.clone();
    Arc::make_mut(&mut state.config).max_pre_auth_in_flight = 1;
    let clock = Arc::new(BlockingClock {
        now: state.clock.wall_now_ms(),
        entered: Notify::new(),
        released: Mutex::new(false),
        resume: Condvar::new(),
    });
    state.clock = clock.clone();
    let router = assemble(state, 8101, routes_for_tests(Arc::new(Gate::default()))).unwrap();
    let authenticating = tokio::spawn(send(
        router.clone(),
        fixture.request(
            Method::POST,
            "/v1/test/json",
            Some(&fixture.api),
            Body::empty(),
        ),
    ));
    tokio::time::timeout(Duration::from_secs(2), clock.entered.notified())
        .await
        .unwrap();
    authenticating.abort();
    assert!(authenticating.await.unwrap_err().is_cancelled());

    let (polls, body) = counted_body();
    let protected = send(
        router.clone(),
        fixture.request(Method::POST, "/v1/test/json", Some(&fixture.api), body),
    )
    .await;
    let public = send(
        router.clone(),
        fixture.request(Method::GET, "/v1/health", None, Body::empty()),
    )
    .await;
    let mut mismatched = fixture.request(
        Method::POST,
        "/v1/test/control",
        Some(&fixture.api),
        Body::empty(),
    );
    mismatched
        .headers_mut()
        .insert(HUB, value(&HubId::new().to_string()));
    let mismatch = send(router, mismatched).await;

    *clock.released.lock().unwrap() = true;
    clock.resume.notify_all();
    assert!(
        problem(protected, StatusCode::SERVICE_UNAVAILABLE, code::OVERLOADED)
            .await
            .retryable
    );
    assert_eq!(polls.load(Ordering::Relaxed), 0);
    assert_eq!(public.status(), StatusCode::OK);
    problem(mismatch, StatusCode::CONFLICT, code::HUB_IDENTITY_MISMATCH).await;
    fixture.finish().await;
}

#[tokio::test]
async fn exact_body_limits_cover_known_lengths_and_streams() {
    let fixture = Fixture::new();
    let router = fixture.router(Arc::new(Gate::default()));
    for (path, limit, bearer) in [
        ("/v1/test/json", API_LIMIT, &fixture.api),
        ("/v1/enrollment/tokens", ENROLLMENT_LIMIT, &fixture.api),
        (
            "/v1/enrollment/exchange",
            ENROLLMENT_LIMIT,
            &fixture.enrollment,
        ),
    ] {
        for chunked in [false, true] {
            for size in [limit, limit + 1] {
                let mut req =
                    fixture.request(Method::POST, path, Some(bearer), json_body(size, chunked));
                req.headers_mut()
                    .insert(CONTENT_TYPE, value("application/json"));
                if chunked {
                    req.headers_mut()
                        .insert(TRANSFER_ENCODING, value("chunked"));
                } else {
                    req.headers_mut()
                        .insert(CONTENT_LENGTH, value(&size.to_string()));
                }
                let response = send(router.clone(), req).await;
                if size <= limit {
                    assert_eq!(
                        response.status(),
                        StatusCode::NO_CONTENT,
                        "{path} at {size}"
                    );
                } else {
                    problem(
                        response,
                        StatusCode::PAYLOAD_TOO_LARGE,
                        code::BODY_TOO_LARGE,
                    )
                    .await;
                }
            }
        }
    }
    fixture.finish().await;
}

#[tokio::test]
async fn bodyless_mutations_fail_on_first_byte_and_timeouts_become_problems() {
    let fixture = Fixture::new();
    let router = fixture.router(Arc::new(Gate::default()));
    for method in [Method::POST, Method::DELETE] {
        for length in [1, API_LIMIT + 1] {
            let (polls, body) = counted_body();
            let mut req =
                fixture.request(method.clone(), "/v1/test/control", Some(&fixture.api), body);
            req.headers_mut()
                .insert(CONTENT_LENGTH, value(&length.to_string()));
            let res = send(router.clone(), req).await;
            if length == 1 {
                problem(res, StatusCode::BAD_REQUEST, code::INVALID_INPUT).await;
            } else {
                problem(res, StatusCode::PAYLOAD_TOO_LARGE, code::BODY_TOO_LARGE).await;
            }
            assert_eq!(polls.load(Ordering::Relaxed), 0);
        }
        let body = Body::from_stream(
            futures_util::stream::once(async { Ok::<_, Infallible>(Bytes::from_static(b"x")) })
                .chain(futures_util::stream::pending()),
        );
        let mut req = fixture.request(method.clone(), "/v1/test/control", Some(&fixture.api), body);
        req.headers_mut()
            .insert(TRANSFER_ENCODING, value("chunked"));
        let response = tokio::time::timeout(Duration::from_secs(5), send(router.clone(), req))
            .await
            .unwrap();
        problem(response, StatusCode::BAD_REQUEST, code::INVALID_INPUT).await;

        let (polls, body) = counted_body();
        let mut req = fixture.request(method, "/v1/test/control", Some(&fixture.api), body);
        req.headers_mut()
            .insert(TRANSFER_ENCODING, value("chunked"));
        assert_eq!(
            send(router.clone(), req).await.status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(polls.load(Ordering::Relaxed), 1);
    }

    for path in ["/v1/test/control", "/v1/test/json"] {
        let body = Body::from_stream(futures_util::stream::iter([Err::<Bytes, _>(
            ReadIdleTimeout,
        )]));
        let mut req = fixture.request(Method::POST, path, Some(&fixture.api), body);
        req.headers_mut()
            .insert(CONTENT_TYPE, value("application/json"));
        let response = send(router.clone(), req).await;
        assert_eq!(response.headers()[http::header::CONNECTION], "close");
        problem(response, StatusCode::REQUEST_TIMEOUT, code::REQUEST_TIMEOUT).await;
    }
    fixture.finish().await;
}

#[tokio::test]
async fn extractor_failures_and_routing_errors_are_stable_wire_problems() {
    let fixture = Fixture::new();
    let router = fixture.router(Arc::new(Gate::default()));
    for body in ["{", "{\"unknown\":true}"] {
        let mut req = fixture.request(
            Method::POST,
            "/v1/test/json",
            Some(&fixture.api),
            Body::from(body),
        );
        req.headers_mut()
            .insert(CONTENT_TYPE, value("application/json"));
        problem(
            send(router.clone(), req).await,
            StatusCode::BAD_REQUEST,
            code::INVALID_INPUT,
        )
        .await;
    }
    let req = fixture.request(
        Method::POST,
        "/v1/test/json",
        Some(&fixture.api),
        Body::from("{}"),
    );
    problem(
        send(router.clone(), req).await,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        code::UNSUPPORTED_MEDIA_TYPE,
    )
    .await;
    for path in [
        "/v1/test/params/invalid?mode=default",
        "/v1/test/params/1?unknown=value",
    ] {
        let req = fixture.request(Method::GET, path, Some(&fixture.api), Body::empty());
        problem(
            send(router.clone(), req).await,
            StatusCode::BAD_REQUEST,
            code::INVALID_INPUT,
        )
        .await;
    }
    let res = send(
        router.clone(),
        fixture.request(Method::PUT, "/v1/test/control", None, Body::empty()),
    )
    .await;
    let allow = res.headers()[ALLOW].to_str().unwrap();
    assert!(allow.split(',').any(|method| method.trim() == "POST"));
    assert!(allow.split(',').any(|method| method.trim() == "DELETE"));
    problem(
        res,
        StatusCode::METHOD_NOT_ALLOWED,
        code::METHOD_NOT_ALLOWED,
    )
    .await;

    let res = send(
        router,
        fixture.request(Method::GET, "/v1/events/stream", None, Body::empty()),
    )
    .await;
    assert_eq!(res.headers()["x-accel-buffering"], "no");
    problem(res, StatusCode::NOT_FOUND, code::NOT_FOUND).await;
    fixture.finish().await;
}

#[tokio::test]
async fn openapi_matches_input_and_boundary_response_contracts() {
    let fixture = Fixture::new();
    let hub = router(fixture.state.clone(), 8101).unwrap();
    let response = send(
        hub,
        fixture.request(Method::GET, "/v1/openapi.json", None, Body::empty()),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let doc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    for (schema, field) in [
        ("MintedToken", "token"),
        ("EnrollmentIssued", "enrollment_token"),
        ("EnrollmentExchanged", "node_token"),
    ] {
        let credential = &doc["components"]["schemas"][schema]["properties"][field];
        assert_eq!(credential["type"], "string");
        assert_eq!(credential["format"], "password");
        assert!(credential.get("writeOnly").is_none());
    }

    let principal_put = &doc["paths"]["/v1/principals/{principal_ref}"]["put"];
    let principal_schema = &principal_put["requestBody"]["content"]["application/json"]["schema"];
    let schema = serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": principal_schema["$ref"].as_str().unwrap(),
        "components": doc["components"],
    });
    let validator = jsonschema::validator_for(&schema).unwrap();
    assert!(validator.is_valid(&serde_json::json!({})));
    assert!(validator.is_valid(&serde_json::json!({"kind": "agent"})));
    assert!(!validator.is_valid(&serde_json::json!({"kind": null})));
    let kind = &doc["components"]["schemas"]["PrincipalPut"]["properties"]["kind"];
    assert!(
        kind["description"]
            .as_str()
            .unwrap()
            .contains("Administrators must supply")
    );

    let ttl = &doc["components"]["schemas"]["MintEnrollment"]["properties"]["ttl_ms"];
    assert!(ttl.get("default").is_none());
    assert_eq!(ttl["minimum"].as_f64(), Some(1.0));
    assert!(
        ttl["description"]
            .as_str()
            .unwrap()
            .contains("orchestrator_enrollment_ttl_ms")
    );

    let paths = &doc["paths"];
    let problem_content = |operation: &serde_json::Value, statuses: &[&str]| {
        for status in statuses {
            assert_eq!(
                operation["responses"][status]["content"]["application/problem+json"]["schema"]["$ref"],
                "#/components/schemas/ProblemDetails",
                "missing problem schema for {} {status}",
                operation["operationId"],
            );
        }
    };
    for path in ["/v1/enrollment/tokens", "/v1/enrollment/exchange"] {
        problem_content(
            &paths[path]["post"],
            &[
                "400", "401", "403", "408", "409", "413", "415", "500", "503",
            ],
        );
    }
    assert!(paths["/v1/enrollment/tokens"]["post"]["responses"]["201"].is_object());
    let bodyless = &paths["/v1/nodes/{id}"]["delete"];
    problem_content(bodyless, &["401", "404", "408", "413", "503"]);
    assert!(bodyless["responses"].get("415").is_none());
    let protected_get = &paths["/v1/nodes/{id}"]["get"];
    problem_content(protected_get, &["400", "401", "404", "503"]);
    for status in ["408", "413", "415"] {
        assert!(protected_get["responses"].get(status).is_none());
    }
    let health = &paths["/v1/health"]["get"];
    problem_content(health, &["400", "403", "409"]);
    assert!(health["responses"].get("401").is_none());
    assert!(health["responses"].get("503").is_none());
    fixture.finish().await;
}

#[tokio::test]
async fn openapi_bytes_are_a_per_router_artifact_with_weak_etag_matching() {
    let fixture = Fixture::new();
    let router = router(fixture.state.clone(), 8101).unwrap();
    let make = || fixture.request(Method::GET, "/v1/openapi.json", None, Body::empty());
    let res = send(router.clone(), make()).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()[CONTENT_TYPE], "application/json");
    let etag = res.headers()[ETAG].to_str().unwrap().to_owned();
    assert_eq!(etag.len(), 66);
    assert!(etag.starts_with('"') && etag.ends_with('"'));
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(bytes.last(), Some(&b'\n'));

    let doc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(doc["openapi"].as_str().unwrap().starts_with("3.1."));
    for scheme in ["api_bearer", "enrollment_bearer", "node_bearer"] {
        assert_eq!(
            doc["components"]["securitySchemes"][scheme]["scheme"],
            "bearer"
        );
    }
    assert_eq!(
        doc["paths"]["/v1/health"]["get"]["security"],
        serde_json::json!([])
    );
    assert!(doc["paths"]["/v1/me"]["get"].is_object());
    assert!(doc["paths"]["/v1/enrollment/exchange"]["post"].is_object());
    assert!(doc["paths"]["/mcp/{slug}"].is_null());

    for fields in [
        vec![etag.clone()],
        vec![format!("W/{etag}")],
        vec![format!("\"with,a,comma\", W/{etag}")],
        vec!["\"other\"".to_owned(), format!("W/{etag}")],
        vec!["*".to_owned()],
    ] {
        let mut req = make();
        for field in &fields {
            req.headers_mut().append(IF_NONE_MATCH, value(field));
        }
        let res = send(router.clone(), req).await;
        assert_eq!(res.status(), StatusCode::NOT_MODIFIED, "{fields:?}");
        assert_eq!(res.headers()[CACHE_CONTROL], "no-store");
        assert_eq!(res.headers()[ETAG], etag);
        assert!(
            res.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty()
        );
    }
    let mut req = make();
    req.headers_mut()
        .insert(IF_NONE_MATCH, value("\"unknown\""));
    let res = send(router, req).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.into_body().collect().await.unwrap().to_bytes(), bytes);
    assert_eq!(openapi_bytes().unwrap(), bytes);
    fixture.finish().await;
}

#[tokio::test]
async fn streaming_response_holds_lane_permits_until_body_finishes_or_drops() {
    let fixture = Fixture::new();
    let app_release = Arc::new(Notify::new());
    let ctl_release = Arc::new(Notify::new());
    let stream_handler = |release: Arc<Notify>| {
        move || async move {
            let body = Body::from_stream(futures_util::stream::once(async move {
                release.notified().await;
                Ok::<_, Infallible>(Bytes::from_static(b"done"))
            }));
            (StatusCode::OK, body).into_response()
        }
    };
    let routes = RouteGroups {
        application: OpenApiRouter::default()
            .route(
                "/v1/test/stream",
                get(stream_handler(Arc::clone(&app_release))),
            )
            .route("/v1/test/ok", get(|| async { StatusCode::NO_CONTENT })),
        control: OpenApiRouter::default()
            .route(
                "/v1/test/ctl-stream",
                post(stream_handler(Arc::clone(&ctl_release))),
            )
            .route("/v1/test/ctl-ok", post(|| async { StatusCode::NO_CONTENT })),
        ..RouteGroups::default()
    };
    let router = assemble(fixture.state.clone(), 8101, routes).unwrap();

    // Application streaming response holds its permit until body completes/drops.
    let app_res = send(
        router.clone(),
        fixture.request(
            Method::GET,
            "/v1/test/stream",
            Some(&fixture.api),
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(app_res.status(), StatusCode::OK);
    problem(
        send(
            router.clone(),
            fixture.request(
                Method::GET,
                "/v1/test/ok",
                Some(&fixture.api),
                Body::empty(),
            ),
        )
        .await,
        StatusCode::SERVICE_UNAVAILABLE,
        code::OVERLOADED,
    )
    .await;
    app_release.notify_one();
    assert_eq!(
        app_res.into_body().collect().await.unwrap().to_bytes(),
        Bytes::from_static(b"done")
    );
    assert_eq!(
        send(
            router.clone(),
            fixture.request(
                Method::GET,
                "/v1/test/ok",
                Some(&fixture.api),
                Body::empty()
            ),
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );

    // Control streaming response holds its permit until dropped.
    let ctl_res = send(
        router.clone(),
        fixture.request(
            Method::POST,
            "/v1/test/ctl-stream",
            Some(&fixture.api),
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(ctl_res.status(), StatusCode::OK);
    problem(
        send(
            router.clone(),
            fixture.request(
                Method::POST,
                "/v1/test/ctl-ok",
                Some(&fixture.api),
                Body::empty(),
            ),
        )
        .await,
        StatusCode::SERVICE_UNAVAILABLE,
        code::OVERLOADED,
    )
    .await;
    drop(ctl_res);
    assert_eq!(
        send(
            router,
            fixture.request(
                Method::POST,
                "/v1/test/ctl-ok",
                Some(&fixture.api),
                Body::empty()
            ),
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    fixture.finish().await;
}

#[tokio::test]
async fn per_principal_slots_enrollment_cap_and_control_read_pool_stay_isolated() {
    let fixture = Fixture::new();
    let second_principal = PrincipalId::new_for_kind(PrincipalKind::Member);
    let second_token_id = TokenId::new_for_kind(PrincipalKind::Member);
    let second_issued = fixture.state.vault.issue_token(second_token_id).unwrap();
    let second_verifier = second_issued.verifier.as_str().to_owned();
    let now = fixture.state.clock.wall_now_ms();
    fixture
        .state
        .storage
        .execute_work(0, move |tx| {
            tx.conn().execute(
                "INSERT INTO principals(principal_id, name, kind, created_at_ms, updated_at_ms)
                 VALUES (?1, 'second', 'member', ?2, ?2)",
                params![second_principal.to_string(), now],
            )?;
            tx.conn().execute(
                "INSERT INTO auth_tokens(token_id, principal_id, created_by, label, verifier_hmac, created_at_ms)
                 VALUES (?1, ?2, ?2, 'second', ?3, ?4)",
                params![
                    second_token_id.to_string(),
                    second_principal.to_string(),
                    second_verifier,
                    now
                ],
            )?;
            Ok::<_, crate::storage::WriteTxError<Infallible>>(())
        })
        .await
        .unwrap();
    let mut second_bearer =
        HeaderValue::from_str(&format!("Bearer {}", second_issued.secret.expose_secret())).unwrap();
    second_bearer.set_sensitive(true);

    // 1. Per-principal limit = 1 with max_app_requests = 8 isolates principal A from principal B,
    //    and enrollment exchange is capped at 4 concurrent slots per EnrollmentId.
    let mut state = fixture.state.clone();
    let cfg = Arc::make_mut(&mut state.config);
    cfg.max_app_requests = 8;
    cfg.max_requests_per_principal = 1;
    cfg.max_control_requests = 1;
    let hold_gate = Arc::new(Gate::default());
    let enroll_entered = Arc::new(AtomicUsize::new(0));
    let enroll_all_in = Arc::new(Notify::new());
    let enroll_release = Arc::new(Notify::new());
    let ee = Arc::clone(&enroll_entered);
    let ea = Arc::clone(&enroll_all_in);
    let er = Arc::clone(&enroll_release);
    let routes = RouteGroups {
        application: OpenApiRouter::default()
            .route(
                "/v1/test/hold",
                post(hold).layer(Extension(Arc::clone(&hold_gate))),
            )
            .route("/v1/test/ok", get(|| async { StatusCode::NO_CONTENT })),
        control: OpenApiRouter::default().route("/v1/test/control", post(control)),
        enrollment_exchange: OpenApiRouter::default().route(
            "/v1/enrollment/exchange",
            post(move |EnrollmentCaller(_): EnrollmentCaller| {
                let ee = Arc::clone(&ee);
                let ea = Arc::clone(&ea);
                let er = Arc::clone(&er);
                async move {
                    if ee.fetch_add(1, Ordering::SeqCst) + 1 == 4 {
                        ea.notify_one();
                    }
                    er.notified().await;
                    StatusCode::NO_CONTENT
                }
            }),
        ),
        ..RouteGroups::default()
    };
    let router = assemble(state.clone(), 8101, routes).unwrap();

    let held = tokio::spawn(send(
        router.clone(),
        fixture.request(
            Method::POST,
            "/v1/test/hold",
            Some(&fixture.api),
            Body::empty(),
        ),
    ));
    tokio::time::timeout(Duration::from_secs(5), hold_gate.entered.notified())
        .await
        .unwrap();
    // Principal A is rejected by its per-principal cap while principal B still succeeds.
    problem(
        send(
            router.clone(),
            fixture.request(
                Method::GET,
                "/v1/test/ok",
                Some(&fixture.api),
                Body::empty(),
            ),
        )
        .await,
        StatusCode::SERVICE_UNAVAILABLE,
        code::OVERLOADED,
    )
    .await;
    assert_eq!(
        send(
            router.clone(),
            fixture.request(
                Method::GET,
                "/v1/test/ok",
                Some(&second_bearer),
                Body::empty()
            ),
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    hold_gate.release.notify_one();
    assert_eq!(held.await.unwrap().status(), StatusCode::NO_CONTENT);

    // 4 concurrent enrollment exchanges for one ticket fill the per-enrollment cap;
    // the 5th gets 503 overloaded while an application API request still succeeds.
    let mut exchanges = Vec::new();
    for _ in 0..4 {
        exchanges.push(tokio::spawn(send(
            router.clone(),
            fixture.request(
                Method::POST,
                "/v1/enrollment/exchange",
                Some(&fixture.enrollment),
                Body::empty(),
            ),
        )));
    }
    tokio::time::timeout(Duration::from_secs(5), enroll_all_in.notified())
        .await
        .unwrap();
    problem(
        send(
            router.clone(),
            fixture.request(
                Method::POST,
                "/v1/enrollment/exchange",
                Some(&fixture.enrollment),
                Body::empty(),
            ),
        )
        .await,
        StatusCode::SERVICE_UNAVAILABLE,
        code::OVERLOADED,
    )
    .await;
    assert_eq!(
        send(
            router.clone(),
            fixture.request(
                Method::GET,
                "/v1/test/ok",
                Some(&second_bearer),
                Body::empty()
            ),
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    enroll_release.notify_waiters();
    for task in exchanges {
        assert_eq!(task.await.unwrap().status(), StatusCode::NO_CONTENT);
    }

    // 2. Saturating all 6 general ReadPool readers must NOT block control-lane auth.
    let pool_entered = Arc::new(AtomicUsize::new(0));
    let pool_all_in = Arc::new(Notify::new());
    let pool_release = Arc::new((Mutex::new(false), Condvar::new()));
    let mut blockers = Vec::new();
    for _ in 0..6 {
        let storage = state.storage.clone();
        let pe = Arc::clone(&pool_entered);
        let pa = Arc::clone(&pool_all_in);
        let pr = Arc::clone(&pool_release);
        blockers.push(tokio::spawn(async move {
            storage
                .read_snapshot(move |_conn| {
                    if pe.fetch_add(1, Ordering::SeqCst) + 1 == 6 {
                        pa.notify_one();
                    }
                    let (lock, cv) = &*pr;
                    drop(
                        cv.wait_timeout_while(
                            lock.lock().unwrap(),
                            Duration::from_secs(5),
                            |released| !*released,
                        )
                        .unwrap(),
                    );
                    Ok::<_, StorageError>(())
                })
                .await
                .unwrap();
        }));
    }
    tokio::time::timeout(Duration::from_secs(5), pool_all_in.notified())
        .await
        .unwrap();
    // Control lane uses its dedicated control_pre_auth + control ReadPool readers.
    let control_res = tokio::time::timeout(
        Duration::from_secs(2),
        send(
            router.clone(),
            fixture.request(
                Method::POST,
                "/v1/test/control",
                Some(&fixture.api),
                Body::empty(),
            ),
        ),
    )
    .await
    .unwrap();
    assert_eq!(control_res.status(), StatusCode::NO_CONTENT);
    drop(control_res);
    *pool_release.0.lock().unwrap() = true;
    pool_release.1.notify_all();
    for task in blockers {
        task.await.unwrap();
    }
    fixture.finish().await;
}

#[test]
fn app_cpu_offload_bulkhead_preserves_control_lane_under_capped_blocking_pool() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(crate::cli::HUB_MAX_BLOCKING_THREADS)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let fixture = Fixture::new();
        let state = fixture.state.clone();
        let entered = Arc::new(AtomicUsize::new(0));
        let all_in = Arc::new(Notify::new());
        let release = Arc::new((Mutex::new(false), Condvar::new()));

        // Phase 1: occupy all `MAX_APP_CPU_OFFLOAD` (16) active blocking slots
        // and hold them open behind a condvar.
        let mut active = Vec::new();
        for _ in 0..super::MAX_APP_CPU_OFFLOAD {
            let state = state.clone();
            let entered = Arc::clone(&entered);
            let all_in = Arc::clone(&all_in);
            let release = Arc::clone(&release);
            active.push(tokio::spawn(async move {
                let _ = state
                    .run_cpu(move || {
                        if entered.fetch_add(1, Ordering::SeqCst) + 1 == super::MAX_APP_CPU_OFFLOAD
                        {
                            all_in.notify_one();
                        }
                        let (lock, cv) = &*release;
                        drop(
                            cv.wait_timeout_while(
                                lock.lock().unwrap(),
                                Duration::from_secs(5),
                                |done| !*done,
                            )
                            .unwrap(),
                        );
                    })
                    .await;
            }));
        }
        tokio::time::timeout(Duration::from_secs(5), all_in.notified())
            .await
            .unwrap();
        assert_eq!(state.cpu_offload.available_permits(), 0);
        assert_eq!(entered.load(Ordering::SeqCst), super::MAX_APP_CPU_OFFLOAD);

        // Phase 2: enqueue 16 queued callers to cancel plus 48 waiting callers
        // (16 active + 48 live waiters = 64 == `HUB_MAX_BLOCKING_THREADS`),
        // then deterministically abort BOTH the 16 active mid-flight callers
        // AND the 16 queued callers. Because `OwnedSemaphorePermit` lives
        // inside the `spawn_blocking` closure, cancelling the 16 active async
        // tasks must NOT release permits early or let any waiting task enter
        // until the blocking closures actually unwind.
        let waiter_count = crate::cli::HUB_MAX_BLOCKING_THREADS - super::MAX_APP_CPU_OFFLOAD;
        let queued_started = Arc::new(AtomicUsize::new(0));
        let all_queued = Arc::new(Notify::new());
        let mut queued_to_cancel = Vec::new();
        for _ in 0..16 {
            let state = state.clone();
            let entered = Arc::clone(&entered);
            let queued_started = Arc::clone(&queued_started);
            let all_queued = Arc::clone(&all_queued);
            queued_to_cancel.push(tokio::spawn(async move {
                if queued_started.fetch_add(1, Ordering::SeqCst) + 1 == 16 {
                    all_queued.notify_one();
                }
                let _ = state
                    .run_cpu(move || {
                        entered.fetch_add(1, Ordering::SeqCst);
                    })
                    .await;
            }));
        }
        tokio::time::timeout(Duration::from_secs(5), all_queued.notified())
            .await
            .unwrap();
        let mut waiters = Vec::with_capacity(waiter_count);
        for _ in 0..waiter_count {
            let state = state.clone();
            let entered = Arc::clone(&entered);
            waiters.push(tokio::spawn(async move {
                state
                    .run_cpu(move || {
                        entered.fetch_add(1, Ordering::SeqCst);
                    })
                    .await
                    .unwrap();
            }));
        }
        // Let the queued tasks enter `cpu_offload.acquire_owned()` before
        // aborting them alongside the 16 active mid-flight tasks.
        tokio::time::sleep(Duration::from_millis(10)).await;
        for task in active {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        }
        for task in queued_to_cancel {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        }
        // Give the scheduler a window to prove none of the 48 waiting tasks
        // can sneak past the still-blocked 16 permits after active cancellation.
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(state.cpu_offload.available_permits(), 0);
        assert_eq!(entered.load(Ordering::SeqCst), super::MAX_APP_CPU_OFFLOAD);

        // Control and Auth ReadPool snapshots must execute immediately without
        // waiting on any of the active or queued app-lane tasks.
        tokio::time::timeout(
            Duration::from_secs(1),
            state.storage.read_control_snapshot(|conn| {
                conn.query_row("SELECT 1", [], |row| row.get::<_, i64>(0))
                    .map_err(StorageError::from)
            }),
        )
        .await
        .unwrap()
        .unwrap();
        tokio::time::timeout(
            Duration::from_secs(1),
            state.storage.read_auth_snapshot(|conn| {
                conn.query_row("SELECT 1", [], |row| row.get::<_, i64>(0))
                    .map_err(StorageError::from)
            }),
        )
        .await
        .unwrap()
        .unwrap();

        *release.0.lock().unwrap() = true;
        release.1.notify_all();
        for task in waiters {
            tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .unwrap()
                .unwrap();
        }
        // Deterministically wait for every detached active blocking closure to
        // unwind and return its `OwnedSemaphorePermit` (zero permit leaks).
        let all_permits = tokio::time::timeout(
            Duration::from_secs(5),
            state
                .cpu_offload
                .acquire_many(super::MAX_APP_CPU_OFFLOAD as u32),
        )
        .await
        .unwrap()
        .unwrap();
        drop(all_permits);
        assert_eq!(
            entered.load(Ordering::SeqCst),
            super::MAX_APP_CPU_OFFLOAD + waiter_count
        );
        assert_eq!(
            state.cpu_offload.available_permits(),
            super::MAX_APP_CPU_OFFLOAD
        );
        fixture.finish().await;
    });
}

#[tokio::test]
async fn openapi_metadata_caps_extensions_and_live_response_schemas() {
    let doc_value: serde_json::Value = serde_json::to_value(openapi_doc().unwrap()).unwrap();
    for (path, path_item) in doc_value["paths"].as_object().unwrap() {
        for method in ["get", "post", "put", "delete", "patch"] {
            if let Some(op) = path_item.get(method) {
                let tags = op["tags"].as_array().unwrap();
                assert!(!tags.is_empty(), "missing tag on {method} {path}");
                for (status, resp) in op["responses"].as_object().unwrap() {
                    let desc = resp["description"].as_str().unwrap_or("");
                    assert!(
                        !desc.is_empty(),
                        "empty description on {method} {path} {status}"
                    );
                }
                if let Some(params) = op.get("parameters").and_then(|v| v.as_array()) {
                    for param in params {
                        if param["name"] == "limit" {
                            assert_eq!(param["schema"]["minimum"].as_f64(), Some(1.0));
                            let max = if path == "/v1/events" { 500.0 } else { 200.0 };
                            assert_eq!(param["schema"]["maximum"].as_f64(), Some(max));
                        }
                    }
                }
            }
        }
    }
    let schemas = &doc_value["components"]["schemas"];
    assert_eq!(
        schemas["PrincipalPut"]["properties"]["allowed_node_tags"]["maxItems"].as_u64(),
        Some(64)
    );
    assert_eq!(
        schemas["MintEnrollment"]["properties"]["tags"]["maxItems"].as_u64(),
        Some(64)
    );

    // Validate live serialized Hub responses against their generated OpenAPI schemas.
    let fixture = Fixture::new();
    let hub = router(fixture.state.clone(), 8101).unwrap();
    for (path, bearer) in [
        ("/v1/health", None),
        ("/v1/info", None),
        ("/v1/admin/status", Some(&fixture.api)),
        ("/v1/me", Some(&fixture.api)),
        ("/v1/nodes", Some(&fixture.api)),
        ("/v1/principals", Some(&fixture.api)),
        ("/v1/tokens", Some(&fixture.api)),
        ("/v1/events", Some(&fixture.api)),
    ] {
        let res = send(
            hub.clone(),
            fixture.request(Method::GET, path, bearer, Body::empty()),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK, "{path}");
        let body: serde_json::Value =
            serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
        let schema_ref = doc_value["paths"][path]["get"]["responses"]["200"]["content"]
            ["application/json"]["schema"]["$ref"]
            .as_str()
            .unwrap();
        let validator = jsonschema::validator_for(&serde_json::json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$ref": schema_ref,
            "components": doc_value["components"],
        }))
        .unwrap();
        assert!(
            validator.is_valid(&body),
            "{path} failed {schema_ref}: {body}"
        );
    }
    fixture.finish().await;
}

#[tokio::test]
async fn control_lane_caps_non_admin_and_reserves_capacity_for_admin() {
    let fixture = Fixture::new();
    let now = fixture.state.clock.wall_now_ms();
    let mut member_bearers = Vec::new();
    for name in ["m1", "m2", "m3"] {
        let principal = PrincipalId::new_for_kind(PrincipalKind::Member);
        let token_id = TokenId::new_for_kind(PrincipalKind::Member);
        let issued = fixture.state.vault.issue_token(token_id).unwrap();
        let verifier = issued.verifier.as_str().to_owned();
        let name = name.to_owned();
        fixture
            .state
            .storage
            .execute_work(0, move |tx| {
                tx.conn().execute(
                    "INSERT INTO principals(principal_id, name, kind, created_at_ms, updated_at_ms)
                     VALUES (?1, ?2, 'member', ?3, ?3)",
                    params![principal.to_string(), name, now],
                )?;
                tx.conn().execute(
                    "INSERT INTO auth_tokens(token_id, principal_id, created_by, label, verifier_hmac, created_at_ms)
                     VALUES (?1, ?2, ?2, 'ctl-test', ?3, ?4)",
                    params![token_id.to_string(), principal.to_string(), verifier, now],
                )?;
                Ok::<_, crate::storage::WriteTxError<Infallible>>(())
            })
            .await
            .unwrap();
        let mut bearer =
            HeaderValue::from_str(&format!("Bearer {}", issued.secret.expose_secret())).unwrap();
        bearer.set_sensitive(true);
        member_bearers.push(bearer);
    }

    // Seed two non-global-admin callers that still carry PrincipalKind::Admin:
    // one without a global admin grant, and one whose token is narrowed (`limits=[]`).
    let mut non_global_admin_bearers = Vec::new();
    for (name, with_grant, limits_json) in [
        ("admin-no-grant", false, None::<&str>),
        ("admin-narrowed", true, Some("[]")),
    ] {
        let principal = PrincipalId::new_for_kind(PrincipalKind::Admin);
        let token_id = TokenId::new_for_kind(PrincipalKind::Admin);
        let issued = fixture.state.vault.issue_token(token_id).unwrap();
        let verifier = issued.verifier.as_str().to_owned();
        let name = name.to_owned();
        let limits = limits_json.map(str::to_owned);
        fixture
            .state
            .storage
            .execute_work(0, move |tx| {
                tx.conn().execute(
                    "INSERT INTO principals(principal_id, name, kind, created_at_ms, updated_at_ms)
                     VALUES (?1, ?2, 'admin', ?3, ?3)",
                    params![principal.to_string(), name, now],
                )?;
                if with_grant {
                    let grant_id = efferian_protocol::GrantId::new();
                    tx.conn().execute(
                        "INSERT INTO grants(grant_id, principal_id, capability, created_by, created_at_ms)
                         VALUES (?1, ?2, 'admin', ?2, ?3)",
                        params![grant_id.to_string(), principal.to_string(), now],
                    )?;
                }
                tx.conn().execute(
                    "INSERT INTO auth_tokens(token_id, principal_id, created_by, label, verifier_hmac, limits_json, created_at_ms)
                     VALUES (?1, ?2, ?2, 'ctl-test', ?3, ?4, ?5)",
                    params![
                        token_id.to_string(),
                        principal.to_string(),
                        verifier,
                        limits,
                        now
                    ],
                )?;
                Ok::<_, crate::storage::WriteTxError<Infallible>>(())
            })
            .await
            .unwrap();
        let mut bearer =
            HeaderValue::from_str(&format!("Bearer {}", issued.secret.expose_secret())).unwrap();
        bearer.set_sensitive(true);
        non_global_admin_bearers.push(bearer);
    }

    let mut state = fixture.state.clone();
    let cfg = Arc::make_mut(&mut state.config);
    cfg.max_control_requests = 4; // per_principal = 1, non_admin = 2, 2 reserved for Admin
    let gate_a = Arc::new(Gate::default());
    let gate_b = Arc::new(Gate::default());
    let routes = RouteGroups {
        control: OpenApiRouter::default()
            .route(
                "/v1/test/ctl-a",
                post(hold).layer(Extension(Arc::clone(&gate_a))),
            )
            .route(
                "/v1/test/ctl-b",
                post(hold).layer(Extension(Arc::clone(&gate_b))),
            )
            .route("/v1/test/ctl-ok", post(control)),
        ..RouteGroups::default()
    };
    let router = assemble(state, 8101, routes).unwrap();

    // Member 1 occupies its 1 per-principal control slot; a second call from Member 1 is rejected.
    let held_a = tokio::spawn(send(
        router.clone(),
        fixture.request(
            Method::POST,
            "/v1/test/ctl-a",
            Some(&member_bearers[0]),
            Body::empty(),
        ),
    ));
    tokio::time::timeout(Duration::from_secs(5), gate_a.entered.notified())
        .await
        .unwrap();
    problem(
        send(
            router.clone(),
            fixture.request(
                Method::POST,
                "/v1/test/ctl-ok",
                Some(&member_bearers[0]),
                Body::empty(),
            ),
        )
        .await,
        StatusCode::SERVICE_UNAVAILABLE,
        code::OVERLOADED,
    )
    .await;

    // Member 2 fills the 2nd (and final) non-admin control slot; Member 3, an
    // Admin without a global admin grant, and an Admin with narrowed limits=[]
    // are all rejected, while an unrestricted global Admin passes through.
    let held_b = tokio::spawn(send(
        router.clone(),
        fixture.request(
            Method::POST,
            "/v1/test/ctl-b",
            Some(&member_bearers[1]),
            Body::empty(),
        ),
    ));
    tokio::time::timeout(Duration::from_secs(5), gate_b.entered.notified())
        .await
        .unwrap();
    for rejected in std::iter::once(&member_bearers[2]).chain(non_global_admin_bearers.iter()) {
        problem(
            send(
                router.clone(),
                fixture.request(
                    Method::POST,
                    "/v1/test/ctl-ok",
                    Some(rejected),
                    Body::empty(),
                ),
            )
            .await,
            StatusCode::SERVICE_UNAVAILABLE,
            code::OVERLOADED,
        )
        .await;
    }
    assert_eq!(
        send(
            router,
            fixture.request(
                Method::POST,
                "/v1/test/ctl-ok",
                Some(&fixture.api),
                Body::empty(),
            ),
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );

    gate_a.release.notify_one();
    gate_b.release.notify_one();
    assert_eq!(held_a.await.unwrap().status(), StatusCode::NO_CONTENT);
    assert_eq!(held_b.await.unwrap().status(), StatusCode::NO_CONTENT);
    fixture.finish().await;
}

#[tokio::test]
async fn api_json_offloads_at_threshold_and_small_routes_enforce_role_before_body() {
    let fixture = Fixture::new();
    let test_router = fixture.router(Arc::new(Gate::default()));

    // 1. Saturating `AppState::cpu_offload` lets `< 4 KiB` `ApiJson` decode
    //    inline while blocking `>= 4 KiB` decoding until a permit is freed.
    let held = fixture
        .state
        .cpu_offload
        .acquire_many(MAX_APP_CPU_OFFLOAD as u32)
        .await
        .unwrap();
    let mut small_req = fixture.request(
        Method::POST,
        "/v1/test/json",
        Some(&fixture.api),
        json_body(JSON_OFFLOAD_BYTES - 1, false),
    );
    small_req
        .headers_mut()
        .insert(CONTENT_TYPE, value("application/json"));
    let small_resp =
        tokio::time::timeout(Duration::from_secs(2), send(test_router.clone(), small_req))
            .await
            .unwrap();
    assert_eq!(small_resp.status(), StatusCode::NO_CONTENT);
    drop(small_resp);

    let mut large_req = fixture.request(
        Method::POST,
        "/v1/test/json",
        Some(&fixture.api),
        json_body(JSON_OFFLOAD_BYTES, false),
    );
    large_req
        .headers_mut()
        .insert(CONTENT_TYPE, value("application/json"));
    let large_resp = {
        let fut = send(test_router, large_req);
        tokio::pin!(fut);
        assert!(
            tokio::time::timeout(Duration::from_millis(30), &mut fut)
                .await
                .is_err(),
            "ApiJson >= 4 KiB must wait on AppState::cpu_offload"
        );
        drop(held);
        tokio::time::timeout(Duration::from_secs(2), fut)
            .await
            .unwrap()
    };
    assert_eq!(large_resp.status(), StatusCode::NO_CONTENT);
    drop(large_resp);

    // 2. Pre-body operator/admin extractors on JSON routes, bodyless mutation
    //    routes, and `GET /v1/admin/status` reject ineligible callers BEFORE
    //    polling the body (0 body polls, 403 ahead of 413/415/400).
    //    The 3 `small_application` routes enforce `ENROLLMENT_LIMIT` (16 KiB)
    //    for eligible callers, while `POST /v1/tokens` remains on `API_LIMIT`
    //    (256 KiB) so 256-item token limits payloads fit.
    let prod = router(fixture.state.clone(), 8101).unwrap();
    let member_id = PrincipalId::new_for_kind(PrincipalKind::Member);
    let agent_id = PrincipalId::new_for_kind(PrincipalKind::Agent);
    let member_token = TokenId::new_user_or_agent();
    let agent_token = TokenId::new_user_or_agent();
    let member_issued = fixture.state.vault.issue_token(member_token).unwrap();
    let agent_issued = fixture.state.vault.issue_token(agent_token).unwrap();
    let admin_id = fixture.admin_id;
    let member_verifier = member_issued.verifier.clone();
    let agent_verifier = agent_issued.verifier.clone();
    fixture
        .state
        .storage
        .execute_work::<_, StorageError, _>(0, move |tx| {
            let conn = tx.conn();
            conn.execute(
                "INSERT INTO principals (principal_id, name, kind, created_at_ms, updated_at_ms)
                 VALUES (?1, 'member-prebody', 'member', 1, 1)",
                params![member_id.to_string()],
            )?;
            conn.execute(
                "INSERT INTO principals (principal_id, name, kind, owner_principal_id,
                    managed_by_principal_id, created_at_ms, updated_at_ms)
                 VALUES (?1, 'agent-prebody', 'agent', ?2, ?2, 1, 1)",
                params![agent_id.to_string(), member_id.to_string()],
            )?;
            for (tid, pid, verifier) in [
                (member_token, member_id, member_verifier),
                (agent_token, agent_id, agent_verifier),
            ] {
                conn.execute(
                    "INSERT INTO auth_tokens (token_id, principal_id, created_by, label, key_id,
                        verifier_hmac, created_at_ms)
                     VALUES (?1, ?2, ?3, 'prebody', 1, ?4, 1)",
                    params![
                        tid.to_string(),
                        pid.to_string(),
                        admin_id.to_string(),
                        verifier.as_str(),
                    ],
                )?;
            }
            Ok(())
        })
        .await
        .unwrap();
    let member_bearer = value(&format!("Bearer {}", member_issued.secret.expose_secret()));
    let agent_bearer = value(&format!("Bearer {}", agent_issued.secret.expose_secret()));
    let target_node = NodeId::new();
    let reenroll_path = format!("/v1/nodes/{target_node}/reenroll-tokens");
    let revoke_token_path = format!("/v1/tokens/{member_token}/revoke");
    let revoke_node_path = format!("/v1/nodes/{target_node}/revoke");
    let delete_node_path = format!("/v1/nodes/{target_node}");

    for (method, path, bearer, expected_code) in [
        (Method::POST, "/v1/tokens", &agent_bearer, code::FORBIDDEN),
        (
            Method::PUT,
            "/v1/principals/prebody-check",
            &agent_bearer,
            code::FORBIDDEN,
        ),
        (
            Method::POST,
            "/v1/enrollment/tokens",
            &member_bearer,
            code::FORBIDDEN,
        ),
        (
            Method::POST,
            reenroll_path.as_str(),
            &member_bearer,
            code::ADMIN_HUMAN_REQUIRED,
        ),
        (
            Method::POST,
            revoke_token_path.as_str(),
            &agent_bearer,
            code::FORBIDDEN,
        ),
        (
            Method::POST,
            "/v1/principals/prebody-check/disable",
            &agent_bearer,
            code::FORBIDDEN,
        ),
        (
            Method::POST,
            "/v1/principals/prebody-check/enable",
            &agent_bearer,
            code::FORBIDDEN,
        ),
        (
            Method::DELETE,
            "/v1/principals/prebody-check",
            &agent_bearer,
            code::FORBIDDEN,
        ),
        (
            Method::POST,
            revoke_node_path.as_str(),
            &member_bearer,
            code::FORBIDDEN,
        ),
        (
            Method::DELETE,
            delete_node_path.as_str(),
            &member_bearer,
            code::FORBIDDEN,
        ),
        (
            Method::GET,
            "/v1/admin/status",
            &member_bearer,
            code::ADMIN_HUMAN_REQUIRED,
        ),
    ] {
        let (polls, body) = counted_body();
        let mut req = fixture.request(method, path, Some(bearer), body);
        req.headers_mut().insert(CONTENT_TYPE, value("text/plain"));
        let response = send(prod.clone(), req).await;
        problem(response, StatusCode::FORBIDDEN, expected_code).await;
        assert_eq!(polls.load(Ordering::Relaxed), 0, "{path} polled body");
    }

    for (method, path) in [
        (Method::PUT, "/v1/principals/size-check"),
        (Method::POST, reenroll_path.as_str()),
        (Method::POST, "/v1/enrollment/tokens"),
    ] {
        let mut req = fixture.request(
            method,
            path,
            Some(&fixture.api),
            json_body(ENROLLMENT_LIMIT + 1, false),
        );
        req.headers_mut()
            .insert(CONTENT_TYPE, value("application/json"));
        let response = send(prod.clone(), req).await;
        problem(
            response,
            StatusCode::PAYLOAD_TOO_LARGE,
            code::BODY_TOO_LARGE,
        )
        .await;
    }

    // `POST /v1/tokens` stays on `API_LIMIT` (256 KiB): payloads above
    // `ENROLLMENT_LIMIT` reach schema validation (400) rather than 413, while
    // `API_LIMIT + 1` is rejected with 413.
    let mut medium_tokens_req = fixture.request(
        Method::POST,
        "/v1/tokens",
        Some(&fixture.api),
        json_body(ENROLLMENT_LIMIT + 1, false),
    );
    medium_tokens_req
        .headers_mut()
        .insert(CONTENT_TYPE, value("application/json"));
    let medium_tokens_resp = send(prod.clone(), medium_tokens_req).await;
    problem(
        medium_tokens_resp,
        StatusCode::BAD_REQUEST,
        code::INVALID_INPUT,
    )
    .await;

    let mut oversized_tokens_req = fixture.request(
        Method::POST,
        "/v1/tokens",
        Some(&fixture.api),
        json_body(API_LIMIT + 1, false),
    );
    oversized_tokens_req
        .headers_mut()
        .insert(CONTENT_TYPE, value("application/json"));
    let oversized_tokens_resp = send(prod.clone(), oversized_tokens_req).await;
    problem(
        oversized_tokens_resp,
        StatusCode::PAYLOAD_TOO_LARGE,
        code::BODY_TOO_LARGE,
    )
    .await;

    // 3. Pre-body path/query validators (`ApiSlug`, `ApiResourceName`,
    //    `ValidatedExecutionQuery`) reject malformed slugs, resource names,
    //    and `wait_ms > MAX_WAIT_MS` with 0 body polls ahead of `ApiJson`/`EmptyBody`.
    let bad_wait_path = format!(
        "/v1/executions/{}?wait_ms=25001",
        efferian_protocol::ExecutionId::new()
    );
    for (method, path) in [
        (Method::GET, "/v1/accounts/BAD_SLUG?visibility=shared"),
        (Method::PUT, "/v1/accounts/BAD_SLUG?visibility=shared"),
        (Method::POST, "/v1/tools/BAD_SLUG/plan"),
        (Method::PUT, "/v1/tools/BAD_SLUG"),
        (Method::POST, "/v1/tools/BAD_SLUG/test"),
        (Method::GET, "/v1/profiles/BAD_SLUG"),
        (Method::POST, "/v1/profiles/BAD_SLUG/plan"),
        (Method::POST, "/v1/profiles/BAD_SLUG/publish"),
        (Method::POST, "/v1/profiles/BAD_SLUG/disable"),
        (Method::GET, "/v1/upstreams/BAD_SLUG"),
        (Method::PUT, "/v1/upstreams/BAD_SLUG"),
        (Method::POST, "/v1/upstreams/BAD_SLUG/discover"),
        (Method::GET, "/v1/principals/BAD..NAME!"),
        (Method::PUT, "/v1/principals/BAD..NAME!"),
        (Method::GET, bad_wait_path.as_str()),
    ] {
        let (polls, body) = counted_body();
        let mut req = fixture.request(method, path, Some(&fixture.api), body);
        req.headers_mut().insert(CONTENT_TYPE, value("text/plain"));
        let response = send(prod.clone(), req).await;
        problem(response, StatusCode::BAD_REQUEST, code::INVALID_INPUT).await;
        assert_eq!(polls.load(Ordering::Relaxed), 0, "{path} polled body");
    }

    // 4. Non-kind-first tagged enums containing an unknown field sharing the
    //    parent key name (directly or nested) must still report the exact
    //    offending descendant pointer, while streaming struct unknown fields
    //    and scalar mismatches skip sibling AST materialization.
    let same_name_expected = br#"{"expected":{"expected":1,"kind":"absent"},"target":{"kind":"managed"},"secret":{"kind":"secret_kv","entries":{"K":"v"}}}"#;
    let mut req = fixture.request(
        Method::PUT,
        "/v1/accounts/same-name?visibility=shared",
        Some(&fixture.api),
        Body::from(same_name_expected.as_slice()),
    );
    req.headers_mut()
        .insert(CONTENT_TYPE, value("application/json"));
    let resp = send(prod.clone(), req).await;
    let body = problem(resp, StatusCode::BAD_REQUEST, code::INVALID_INPUT).await;
    assert_eq!(body.extensions["path"], "/expected/expected");

    let nested_spec = br#"{"candidate":{"kind":"managed","definition":{"description":"d","input_schema":{"type":"object"},"spec":{"body":{"spec":1,"kind":"literal_json","value":{}},"kind":"http","method":"POST","base_url":"https://example.com","path_segments":[],"runtime_ms":1000,"max_output_bytes":1024,"target_selector":{"kind":"tag","tag":"a"}}},"example":{}}}"#;
    let mut req = fixture.request(
        Method::POST,
        "/v1/tools/same-name/plan",
        Some(&fixture.api),
        Body::from(nested_spec.as_slice()),
    );
    req.headers_mut()
        .insert(CONTENT_TYPE, value("application/json"));
    let resp = send(prod.clone(), req).await;
    let body = problem(resp, StatusCode::BAD_REQUEST, code::INVALID_INPUT).await;
    assert_eq!(
        body.extensions["path"],
        "/candidate/definition/spec/body/spec"
    );

    let env_same_name = br#"{"candidate":{"kind":"managed","definition":{"description":"d","input_schema":{"type":"object"},"spec":{"kind":"command","program":"/bin/echo","cwd":"/tmp","io":"text","env":{"FOO":{"FOO":1,"kind":"literal","value":"x"}},"runtime_ms":1000,"max_output_bytes":1024,"target_selector":{"kind":"tag","tag":"a"}}},"example":{}}}"#;
    let mut req = fixture.request(
        Method::POST,
        "/v1/tools/env-same/plan",
        Some(&fixture.api),
        Body::from(env_same_name.as_slice()),
    );
    req.headers_mut()
        .insert(CONTENT_TYPE, value("application/json"));
    let resp = send(prod.clone(), req).await;
    let body = problem(resp, StatusCode::BAD_REQUEST, code::INVALID_INPUT).await;
    assert_eq!(
        body.extensions["path"],
        "/candidate/definition/spec/env/FOO/FOO"
    );

    // 5. Chunked growth helper stays strictly capped at `limit` and rejects
    //    `limit + 1`.
    let mut chunked_buf = efferian_protocol::ZeroizingBytes::new();
    for _ in 0..32 {
        assert!(
            extract::append_zeroizing_capped(
                &mut chunked_buf,
                &[b'a'; 7_000],
                API_LIMIT,
                API_LIMIT,
            )
            .is_ok()
        );
    }
    assert!(extract::append_zeroizing_capped(&mut chunked_buf, b"b", API_LIMIT, API_LIMIT).is_ok());
    assert_eq!(chunked_buf.len(), 224_001);
    assert!(
        chunked_buf.capacity() <= API_LIMIT,
        "chunked capacity {} exceeded API_LIMIT {}",
        chunked_buf.capacity(),
        API_LIMIT
    );
    let overflow = vec![b'c'; API_LIMIT - chunked_buf.len() + 1];
    assert!(
        extract::append_zeroizing_capped(&mut chunked_buf, &overflow, API_LIMIT, API_LIMIT)
            .is_err()
    );

    // 6. Trailing `"kind"` siblings on ancestor structs/maps and duplicate
    //    `"kind"` on streaming tagged ancestors must not hijack pointer
    //    refinement.
    for (method, path, payload, expected_path) in [
        (
            Method::PUT,
            "/v1/accounts/k1?visibility=shared",
            br#"{"expected":{"bogus":1,"kind":"absent"},"kind":"hijack","target":{"kind":"managed"},"secret":{"kind":"secret_kv","entries":{"K":"v"}}}"#.as_slice(),
            "/expected/bogus",
        ),
        (
            Method::POST,
            "/v1/tools/k2/plan",
            br#"{"candidate":{"kind":"managed","definition":{"spec":{"bogus":1,"kind":"command"},"kind":"hijack"},"example":{}}}"#.as_slice(),
            "/candidate/definition/spec/bogus",
        ),
        (
            Method::POST,
            "/v1/tools/k3/plan",
            br#"{"candidate":{"kind":"managed","definition":{"spec":{"kind":"http","query":{"filter":{"bogus":1,"kind":"literal","value":"a"},"kind":"hijack"},"kind":"http","base_url":"https://example.com","method":"GET","path_segments":[],"headers":{},"runtime_ms":1000,"max_output_bytes":1024,"target_selector":{"kind":"fixed","node_ids":[]}}},"example":{}}}"#.as_slice(),
            "/candidate/definition/spec/query/filter/bogus",
        ),
    ] {
        let mut req = fixture.request(method, path, Some(&fixture.api), Body::from(payload));
        req.headers_mut()
            .insert(CONTENT_TYPE, value("application/json"));
        let resp = send(prod.clone(), req).await;
        let body = problem(resp, StatusCode::BAD_REQUEST, code::INVALID_INPUT).await;
        assert_eq!(body.extensions["path"], expected_path, "path={path}");
    }

    // 7. Root-level non-kind-first `ExchangeEnrollment` refines member pointers
    //    while non-enum structs and kind-first tagged enums skip AST building.
    for (body_text, expected_path) in [
        (
            r#"{"expected_node_id":"bad","kind":"rotate"}"#,
            "/expected_node_id",
        ),
        (r#"{"extra":1,"kind":"new"}"#, "/extra"),
        (r#"{"secret":1,"kind":"new"}"#, "/secret"),
        (
            r#"{"secret":"abc","expected_node_id":"node_01900000000070008000000000000000","kind":"rotate"}"#,
            "/secret",
        ),
        (
            r#"{"candidate":{"definition":{"spec":123}},"kind":"new"}"#,
            "/candidate",
        ),
        (
            r#"{"expected_node_id":"node_01900000000070008000000000000000","kind":"bogus"}"#,
            "/kind",
        ),
    ] {
        let mut req = fixture.request(
            Method::POST,
            "/v1/enrollment/exchange",
            Some(&fixture.enrollment),
            Body::from(body_text),
        );
        req.headers_mut()
            .insert(CONTENT_TYPE, value("application/json"));
        let resp = send(prod.clone(), req).await;
        let body = problem(resp, StatusCode::BAD_REQUEST, code::INVALID_INPUT).await;
        assert_eq!(body.extensions["path"], expected_path, "body={body_text}");
    }

    // 8. Non-kind-first tail element inside a long sequence skips 0..want_idx
    //    AST materialization while remapping the refined pointer back to the
    //    true array index.
    let mut seq_args = String::from("[");
    for _ in 0..256 {
        seq_args.push_str(r#"{"kind":"literal","value":"ok"},"#);
    }
    seq_args.push_str(r#"{"value":123,"kind":"literal"}]"#);
    let seq_body = format!(
        r#"{{"candidate":{{"kind":"managed","definition":{{"description":"seq tail","input_schema":{{"type":"object"}},"spec":{{"kind":"command","program":"echo","io":"text","args":{seq_args},"cwd":"/","env":{{}},"runtime_ms":1000,"max_output_bytes":1024,"target_selector":{{"kind":"fixed","node_ids":[]}}}}}},"example":{{}}}}}}"#
    );
    let mut seq_req = fixture.request(
        Method::POST,
        "/v1/tools/seq-tail/plan",
        Some(&fixture.api),
        Body::from(seq_body),
    );
    seq_req
        .headers_mut()
        .insert(CONTENT_TYPE, value("application/json"));
    let seq_resp = send(prod.clone(), seq_req).await;
    let seq_problem = problem(seq_resp, StatusCode::BAD_REQUEST, code::INVALID_INPUT).await;
    assert_eq!(
        seq_problem.extensions["path"],
        "/candidate/definition/spec/args/256/value"
    );

    assert!(!extract::target_is_non_kind_first_enum(
        br#"{"candidate":{"example":{"a":[1,2,3]}}}"#,
        &[extract::TargetSegment::Key("candidate")],
    ));
    assert!(!extract::target_is_non_kind_first_enum(
        br#"{"candidate":{"kind":"managed","definition":{"spec":{"kind":"http","body":{"kind":"json","value":[1,2,3]}}}}}"#,
        &[
            extract::TargetSegment::Key("candidate"),
            extract::TargetSegment::Key("definition"),
            extract::TargetSegment::Key("spec"),
        ],
    ));
    assert!(extract::target_is_non_kind_first_enum(
        br#"{"expected_node_id":"bad","kind":"rotate"}"#,
        &[],
    ));

    fixture.finish().await;
}

#[test]
fn every_openapi_api_route_has_explicit_pre_slot_auth_policy() {
    use admission::RouteAuth;

    let doc = openapi_doc().unwrap();
    let public_or_other = [
        "/v1/health",
        "/v1/info",
        "/v1/openapi.json",
        "/v1/enrollment/exchange",
        "/v1/bridge/connect",
    ];
    let expected_policy = |method: &Method, path: &str| -> Option<RouteAuth> {
        let is_get = matches!(*method, Method::GET | Method::HEAD);
        match (method, path) {
            (_, "/v1/admin/status") if is_get => Some(RouteAuth::Admin),
            (_, "/v1/accounts/{slug}" | "/v1/upstreams/{slug}")
                if is_get || *method == Method::PUT =>
            {
                Some(RouteAuth::Admin)
            }
            (
                m,
                "/v1/tools/{slug}/plan"
                | "/v1/tools/{slug}/test"
                | "/v1/profiles/{slug}/plan"
                | "/v1/profiles/{slug}/publish"
                | "/v1/profiles/{slug}/disable"
                | "/v1/upstreams/{slug}/discover",
            ) if *m == Method::POST => Some(RouteAuth::Admin),
            (m, "/v1/tools/{slug}") if *m == Method::PUT => Some(RouteAuth::Admin),
            (_, "/v1/executions/{id}" | "/v1/profiles/{slug}") if is_get => Some(RouteAuth::Admin),
            (m, "/v1/nodes/{id}/reenroll-tokens") if *m == Method::POST => Some(RouteAuth::Admin),
            (_, "/v1/nodes") if is_get => Some(RouteAuth::NodeList),
            (_, "/v1/nodes/{id}") if is_get => Some(RouteAuth::NodeRead),
            (m, "/v1/tokens") if *m == Method::POST => {
                Some(RouteAuth::Operator(OperatorScope::TokenMint))
            }
            (m, "/v1/tokens/{id}/revoke") if *m == Method::POST => {
                Some(RouteAuth::Operator(OperatorScope::SubjectOperator))
            }
            (m, "/v1/principals/{principal_ref}") if matches!(*m, Method::PUT | Method::DELETE) => {
                Some(RouteAuth::Operator(OperatorScope::SubjectOperator))
            }
            (m, "/v1/principals/{id}/disable" | "/v1/principals/{id}/enable")
                if *m == Method::POST =>
            {
                Some(RouteAuth::Operator(OperatorScope::SubjectOperator))
            }
            (m, "/v1/nodes/{id}") if *m == Method::DELETE => {
                Some(RouteAuth::Operator(OperatorScope::NodeOperator))
            }
            (m, "/v1/nodes/{id}/revoke" | "/v1/enrollment/tokens") if *m == Method::POST => {
                Some(RouteAuth::Operator(OperatorScope::NodeOperator))
            }
            (
                _,
                "/v1/me"
                | "/v1/principals"
                | "/v1/principals/{principal_ref}"
                | "/v1/tokens"
                | "/v1/events"
                | "/v1/events/stream",
            ) if is_get => Some(RouteAuth::Any),
            _ => None,
        }
    };
    for (path, item) in &doc.paths.paths {
        if public_or_other.contains(&path.as_str()) {
            continue;
        }
        let methods = [
            (Method::GET, item.get.is_some()),
            (Method::HEAD, item.get.is_some()),
            (Method::POST, item.post.is_some()),
            (Method::PUT, item.put.is_some()),
            (Method::DELETE, item.delete.is_some()),
            (Method::PATCH, item.patch.is_some()),
        ];
        for (method, present) in methods {
            if present {
                let expected = expected_policy(&method, path);
                assert!(
                    expected.is_some(),
                    "unexpected OpenAPI api_bearer operation: {method} {path}"
                );
                assert_eq!(
                    admission::explicit_route_auth(&method, path),
                    expected,
                    "unexpected pre-slot RouteAuth policy for {method} {path}"
                );
            }
        }
    }
}

#[tokio::test]
async fn route_authorization_runs_before_slot_reservation_and_pins_match_single_segment() {
    let fixture = Fixture::new();
    let now = fixture.state.clock.wall_now_ms();
    let member_id = PrincipalId::new_for_kind(PrincipalKind::Member);
    let member_tok_id = TokenId::new_for_kind(PrincipalKind::Member);
    let member_issued = fixture.state.vault.issue_token(member_tok_id).unwrap();
    let narrowed_tok_id = TokenId::new_for_kind(PrincipalKind::Admin);
    let narrowed_issued = fixture.state.vault.issue_token(narrowed_tok_id).unwrap();
    let orch_id = PrincipalId::new_for_kind(PrincipalKind::Service);
    let orch_empty_limits_tok_id = TokenId::new_for_kind(PrincipalKind::Service);
    let orch_empty_limits_issued = fixture
        .state
        .vault
        .issue_token(orch_empty_limits_tok_id)
        .unwrap();
    let admin_id = fixture.admin_id;
    fixture
        .state
        .storage
        .execute_work(0, move |tx| -> Result<(), crate::storage::WriteTxError<ApiError>> {
            tx.conn().execute(
                "INSERT INTO principals(principal_id, name, kind, created_at_ms, updated_at_ms)
                 VALUES (?1, 'member-pre-slot', 'member', ?2, ?2)",
                params![member_id.to_string(), now],
            )?;
            tx.conn().execute(
                "INSERT INTO auth_tokens(token_id, principal_id, created_by, label, verifier_hmac, created_at_ms)
                 VALUES (?1, ?2, ?3, 'member', ?4, ?5)",
                params![
                    member_tok_id.to_string(),
                    member_id.to_string(),
                    admin_id.to_string(),
                    member_issued.verifier.as_str(),
                    now
                ],
            )?;
            tx.conn().execute(
                "INSERT INTO auth_tokens(token_id, principal_id, created_by, label, verifier_hmac, max_capability, created_at_ms)
                 VALUES (?1, ?2, ?2, 'narrowed', ?3, 'invoke', ?4)",
                params![
                    narrowed_tok_id.to_string(),
                    admin_id.to_string(),
                    narrowed_issued.verifier.as_str(),
                    now
                ],
            )?;
            tx.conn().execute(
                "INSERT INTO principals(principal_id, name, kind, is_orchestrator, created_at_ms, updated_at_ms)
                 VALUES (?1, 'orch-pre-slot', 'service', 1, ?2, ?2)",
                params![orch_id.to_string(), now],
            )?;
            tx.conn().execute(
                "INSERT INTO auth_tokens(token_id, principal_id, created_by, label, verifier_hmac, limits_json, created_at_ms)
                 VALUES (?1, ?2, ?3, 'orch-empty', ?4, '[]', ?5)",
                params![
                    orch_empty_limits_tok_id.to_string(),
                    orch_id.to_string(),
                    admin_id.to_string(),
                    orch_empty_limits_issued.verifier.as_str(),
                    now
                ],
            )?;
            Ok(())
        })
        .await
        .unwrap();

    let bearer = |secret: efferian_protocol::SecretString| {
        HeaderValue::from_str(&format!("Bearer {}", secret.expose_secret())).unwrap()
    };
    let member_hdr = bearer(member_issued.secret);
    let narrowed_hdr = bearer(narrowed_issued.secret);
    let orch_empty_hdr = bearer(orch_empty_limits_issued.secret);

    let gate = Arc::new(Gate::default());
    let control_gate = Arc::new(Gate::default());
    let routes = production_routes().merge(RouteGroups {
        application: OpenApiRouter::new().route(
            "/test/hold-slot",
            get(hold).layer(Extension(Arc::clone(&gate))),
        ),
        control: OpenApiRouter::new().route(
            "/test/hold-control",
            get(hold).layer(Extension(Arc::clone(&control_gate))),
        ),
        ..RouteGroups::default()
    });
    let app = assemble(fixture.state.clone(), 8101, routes).unwrap();

    // Non-existent multi-segment GET path under `/v1/executions/` must not
    // require pins before routing returns 404.
    let mut missing_req = Request::builder()
        .method(Method::GET)
        .uri("/v1/executions/by-request/history/caller/request")
        .header(HOST, "127.0.0.1:8101")
        .header(CONTRACT, API_CONTRACT_VERSION.to_string())
        .header(AUTHORIZATION, fixture.api.clone())
        .body(Body::empty())
        .unwrap();
    missing_req.headers_mut().remove(HUB);
    missing_req.headers_mut().remove(HISTORY);
    let missing_resp = send(app.clone(), missing_req).await;
    assert_eq!(missing_resp.status(), StatusCode::NOT_FOUND);

    // Saturate the single Application slot (and single Admin per-principal slot).
    let hold_req = fixture.request(
        Method::GET,
        "/test/hold-slot",
        Some(&fixture.api),
        Body::empty(),
    );
    let holder = tokio::spawn(send(app.clone(), hold_req));
    assert!(
        tokio::time::timeout(Duration::from_secs(5), gate.entered.notified())
            .await
            .is_ok(),
        "timed out waiting for hold-slot gate"
    );

    // Full Admin is legitimately shed with 503 overloaded while the slot is full.
    let admin_req = fixture.request(
        Method::GET,
        "/v1/accounts/reader?visibility=shared",
        Some(&fixture.api),
        Body::empty(),
    );
    let admin_resp = send(app.clone(), admin_req).await;
    let _ = problem(
        admin_resp,
        StatusCode::SERVICE_UNAVAILABLE,
        code::OVERLOADED,
    )
    .await;

    // Member and narrowed Admin must still get 403 before slot reservation.
    let member_req = fixture.request(
        Method::GET,
        "/v1/accounts/reader?visibility=shared",
        Some(&member_hdr),
        Body::empty(),
    );
    let member_resp = send(app.clone(), member_req).await;
    let _ = problem(
        member_resp,
        StatusCode::FORBIDDEN,
        code::ADMIN_HUMAN_REQUIRED,
    )
    .await;

    let narrowed_req = fixture.request(
        Method::GET,
        "/v1/accounts/reader?visibility=shared",
        Some(&narrowed_hdr),
        Body::empty(),
    );
    let narrowed_resp = send(app.clone(), narrowed_req).await;
    let _ = problem(narrowed_resp, StatusCode::FORBIDDEN, code::TOKEN_NARROWED).await;

    let member_node_req = fixture.request(
        Method::DELETE,
        &format!("/v1/nodes/{}", NodeId::new()),
        Some(&member_hdr),
        Body::empty(),
    );
    let member_node_resp = send(app.clone(), member_node_req).await;
    let _ = problem(member_node_resp, StatusCode::FORBIDDEN, code::FORBIDDEN).await;

    // Node list and point-read routes must also reject unconditionally
    // forbidden callers pre-slot (GET and HEAD), while an Orchestrator with
    // `limits: []` still reaches list (shed with 503 under saturation) and is
    // rejected pre-slot on point-read (`403 forbidden`).
    let sample_node_path = format!("/v1/nodes/{}", NodeId::new());
    for (method, path, auth_hdr) in [
        (Method::GET, "/v1/nodes", &member_hdr),
        (Method::HEAD, "/v1/nodes", &member_hdr),
        (Method::GET, "/v1/nodes", &narrowed_hdr),
        (Method::HEAD, "/v1/nodes", &narrowed_hdr),
        (Method::GET, sample_node_path.as_str(), &member_hdr),
        (Method::HEAD, sample_node_path.as_str(), &member_hdr),
        (Method::GET, sample_node_path.as_str(), &narrowed_hdr),
        (Method::HEAD, sample_node_path.as_str(), &narrowed_hdr),
        (Method::GET, sample_node_path.as_str(), &orch_empty_hdr),
        (Method::HEAD, sample_node_path.as_str(), &orch_empty_hdr),
    ] {
        let req = fixture.request(method.clone(), path, Some(auth_hdr), Body::empty());
        let resp = send(app.clone(), req).await;
        if method == Method::HEAD {
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "HEAD {path}");
        } else {
            let _ = problem(resp, StatusCode::FORBIDDEN, code::FORBIDDEN).await;
        }
    }
    let orch_list_req = fixture.request(
        Method::GET,
        "/v1/nodes",
        Some(&orch_empty_hdr),
        Body::empty(),
    );
    let orch_list_resp = send(app.clone(), orch_list_req).await;
    let _ = problem(
        orch_list_resp,
        StatusCode::SERVICE_UNAVAILABLE,
        code::OVERLOADED,
    )
    .await;

    gate.release.notify_one();
    assert_eq!(holder.await.unwrap().status(), StatusCode::NO_CONTENT);

    // Also verify Control-lane saturation rejects forbidden/narrowed callers
    // pre-slot with 403 ahead of 503 overloaded.
    let ctrl_hold_req = fixture.request(
        Method::GET,
        "/test/hold-control",
        Some(&fixture.api),
        Body::empty(),
    );
    let ctrl_holder = tokio::spawn(send(app.clone(), ctrl_hold_req));
    assert!(
        tokio::time::timeout(Duration::from_secs(5), control_gate.entered.notified())
            .await
            .is_ok(),
        "timed out waiting for hold-control gate"
    );
    let member_revoke_node = fixture.request(
        Method::POST,
        &format!("/v1/nodes/{}/revoke", NodeId::new()),
        Some(&member_hdr),
        Body::empty(),
    );
    let _ = problem(
        send(app.clone(), member_revoke_node).await,
        StatusCode::FORBIDDEN,
        code::FORBIDDEN,
    )
    .await;
    let narrowed_revoke_tok = fixture.request(
        Method::POST,
        &format!(
            "/v1/tokens/{}/revoke",
            TokenId::new_for_kind(PrincipalKind::Admin)
        ),
        Some(&narrowed_hdr),
        Body::empty(),
    );
    let _ = problem(
        send(app.clone(), narrowed_revoke_tok).await,
        StatusCode::FORBIDDEN,
        code::TOKEN_NARROWED,
    )
    .await;
    for (caller, status, code) in [
        (
            &fixture.api,
            StatusCode::SERVICE_UNAVAILABLE,
            code::OVERLOADED,
        ),
        (
            &member_hdr,
            StatusCode::FORBIDDEN,
            code::ADMIN_HUMAN_REQUIRED,
        ),
        (&narrowed_hdr, StatusCode::FORBIDDEN, code::TOKEN_NARROWED),
    ] {
        let (polls, body) = counted_body();
        let req = fixture.request(
            Method::POST,
            "/v1/profiles/demo/disable",
            Some(caller),
            body,
        );
        problem(send(app.clone(), req).await, status, code).await;
        assert_eq!(polls.load(Ordering::Relaxed), 0);
    }
    control_gate.release.notify_one();
    assert_eq!(ctrl_holder.await.unwrap().status(), StatusCode::NO_CONTENT);

    fixture.finish().await;
}

#[tokio::test]
async fn large_json_decode_bulkheads_shed_pending_and_isolate_admin_accounts() {
    let fixture = Fixture::new();
    let app = router(fixture.state.clone(), 8101).unwrap();
    let admin_hdr = fixture.api.clone();

    // Create a non-admin Member principal + unrestricted token so we can test
    // non-admin large-JSON shedding and Global Admin isolation directly.
    let member_id = PrincipalId::new_for_kind(PrincipalKind::Member);
    let member_tok_id = TokenId::new_for_kind(PrincipalKind::Member);
    let member_issued = fixture.state.vault.issue_token(member_tok_id).unwrap();
    let member_verifier = member_issued.verifier.as_str().to_owned();
    let now = fixture.state.clock.wall_now_ms();
    fixture
        .state
        .storage
        .execute_work(0, move |tx| {
            tx.conn().execute(
                "INSERT INTO principals(principal_id, name, kind, created_at_ms, updated_at_ms)
                 VALUES (?1, 'bulkhead-member', 'member', ?2, ?2)",
                params![member_id.to_string(), now],
            )?;
            tx.conn().execute(
                "INSERT INTO auth_tokens(token_id, principal_id, created_by, label, verifier_hmac, created_at_ms)
                 VALUES (?1, ?2, ?2, 'bulkhead-member', ?3, ?4)",
                params![
                    member_tok_id.to_string(),
                    member_id.to_string(),
                    member_verifier,
                    now
                ],
            )?;
            Ok::<_, crate::storage::WriteTxError<Infallible>>(())
        })
        .await
        .unwrap();
    let mut member_hdr =
        HeaderValue::from_str(&format!("Bearer {}", member_issued.secret.expose_secret())).unwrap();
    member_hdr.set_sensitive(true);

    // Exhaust all 64 pending slots of the general `large_json_decodes` bulkhead
    // (used by non-admin `ApiJson` callers).
    let mut held_general = Vec::with_capacity(MAX_PENDING_LARGE_JSON_DECODES);
    for _ in 0..MAX_PENDING_LARGE_JSON_DECODES {
        held_general.push(
            fixture
                .state
                .large_json_decodes
                .try_reserve_pending()
                .unwrap(),
        );
    }

    // 1. Declared >= 4 KiB non-admin `POST /v1/tokens` sheds with 503 overloaded
    //    and ZERO body polls.
    let (polls, body) = counted_body();
    let mut req = fixture.request(Method::POST, "/v1/tokens", Some(&member_hdr), body);
    req.headers_mut()
        .insert(CONTENT_TYPE, value("application/json"));
    req.headers_mut()
        .insert(CONTENT_LENGTH, value(&JSON_OFFLOAD_BYTES.to_string()));
    let p = problem(
        send(app.clone(), req).await,
        StatusCode::SERVICE_UNAVAILABLE,
        code::OVERLOADED,
    )
    .await;
    assert!(p.retryable);
    assert_eq!(polls.load(Ordering::SeqCst), 0);

    // 2. Declared >256 KiB returns 413 ahead of 503 overloaded with ZERO body polls.
    let (polls, body) = counted_body();
    let mut too_big = fixture.request(Method::POST, "/v1/tokens", Some(&member_hdr), body);
    too_big
        .headers_mut()
        .insert(CONTENT_TYPE, value("application/json"));
    too_big
        .headers_mut()
        .insert(CONTENT_LENGTH, value(&(API_LIMIT + 1).to_string()));
    let _ = problem(
        send(app.clone(), too_big).await,
        StatusCode::PAYLOAD_TOO_LARGE,
        code::BODY_TOO_LARGE,
    )
    .await;
    assert_eq!(polls.load(Ordering::SeqCst), 0);

    // 3. Invalid Content-Type returns 415 ahead of 413/503 with ZERO body polls.
    let (polls, body) = counted_body();
    let mut bad_ct = fixture.request(Method::POST, "/v1/tokens", Some(&member_hdr), body);
    bad_ct
        .headers_mut()
        .insert(CONTENT_TYPE, value("text/plain"));
    bad_ct
        .headers_mut()
        .insert(CONTENT_LENGTH, value(&(API_LIMIT + 1).to_string()));
    let _ = problem(
        send(app.clone(), bad_ct).await,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        code::UNSUPPORTED_MEDIA_TYPE,
    )
    .await;
    assert_eq!(polls.load(Ordering::SeqCst), 0);

    // 4. Streaming (no Content-Length) >= 4 KiB non-admin `POST /v1/tokens` also
    //    sheds with 503 overloaded once bytes cross the offload threshold.
    let large_member_token = format!(
        r#"{{"principal_id":"{}","label":"stream-shed"}}{}"#,
        member_id,
        " ".repeat(JSON_OFFLOAD_BYTES)
    );
    let mut stream_req = fixture.request(
        Method::POST,
        "/v1/tokens",
        Some(&member_hdr),
        Body::from(large_member_token),
    );
    stream_req
        .headers_mut()
        .insert(CONTENT_TYPE, value("application/json"));
    let p = problem(
        send(app.clone(), stream_req).await,
        StatusCode::SERVICE_UNAVAILABLE,
        code::OVERLOADED,
    )
    .await;
    assert!(p.retryable);

    // 5. Small (< 4 KiB) non-admin `POST /v1/tokens` bypasses the large-decode bulkhead.
    let mut small_tok = fixture.request(
        Method::POST,
        "/v1/tokens",
        Some(&member_hdr),
        Body::from(format!(
            r#"{{"principal_id":"{}","label":"small-ok"}}"#,
            member_id
        )),
    );
    small_tok
        .headers_mut()
        .insert(CONTENT_TYPE, value("application/json"));
    assert_eq!(
        send(app.clone(), small_tok).await.status(),
        StatusCode::CREATED
    );

    // 6. All Global Admin >= 4 KiB routes (`ApiJson` and `SizedApiJson`) are
    //    isolated onto `admin_large_json_decodes` and succeed while non-admin
    //    `large_json_decodes` is completely saturated.
    let pad = " ".repeat(JSON_OFFLOAD_BYTES);
    let admin_cases = [
        (
            Method::POST,
            "/v1/tokens",
            format!(
                r#"{{"principal_id":"{}","label":"adm-isolated"}}{pad}"#,
                fixture.admin_id
            ),
        ),
        (
            Method::POST,
            "/v1/enrollment/tokens",
            format!(r#"{{"target_node_name":"adm-isolated-node"}}{pad}"#),
        ),
        (
            Method::PUT,
            "/v1/principals/adm-isolated-member",
            format!(r#"{{"kind":"member"}}{pad}"#),
        ),
        (
            Method::PUT,
            "/v1/accounts/isolated?visibility=shared",
            format!(
                r#"{{"expected":{{"kind":"absent"}},"target":{{"kind":"managed"}},"secret":{{"kind":"secret_kv","entries":{{"K":"{}"}}}}}}"#,
                "v".repeat(JSON_OFFLOAD_BYTES + 256)
            ),
        ),
    ];
    for (method, path, body) in admin_cases {
        let mut req = fixture.request(method, path, Some(&admin_hdr), Body::from(body));
        req.headers_mut()
            .insert(CONTENT_TYPE, value("application/json"));
        assert_eq!(
            send(app.clone(), req).await.status(),
            StatusCode::CREATED,
            "Global Admin route {path} must not be starved by non-admin large_json_decodes"
        );
    }

    // 7. Exhausting `admin_large_json_decodes` sheds Global Admin >= 4 KiB
    //    requests on both `ApiJson` and `SizedApiJson` routes with 503 overloaded
    //    and ZERO body polls.
    let mut held_admin = Vec::with_capacity(MAX_PENDING_LARGE_JSON_DECODES);
    for _ in 0..MAX_PENDING_LARGE_JSON_DECODES {
        held_admin.push(
            fixture
                .state
                .admin_large_json_decodes
                .try_reserve_pending()
                .unwrap(),
        );
    }
    for (method, path) in [
        (Method::POST, "/v1/tokens"),
        (Method::POST, "/v1/enrollment/tokens"),
        (Method::PUT, "/v1/accounts/isolated2?visibility=shared"),
        (Method::POST, "/v1/profiles/demo/plan"),
        (Method::POST, "/v1/profiles/demo/publish"),
        (Method::POST, "/v1/profiles/demo/disable"),
        (Method::PUT, "/v1/upstreams/ci"),
        (Method::POST, "/v1/upstreams/ci/discover"),
    ] {
        let (polls, body) = counted_body();
        let mut req = fixture.request(method, path, Some(&admin_hdr), body);
        req.headers_mut()
            .insert(CONTENT_TYPE, value("application/json"));
        req.headers_mut()
            .insert(CONTENT_LENGTH, value(&JSON_OFFLOAD_BYTES.to_string()));
        let p = problem(
            send(app.clone(), req).await,
            StatusCode::SERVICE_UNAVAILABLE,
            code::OVERLOADED,
        )
        .await;
        assert!(p.retryable);
        assert_eq!(
            polls.load(Ordering::SeqCst),
            0,
            "{path} must shed before polling body"
        );
    }

    // 8. Candidate endpoints (`POST /plan`, `PUT /tools`) reserve pending slots
    //    before reading body bytes (0 body polls on 503, 413, and 415).
    let mut held_candidate = Vec::new();
    while let Ok(permit) = fixture.state.schemas.try_reserve_candidate_pending() {
        held_candidate.push(permit);
    }
    for (method, path) in [
        (Method::POST, "/v1/tools/bulkhead-slug/plan"),
        (Method::PUT, "/v1/tools/bulkhead-slug"),
    ] {
        let (polls, body) = counted_body();
        let mut req = fixture.request(method.clone(), path, Some(&admin_hdr), body);
        req.headers_mut()
            .insert(CONTENT_TYPE, value("application/json"));
        req.headers_mut().insert(CONTENT_LENGTH, value("16"));
        let p = problem(
            send(app.clone(), req).await,
            StatusCode::SERVICE_UNAVAILABLE,
            code::OVERLOADED,
        )
        .await;
        assert!(p.retryable);
        assert_eq!(polls.load(Ordering::SeqCst), 0);

        let (polls, body) = counted_body();
        let mut too_big = fixture.request(method.clone(), path, Some(&admin_hdr), body);
        too_big
            .headers_mut()
            .insert(CONTENT_TYPE, value("application/json"));
        too_big
            .headers_mut()
            .insert(CONTENT_LENGTH, value(&(API_LIMIT + 1).to_string()));
        let _ = problem(
            send(app.clone(), too_big).await,
            StatusCode::PAYLOAD_TOO_LARGE,
            code::BODY_TOO_LARGE,
        )
        .await;
        assert_eq!(polls.load(Ordering::SeqCst), 0);

        let (polls, body) = counted_body();
        let mut bad_ct = fixture.request(method, path, Some(&admin_hdr), body);
        bad_ct
            .headers_mut()
            .insert(CONTENT_TYPE, value("text/plain"));
        bad_ct
            .headers_mut()
            .insert(CONTENT_LENGTH, value(&(API_LIMIT + 1).to_string()));
        let _ = problem(
            send(app.clone(), bad_ct).await,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            code::UNSUPPORTED_MEDIA_TYPE,
        )
        .await;
        assert_eq!(polls.load(Ordering::SeqCst), 0);
    }

    // 9. `POST /test` reserves `test_prepare_pending` before reading body bytes
    //    and preserves 415 -> 413 -> admission_closed -> 503 overloaded precedence
    //    with ZERO body polls.
    let mut held_test = Vec::new();
    while let Ok(permit) = fixture.state.schemas.try_reserve_test_prepare_pending() {
        held_test.push(permit);
    }
    let (polls, body) = counted_body();
    let mut test_overloaded = fixture.request(
        Method::POST,
        "/v1/tools/bulkhead-slug/test",
        Some(&admin_hdr),
        body,
    );
    test_overloaded
        .headers_mut()
        .insert(CONTENT_TYPE, value("application/json"));
    test_overloaded
        .headers_mut()
        .insert(CONTENT_LENGTH, value("16"));
    let p = problem(
        send(app.clone(), test_overloaded).await,
        StatusCode::SERVICE_UNAVAILABLE,
        code::OVERLOADED,
    )
    .await;
    assert!(p.retryable);
    assert_eq!(polls.load(Ordering::SeqCst), 0);

    fixture.state.stop();
    let (polls, body) = counted_body();
    let mut test_too_big = fixture.request(
        Method::POST,
        "/v1/tools/bulkhead-slug/test",
        Some(&admin_hdr),
        body,
    );
    test_too_big
        .headers_mut()
        .insert(CONTENT_TYPE, value("application/json"));
    test_too_big
        .headers_mut()
        .insert(CONTENT_LENGTH, value(&(API_LIMIT + 1).to_string()));
    let _ = problem(
        send(app.clone(), test_too_big).await,
        StatusCode::PAYLOAD_TOO_LARGE,
        code::BODY_TOO_LARGE,
    )
    .await;
    assert_eq!(polls.load(Ordering::SeqCst), 0);

    let (polls, body) = counted_body();
    let mut test_bad_ct = fixture.request(
        Method::POST,
        "/v1/tools/bulkhead-slug/test",
        Some(&admin_hdr),
        body,
    );
    test_bad_ct
        .headers_mut()
        .insert(CONTENT_TYPE, value("text/plain"));
    test_bad_ct
        .headers_mut()
        .insert(CONTENT_LENGTH, value(&(API_LIMIT + 1).to_string()));
    let _ = problem(
        send(app.clone(), test_bad_ct).await,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        code::UNSUPPORTED_MEDIA_TYPE,
    )
    .await;
    assert_eq!(polls.load(Ordering::SeqCst), 0);

    let (polls, body) = counted_body();
    let mut test_closed = fixture.request(
        Method::POST,
        "/v1/tools/bulkhead-slug/test",
        Some(&admin_hdr),
        body,
    );
    test_closed
        .headers_mut()
        .insert(CONTENT_TYPE, value("application/json"));
    test_closed
        .headers_mut()
        .insert(CONTENT_LENGTH, value("16"));
    let _ = problem(
        send(app.clone(), test_closed).await,
        StatusCode::SERVICE_UNAVAILABLE,
        code::ADMISSION_CLOSED,
    )
    .await;
    assert_eq!(polls.load(Ordering::SeqCst), 0);

    drop(held_test);
    drop(held_candidate);
    drop(held_admin);
    drop(held_general);
    fixture.finish().await;
}

mod contract;
