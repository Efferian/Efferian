use std::convert::Infallible;
use std::future::pending;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ::http::{HeaderMap, Method, StatusCode, header};
use axum::{
    Json, Router,
    body::Body,
    extract::State,
    response::{IntoResponse, Response},
    routing::any,
};
use efferian_protocol::RequestId;
use futures_util::{StreamExt, stream};
use serde_json::{Value, json};
use tokio::{net::TcpListener, sync::Notify, task::JoinHandle};
use tokio_util::sync::CancellationToken;

use crate::{
    config::Config,
    http, http_transport,
    test_support::{TestHub, TestResult},
};

const LEGACY: &str = "2025-11-25";
const MODERN: &str = "2026-07-28";
const PNG: &str = "YWJjZGVmZw==";
const HUB_ROUTE: &str = "/mcp/demo";

struct Listener {
    base: String,
    worker: JoinHandle<()>,
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

impl Listener {
    async fn upstream(peer: Arc<MockPeer>) -> TestResult<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let base = format!("http://{}", listener.local_addr()?);
        let router = Router::new().route("/mcp", any(mock)).with_state(peer);
        let worker = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        Ok(Self { base, worker })
    }

    async fn hub(hub: &TestHub) -> TestResult<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let address = listener.local_addr()?;
        let router = http::router(hub.state.clone(), address.port())?;
        let worker = tokio::spawn(async move {
            let _ = http_transport::serve(listener, router, 32, pending()).await;
        });
        Ok(Self {
            base: format!("http://{address}"),
            worker,
        })
    }
}

#[derive(Clone, Debug)]
struct Wire {
    method: String,
    authorization: Option<String>,
    session: Option<String>,
    parameter: Option<String>,
    event_id: Option<String>,
    payload: Value,
}

struct MockPeer {
    modern: bool,
    wire: Mutex<Vec<Wire>>,
    changed: Notify,
    released: CancellationToken,
    stream_closed: CancellationToken,
    pause_bootstrap: AtomicBool,
    hold_list: AtomicBool,
    bootstrap_resumed: CancellationToken,
    bootstrap_status: AtomicU16,
    bootstrap_sse: AtomicBool,
    bootstrap_notification: AtomicBool,
    fail_initialized: AtomicBool,
    resume_status: AtomicU16,
    large_schema: AtomicBool,
    pause_delete: AtomicBool,
    delete_resumed: CancellationToken,
}

impl MockPeer {
    fn new(modern: bool) -> Arc<Self> {
        Arc::new(Self {
            modern,
            wire: Mutex::default(),
            changed: Notify::new(),
            released: CancellationToken::new(),
            stream_closed: CancellationToken::new(),
            pause_bootstrap: AtomicBool::new(false),
            hold_list: AtomicBool::new(false),
            bootstrap_resumed: CancellationToken::new(),
            bootstrap_status: AtomicU16::new(0),
            bootstrap_sse: AtomicBool::new(false),
            bootstrap_notification: AtomicBool::new(false),
            fail_initialized: AtomicBool::new(false),
            resume_status: AtomicU16::new(0),
            large_schema: AtomicBool::new(false),
            pause_delete: AtomicBool::new(false),
            delete_resumed: CancellationToken::new(),
        })
    }

    fn requests(&self, method: &str) -> Vec<Wire> {
        self.wire
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|request| request.method == method)
            .cloned()
            .collect()
    }

    async fn seen(&self, method: &str, count: usize) -> TestResult {
        tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                let changed = self.changed.notified();
                if self.requests(method).len() >= count {
                    return;
                }
                changed.await;
            }
        })
        .await?;
        Ok(())
    }
}

fn response(id: &Value, result: Value) -> Value {
    json!({"jsonrpc":"2.0", "id":id, "result":result})
}

fn success(id: &Value, result: Value) -> Response {
    Json(response(id, result)).into_response()
}

fn tool_result(auth: Option<&str>) -> Value {
    json!({
        "content": [
            {"type":"image", "mimeType":"image/png", "data":PNG},
            {"type":"audio", "mimeType":"audio/wav", "data":"YWJj"},
            {"type":"resource", "resource":{"uri":"file:///example.txt","text":"resource"}},
            {"type":"resource_link", "uri":"file:///example.txt", "name":"example"},
            {"type":"text", "text": auth.unwrap_or("anonymous")}
        ],
        "structuredContent": null, "_meta": {"example": true}
    })
}

async fn mock(
    State(peer): State<Arc<MockPeer>>,
    method: Method,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let raw = axum::body::to_bytes(body, 1024 * 1024)
        .await
        .unwrap_or_default();
    let payload: Value = serde_json::from_slice(&raw).unwrap_or_default();
    let rpc = payload["method"].as_str().unwrap_or(method.as_str());
    let header = |name| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    let count = {
        let mut wire = peer
            .wire
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        wire.push(Wire {
            method: rpc.to_owned(),
            authorization: header("authorization"),
            session: header("mcp-session-id"),
            parameter: header("mcp-param-case"),
            event_id: header("last-event-id"),
            payload: payload.clone(),
        });
        wire.iter().filter(|wire| wire.method == rpc).count()
    };
    peer.changed.notify_waiters();
    if rpc == "server/discover" && peer.pause_bootstrap.load(Ordering::Acquire) {
        peer.bootstrap_resumed.cancelled().await;
    }
    let id = &payload["id"];
    if rpc == "server/discover" && peer.bootstrap_notification.load(Ordering::Acquire) {
        let notification = json!({"jsonrpc":"2.0","method":"notifications/tools/list_changed"});
        if peer.bootstrap_sse.load(Ordering::Acquire) {
            let complete = response(
                id,
                json!({"resultType":"complete", "supportedVersions":[MODERN],
                "capabilities":{"tools":{}}, "cacheScope":"private", "ttlMs":0}),
            );
            return (
                [(header::CONTENT_TYPE, "text/event-stream")],
                format!("data: {notification}\n\ndata: {complete}\n\n"),
            )
                .into_response();
        }
        return Json(notification).into_response();
    }
    if rpc == "server/discover"
        && let Ok(status) = StatusCode::from_u16(peer.bootstrap_status.load(Ordering::Acquire))
    {
        let error = if status == StatusCode::OK {
            json!({"jsonrpc":"2.0", "error":{"code":-32022, "message":"unreadable request",
                "data":{"supported":[LEGACY]}}})
        } else if status == StatusCode::BAD_REQUEST {
            json!({"jsonrpc":"2.0", "id":"unrelated", "error":{
                "code":-32022, "message":"x".repeat(80 * 1024), "data":{"supported":[LEGACY]}
            }})
        } else {
            json!({"jsonrpc":"2.0", "id":id, "error":{"code":-32601, "message":"fixture"}})
        };
        if peer.bootstrap_sse.load(Ordering::Acquire) {
            return (
                status,
                [(header::CONTENT_TYPE, "text/event-stream")],
                format!("data: {error}\n\n"),
            )
                .into_response();
        }
        return (status, Json(error)).into_response();
    }
    match rpc {
        "server/discover" if peer.modern => success(
            id,
            json!({
                "resultType": "complete", "supportedVersions": [MODERN], "capabilities":{"tools":{}},
                "cacheScope":"private", "ttlMs":0
            }),
        ),
        // A plain legacy rejection can start fallback as soon as headers arrive.
        "server/discover" => (
            StatusCode::NOT_FOUND,
            Body::from_stream(stream::pending::<Result<bytes::Bytes, Infallible>>()),
        )
            .into_response(),
        "initialize" => (
            [("mcp-session-id", format!("fixture-{count}"))],
            Json(response(
                id,
                json!({
                    "protocolVersion": LEGACY, "serverInfo":{"name":"fixture","version":"1"},
                    "capabilities":{"tools":{}}
                }),
            )),
        )
            .into_response(),
        "tools/list" if peer.hold_list.load(Ordering::Acquire) => {
            let response = Body::from_stream(stream::pending::<Result<bytes::Bytes, Infallible>>());
            ([(header::CONTENT_TYPE, "text/event-stream")], response).into_response()
        }
        "tools/list" => {
            let mut result = json!({
                "tools":[{
                    "name":"echo", "description":"Return a fixture result",
                    "inputSchema":{"type":"object", "properties":{
                        "case":{"type":"string", "x-mcp-header":"Case"}
                    }},
                    "annotations":{"readOnlyHint":true,"idempotentHint":true}
                }]
            });
            if peer.large_schema.load(Ordering::Acquire) {
                result["tools"][0]["inputSchema"]["description"] =
                    "a".repeat(256 * 1024 - 512).into();
            }
            success(id, result)
        }
        "tools/call" => {
            let mut result = tool_result(header("authorization").as_deref());
            match payload["params"]["arguments"]["case"].as_str() {
                Some("slow") => {
                    tokio::time::sleep(Duration::from_secs(22)).await;
                    success(id, result)
                }
                Some("hold") => {
                    peer.released.cancelled().await;
                    success(id, result)
                }
                Some("pending-stream") => {
                    let guard = peer.stream_closed.clone().drop_guard();
                    let stream = stream::once(async { Ok::<_, Infallible>("id: awaiting\n\n") })
                        .chain(stream::once(async move {
                            let _guard = guard;
                            pending().await
                        }));
                    (
                        [("content-type", "text/event-stream")],
                        Body::from_stream(stream),
                    )
                        .into_response()
                }
                Some("resuming-stream") => (
                    [("content-type", "text/event-stream")],
                    "id: awaiting\nretry: 5000\n\n",
                )
                    .into_response(),
                Some("terminal-cr-open") => {
                    let frame = format!("data: {}\r\r", response(id, result));
                    let stream = stream::once(async move { Ok::<_, Infallible>(frame) })
                        .chain(stream::pending());
                    (
                        [("content-type", "text/event-stream")],
                        Body::from_stream(stream),
                    )
                        .into_response()
                }
                Some("expired") => StatusCode::NOT_FOUND.into_response(),
                Some("resume") => {
                    let frame = format!("id: {id}\n\n");
                    ([("content-type", "text/event-stream")], frame).into_response()
                }
                Some("app-error") => {
                    result["isError"] = true.into();
                    success(id, result)
                }
                Some("terminal-before-malformed") => (
                    [("content-type", "text/event-stream")],
                    format!("data: {}\n\ninvalid-line\n\n", response(id, result)),
                )
                    .into_response(),
                Some("bad-sse") => (
                    [("content-type", "text/event-stream")],
                    "id: before\n\ndata: malformed\n\n",
                )
                    .into_response(),
                Some("accepted") => StatusCode::ACCEPTED.into_response(),
                Some("large-json" | "large-sse") => capped_reply(id, &payload),
                _ => success(id, result),
            }
        }
        "GET" => {
            if let Ok(status) = StatusCode::from_u16(peer.resume_status.load(Ordering::Acquire)) {
                return status.into_response();
            }
            let id = header("last-event-id")
                .and_then(|value| serde_json::from_str::<Value>(&value).ok())
                .unwrap_or_default();
            (
                [("content-type", "text/event-stream")],
                format!("data: {}\n\n", response(&id, tool_result(None))),
            )
                .into_response()
        }
        "DELETE" => {
            if peer.pause_delete.load(Ordering::Acquire) {
                peer.delete_resumed.cancelled().await;
            }
            StatusCode::NO_CONTENT.into_response()
        }
        "notifications/initialized" if peer.fail_initialized.load(Ordering::Acquire) => (
            StatusCode::BAD_REQUEST,
            Json(
                json!({"jsonrpc":"2.0","error":{"code":-32600,"message":"notification rejected"}}),
            ),
        )
            .into_response(),
        "notifications/initialized" => Json(json!({"acknowledged":true})).into_response(),
        "notifications/cancelled" => StatusCode::ACCEPTED.into_response(),
        _ => StatusCode::BAD_REQUEST.into_response(),
    }
}

fn capped_reply(id: &Value, request: &Value) -> Response {
    const CAP: usize = 2 * 1024 * 1024;
    let sse = request["params"]["arguments"]["case"] == "large-sse";
    let excess = request["params"]["arguments"]["over"] == true;
    let base = json!({"content": [{"type":"text", "text":""}]});
    let overhead =
        response(id, base).to_string().len() + if sse { "data: \r\n\r\n".len() } else { 0 };
    let result = json!({"content": [{"type":"text", "text":"a".repeat(CAP - overhead + usize::from(excess))}]});
    let payload = response(id, result).to_string();
    let payload = if sse {
        format!("data: {payload}\r\n\r\n")
    } else {
        payload
    };
    let chunks: Vec<_> = payload
        .as_bytes()
        .chunks(32767)
        .map(|bytes| Ok::<_, Infallible>(bytes::Bytes::copy_from_slice(bytes)))
        .collect();
    let content_type = if sse {
        "text/event-stream"
    } else {
        "application/json"
    };
    (
        [("content-type", content_type)],
        Body::from_stream(stream::iter(chunks)),
    )
        .into_response()
}

struct Fixture {
    hub: TestHub,
    hub_listener: Listener,
    peer_listener: Listener,
    peer: Arc<MockPeer>,
    client: reqwest::Client,
    upstream_id: Value,
    tool_id: Value,
}

impl Fixture {
    async fn start(modern: bool, account_mode: &str) -> TestResult<Self> {
        Self::start_with_capacity(modern, account_mode, None).await
    }

    async fn start_with_capacity(
        modern: bool,
        account_mode: &str,
        capacity: Option<usize>,
    ) -> TestResult<Self> {
        let peer = MockPeer::new(modern);
        let peer_listener = Listener::upstream(peer.clone()).await?;
        let config: Config = toml::from_str(
            r#"
            allowed_egress_cidrs = ["127.0.0.0/8"]
            allow_insecure_http_egress = true
        "#,
        )?;
        let mut hub =
            TestHub::start_live("mcp-wire", config, RequestId::new().timestamp_ms()).await?;
        if let Some(capacity) = capacity {
            let state = &mut hub.state;
            state.upstream = Arc::new(
                crate::upstream_dispatch::LiveUpstreamDispatcher::with_max_connections(
                    state.storage.clone(),
                    Arc::clone(&state.clock),
                    &state.config,
                    state.egress.clone(),
                    capacity,
                ),
            );
            hub.router = http::router(state.clone(), 8080)?;
        }
        let hub_listener = Listener::hub(&hub).await?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(32))
            .build()?;
        let (status, upstream) = hub
            .request_admin(
                Method::PUT,
                "/v1/upstreams/fixture",
                Some(json!({"url": format!("{}/mcp", peer_listener.base)})),
            )
            .await?;
        assert_eq!(status, StatusCode::CREATED, "{upstream}");
        let upstream_id = upstream["upstream"]["upstream_id"].clone();
        let (status, discover) = hub
            .request_admin(
                Method::POST,
                "/v1/upstreams/fixture/discover",
                Some(json!({})),
            )
            .await?;
        assert_eq!(status, StatusCode::OK, "{discover}");
        assert_eq!(discover["discovered_tool_count"], 1, "{discover}");
        let (status, tool) = hub.request_admin(Method::PUT, "/v1/tools/example", Some(json!({
            "spec": {"kind":"upstream_ref", "upstream_id":upstream_id,
                "upstream_tool_name":"echo", "account_mode":account_mode, "runtime_ms":60000}
        }))).await?;
        assert_eq!(status, StatusCode::CREATED, "{tool}");
        let fixture = Self {
            hub,
            hub_listener,
            peer_listener,
            peer,
            client,
            upstream_id,
            tool_id: tool["tool"]["tool_id"].clone(),
        };
        fixture.publish("demo", "full", "remote", true).await?;
        Ok(fixture)
    }

    async fn publish(&self, profile: &str, mode: &str, name: &str, featured: bool) -> TestResult {
        let profile = format!("/v1/profiles/{profile}");
        let (status, response) = self.hub.request_admin(Method::PUT, &profile, Some(json!({
            "discovery_mode": mode, "bindings": [{
                "public_name": name, "tool_id": self.tool_id, "tool_version":1, "curated_featured":featured
            }]
        }))).await?;
        assert!(status.is_success(), "{response}");
        let (status, response) = self
            .hub
            .request_admin(Method::POST, &format!("{profile}/publish"), None)
            .await?;
        assert_eq!(status, StatusCode::CREATED, "{response}");
        Ok(())
    }

    fn request(&self, verb: Method, route: &str, token: Option<&str>) -> reqwest::RequestBuilder {
        let request = self
            .client
            .request(verb, format!("{}{route}", self.hub_listener.base));
        if let Some(token) = token {
            request.bearer_auth(token)
        } else {
            request
        }
    }

    fn rpc(
        &self,
        path: &str,
        token: &str,
        method: &str,
        mut params: Value,
        version: &str,
    ) -> reqwest::RequestBuilder {
        let mut request = self
            .request(Method::POST, path, Some(token))
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header("mcp-protocol-version", version);
        if version == MODERN {
            request = request.header("mcp-method", method);
            if let Some(name) = params["name"].as_str() {
                request = request.header("mcp-name", name);
            }
            params["_meta"]["io.modelcontextprotocol/protocolVersion"] = MODERN.into();
            params["_meta"]["io.modelcontextprotocol/clientCapabilities"] = json!({});
        }
        request.json(&json!({"jsonrpc":"2.0", "id":7, "method":method, "params":params}))
    }

    fn call(&self, token: &str, tool: &str, args: Value) -> reqwest::RequestBuilder {
        self.rpc(
            HUB_ROUTE,
            token,
            "tools/call",
            json!({"name":tool,"arguments":args}),
            LEGACY,
        )
    }

    async fn call_json(&self, token: &str, tool: &str, args: Value) -> TestResult<Value> {
        let response = self.call(token, tool, args).send().await?;
        assert_eq!(response.status(), StatusCode::OK);
        Ok(response.json().await?)
    }

    async fn close(self) {
        self.hub
            .state
            .upstream
            .shutdown(tokio::time::Instant::now() + Duration::from_secs(2))
            .await;
        drop(self.hub_listener);
        drop(self.peer_listener);
        self.hub.shutdown().await;
    }
}

#[tokio::test]
async fn stateless_catalog_and_fast_native_results_on_both_versions() -> TestResult {
    let fixture = Fixture::start(true, "none").await?;
    let token = &fixture.hub.admin_token;
    let initialized: Value = fixture.rpc(HUB_ROUTE, token, "initialize", json!({
        "protocolVersion":LEGACY, "capabilities":{}, "clientInfo":{"name":"fixture","version":"1"}
    }), LEGACY).send().await?.json().await?;
    assert_eq!(
        initialized["result"]["protocolVersion"], LEGACY,
        "{initialized}"
    );
    let discover: Value = fixture
        .rpc(HUB_ROUTE, token, "server/discover", json!({}), MODERN)
        .send()
        .await?
        .json()
        .await?;
    assert!(
        discover["result"]["supportedVersions"].as_array().is_some(),
        "{discover}"
    );

    for version in [LEGACY, MODERN] {
        let response = fixture
            .rpc("/mcp/demo/v/1", token, "tools/list", json!({}), version)
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()["x-accel-buffering"], "no");
        assert!(!response.headers().contains_key("mcp-session-id"));
        let page: Value = response.json().await?;
        let tools = page["result"]["tools"].as_array().ok_or("missing tools")?;
        assert_eq!(tools.len(), 6, "{page}");
        assert_eq!(tools[3]["name"], "efferian_execution_get");
        assert_eq!(tools[3]["annotations"]["readOnlyHint"], true);
        assert_eq!(tools[5]["annotations"]["readOnlyHint"], true);
        assert!(
            tools[5]["inputSchema"]["properties"]["case"]
                .get("x-mcp-header")
                .is_none()
        );
    }

    let fast = fixture
        .rpc(
            "/mcp/demo/v/1",
            token,
            "tools/call",
            json!({
                "name":"remote", "arguments":{"case":"  hello π"}, "_meta":{"progressToken":"fast"}
            }),
            MODERN,
        )
        .send()
        .await?;
    assert_eq!(fast.headers()[header::CONTENT_TYPE], "application/json");
    let fast: Value = fast.json().await?;
    assert_eq!(fast["result"]["content"][0]["data"], PNG, "{fast}");
    assert_eq!(fast["result"]["resultType"], "complete");
    assert!(
        fast["result"]
            .get("structuredContent")
            .is_some_and(Value::is_null)
    );
    assert_eq!(fast["result"]["_meta"]["example"], true);
    assert!(
        fast["result"]["_meta"]["efferian/execution_id"]
            .as_str()
            .is_some()
    );
    let posts = fixture.peer.requests("tools/call");
    assert_eq!(posts.len(), 1);
    assert!(
        posts[0]
            .parameter
            .as_ref()
            .is_some_and(|header| header.starts_with("=?base64?"))
    );
    assert!(posts[0].authorization.is_none());
    assert_eq!(fixture.peer.requests("tools/list").len(), 1);

    let legacy = fixture
        .call_json(token, "remote", json!({"case":"quick"}))
        .await?;
    assert_eq!(legacy["result"]["content"][0]["text"], "null", "{legacy}");
    assert_eq!(legacy["result"]["content"][1]["type"], "image");
    assert!(legacy["result"].get("structuredContent").is_none());
    assert!(legacy["result"].get("resultType").is_none());

    for method in [Method::GET, Method::DELETE] {
        let path = "/mcp/not-published/v/not-a-number";
        assert_eq!(
            fixture
                .request(method.clone(), path, None)
                .send()
                .await?
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let response = fixture.request(method, path, Some(token)).send().await?;
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(response.headers()[header::ALLOW], "POST");
    }
    let bad_path = fixture
        .rpc("/mcp/demo/v/0", token, "ping", json!({}), LEGACY)
        .send()
        .await?;
    assert_eq!(bad_path.status(), StatusCode::BAD_REQUEST);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn model_c_waits_once_and_delivers_the_image_after_inline_timeout() -> TestResult {
    let fixture = Fixture::start(true, "none").await?;
    let token = &fixture.hub.admin_token;
    let response = fixture
        .rpc(
            HUB_ROUTE,
            token,
            "tools/call",
            json!({
                "name":"remote","arguments":{"case":"slow"},"_meta":{"progressToken":"inline"}
            }),
            LEGACY,
        )
        .send()
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response.headers()[header::CONTENT_TYPE]
            .to_str()?
            .starts_with("text/event-stream")
    );
    assert_eq!(response.headers()["x-accel-buffering"], "no");
    let mut frames = sse_stream::SseStream::from_bytes_stream(response.bytes_stream()).boxed();
    let mut ticks = Vec::new();
    let execution_id = loop {
        let frame = frames.next().await.ok_or("missing inline result")??;
        let Some(data) = frame.data else { continue };
        let payload: Value = serde_json::from_str(&data)?;
        if payload["method"] == "notifications/progress" {
            assert_eq!(payload["params"]["progressToken"], "inline");
            ticks.push(payload["params"]["progress"].clone());
        } else {
            let result = &payload["result"];
            assert_eq!(result["isError"], false, "{payload}");
            assert_eq!(result["structuredContent"]["state"], "running");
            break result["structuredContent"]["execution_id"].clone();
        }
    };
    assert_eq!(ticks, vec![json!(1.0), json!(2.0)]);

    let result = fixture
        .call_json(
            token,
            "efferian_execution_get",
            json!({"execution_id":execution_id}),
        )
        .await?;
    assert_eq!(result["result"]["isError"], false, "{result}");
    assert_eq!(result["result"]["structuredContent"]["state"], "succeeded");
    assert_eq!(result["result"]["content"][1]["data"], PNG);
    assert_eq!(result["result"]["content"][2]["type"], "audio");
    assert_eq!(result["result"]["content"][3]["type"], "resource");
    assert_eq!(result["result"]["content"][4]["type"], "resource_link");
    assert_eq!(result.to_string().matches(PNG).count(), 1);
    assert_eq!(fixture.peer.requests("tools/call").len(), 1);
    fixture.close().await;
    Ok(())
}

mod deadlines;
mod scenarios;
