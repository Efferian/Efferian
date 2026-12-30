//! Operator checks through the actual Hub binary, HTTP server, and SQLite.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "report failed test setup"
)]

use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use efferian_client::{
    ApiToken, EventsPage, HubClient, HubInfo, MintToken, PageQuery, SubjectPageQuery,
};
use efferian_protocol::{
    API_CONTRACT_VERSION, EventCursor, EventStreamFrame, HEADER_CONTRACT_VERSION,
    HEADER_HISTORY_ID, HEADER_HUB_ID, HubId, HubMode, PageCursor,
};
use futures_util::{StreamExt, stream};
use reqwest::{Client, RequestBuilder, StatusCode};
use serde_json::{Value, json};

struct RunDir(PathBuf);

impl RunDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("efferian-cli-{}", HubId::new()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for RunDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hub() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_efferian-hub"));
    for (key, _) in std::env::vars_os() {
        if key
            .to_str()
            .is_some_and(|key| key.starts_with("EFFERIAN_HUB_"))
        {
            command.env_remove(key);
        }
    }
    command
}

fn success(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn token(stdout: Vec<u8>) -> String {
    let output = String::from_utf8(stdout).unwrap();
    assert_eq!(output.lines().count(), 1);
    assert!(output.starts_with("eff_tok_") && output.ends_with('\n'));
    output.trim_end_matches('\n').to_owned()
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn make_snapshot(state: &Path, snapshot: &Path) -> Output {
    hub()
        .args(["sqlite-snapshot", "--state-dir"])
        .arg(state)
        .arg("--out")
        .arg(snapshot)
        .output()
        .unwrap()
}

fn restore_command(snapshot: &Path, key: &Path, state: &Path) -> Command {
    let mut command = hub();
    command
        .args(["restore", "--state-dir"])
        .arg(state)
        .arg("--snapshot")
        .arg(snapshot)
        .arg("--master-key")
        .arg(key);
    command
}

fn mint_recovery_token(state: &Path, quota: &str) -> Output {
    hub()
        .args(["admin", "create-token", "--state-dir"])
        .arg(state)
        .args([
            "--principal",
            "recovery-admin",
            "--out",
            "-",
            "--max-active-tokens-per-principal",
            quota,
        ])
        .output()
        .unwrap()
}

fn wait_for_exit(child: &mut Child, deadline: Instant) -> ExitStatus {
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("Hub process did not exit in time");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

struct Server {
    child: Child,
    addr: SocketAddr,
    diagnostics: mpsc::Receiver<String>,
    reader: Option<std::thread::JoinHandle<()>>,
}

impl Server {
    fn command(state: &Path, listen: &str) -> Command {
        let mut command = hub();
        command
            .args(["serve", "--state-dir"])
            .arg(state)
            .args(["--listen", listen]);
        command
    }

    fn start(state: &Path, quota: &str, config: Option<&Path>) -> Self {
        let mut command = Self::command(state, "127.0.0.1:0");
        command.args(["--max-active-tokens-per-principal", quota]);
        if let Some(config) = config {
            command.arg("--config").arg(config);
        }
        Self::spawn(command)
    }

    fn start_recovery(state: &Path, listen: &str) -> Self {
        // TEST-NET-1 would fail at bind. A wildcard would actually listen.
        // Both must fail at the recovery check even with a valid Host list.
        for blocked in ["192.0.2.1:0", "0.0.0.0:0", "[::]:0"] {
            let mut command = Self::command(state, blocked);
            command.args(["--allowed-hosts", "hub.example:443"]);
            let (status, diagnostics) = match Self::try_spawn(command) {
                Err(failure) => failure,
                Ok(server) => {
                    drop(server);
                    panic!("recovery accepted {blocked}");
                }
            };
            assert_eq!(status.code(), Some(1), "{blocked}: {diagnostics:?}");
            assert_eq!(
                diagnostics,
                ["error: recovery requires a loopback listen address"],
                "{blocked}"
            );
        }
        let server = Self::spawn(Self::command(state, listen));
        assert_eq!(server.addr.ip(), listen.parse::<SocketAddr>().unwrap().ip());
        server
    }

    fn spawn(command: Command) -> Self {
        Self::try_spawn(command).unwrap()
    }

    fn try_spawn(mut command: Command) -> Result<Self, (ExitStatus, Vec<String>)> {
        let mut child = command
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = child.stderr.take().unwrap();
        let (send, recv) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                let Ok(line) = line else { break };
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut diagnostics = Vec::new();
        let addr = loop {
            match recv.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(line) => {
                    if let Some(addr) = line.strip_prefix("Hub listening on ")
                        && let Ok(addr) = addr.parse()
                    {
                        break addr;
                    }
                    diagnostics.push(line);
                }
                Err(_) => {
                    let status = wait_for_exit(&mut child, deadline);
                    reader.join().unwrap();
                    return Err((status, diagnostics));
                }
            }
        };
        Ok(Self {
            child,
            addr,
            diagnostics: recv,
            reader: Some(reader),
        })
    }

    fn url(&self, resource: &str) -> String {
        format!("http://{}/v1/{resource}", self.addr)
    }

    fn stop(self, signal: &str) {
        let _ = self.stop_with_diagnostics(signal);
    }

    fn stop_with_diagnostics(mut self, signal: &str) -> Vec<String> {
        assert!(
            Command::new("sh")
                .args([
                    "-c",
                    "kill -s \"$1\" \"$2\"",
                    "sh",
                    signal,
                    &self.child.id().to_string()
                ])
                .status()
                .unwrap()
                .success()
        );
        let status = wait_for_exit(&mut self.child, Instant::now() + Duration::from_secs(15));
        if let Some(reader) = self.reader.take() {
            reader.join().unwrap();
        }
        let diagnostics = self.diagnostics.try_iter().collect::<Vec<_>>();
        assert!(status.success(), "{status}: {diagnostics:?}");
        diagnostics
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

async fn json(request: RequestBuilder, status: StatusCode) -> Value {
    let response = request.send().await.unwrap();
    assert_eq!(response.status(), status);
    response.json().await.unwrap()
}

fn client() -> Client {
    let _ = rustls::crypto::ring::default_provider().install_default();
    Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap()
}

impl Server {
    async fn info(&self) -> HubInfo {
        HubClient::builder(format!("http://{}", self.addr))
            .build()
            .unwrap()
            .info()
            .await
            .unwrap()
    }

    fn sdk(&self, info: &HubInfo, bearer: &str) -> HubClient {
        HubClient::builder(format!("http://{}", self.addr))
            .hub_id(info.hub_id)
            .history_id(info.history_id)
            .build()
            .unwrap()
            .with_api_token(ApiToken::new(bearer).unwrap())
    }
}

fn pinned(request: RequestBuilder, info: &HubInfo) -> RequestBuilder {
    request
        .header(HEADER_CONTRACT_VERSION, API_CONTRACT_VERSION)
        .header(HEADER_HUB_ID, info.hub_id.to_string())
        .header(HEADER_HISTORY_ID, info.history_id.to_string())
}

async fn check_closed_routes(server: &Server, info: &HubInfo, bearer: &str) {
    let client = client();
    let sdk = server.sdk(info, bearer);
    let before = sdk.admin_status().await.unwrap();
    for path in ["/mcp/ci", "/v1/profiles/ci/publish"] {
        let post = || {
            client
                .post(format!("http://{}{path}", server.addr))
                .bearer_auth(bearer)
        };
        json(pinned(post(), info), StatusCode::NOT_FOUND).await;
        json(
            post().header(HEADER_CONTRACT_VERSION, API_CONTRACT_VERSION),
            StatusCode::BAD_REQUEST,
        )
        .await;
        json(post(), StatusCode::UPGRADE_REQUIRED).await;
    }
    let after = sdk.admin_status().await.unwrap();
    assert_eq!(after.access_revision, before.access_revision);
    assert_eq!(after.storage.events_head_seq, 0);
}

async fn advance(sdk: &HubClient, count: usize) -> EventsPage {
    let principal_id = sdk.me().await.unwrap().principal.principal_id;
    for i in 0..count {
        let limits = (i % 2 == 0).then(Vec::new);
        let minted = sdk
            .mint_token(&MintToken {
                principal_id,
                label: format!("test-{i}"),
                max_capability: None,
                limits: limits.clone(),
                withhold_sensitive: None,
                expires_at_ms: None,
            })
            .await
            .unwrap();
        let me = sdk.with_api_token(minted.token).me().await.unwrap();
        assert_eq!(me.token_scope.limits, limits);
        let page = sdk
            .list_tokens(&SubjectPageQuery {
                principal_id: Some(principal_id),
                ..Default::default()
            })
            .await
            .unwrap();
        let item = page
            .items
            .iter()
            .find(|t| t.token_id == minted.token_id)
            .unwrap();
        assert_eq!(item.limits, limits);
        sdk.revoke_token(minted.token_id).await.unwrap();
    }
    sdk.events(None, None, &[]).await.unwrap()
}

async fn check_recovery(
    server: &Server,
    current: &HubInfo,
    old: &HubInfo,
    fresh: &str,
    original: &str,
) {
    let client = client();
    let sdk = server.sdk(current, fresh);
    let status = sdk.admin_status().await.unwrap();
    assert_eq!(status.mode, HubMode::Recovery);
    assert_eq!(status.history_floor_seq, 0);
    assert_eq!(status.storage.events_head_seq, 0);
    json(
        pinned(client.get(server.url("me")), current).bearer_auth(original),
        StatusCode::UNAUTHORIZED,
    )
    .await;
    let me = sdk.me().await.unwrap();
    let revoke = server.url(&format!("tokens/{}/revoke", me.token_scope.token_id));
    let stale = json(
        pinned(client.post(revoke), old).bearer_auth(fresh),
        StatusCode::CONFLICT,
    )
    .await;
    assert_eq!(stale["code"], "history_changed");
    for request in [
        client.post(server.url("enrollment/exchange")),
        client
            .get(server.url("bridge/connect"))
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket"),
        client
            .post(server.url("enrollment/tokens"))
            .bearer_auth(fresh)
            .json(&json!({"target_node_name":"runner","tags":[]})),
    ] {
        let stale = json(
            pinned(request.try_clone().unwrap(), old),
            StatusCode::CONFLICT,
        )
        .await;
        assert_eq!(stale["code"], "history_changed");
        assert_eq!(stale["retryable"], false);
        let closed = json(pinned(request, current), StatusCode::SERVICE_UNAVAILABLE).await;
        assert_eq!(closed["code"], "admission_closed");
        assert_eq!(closed["retryable"], false);
    }
    let after = sdk.admin_status().await.unwrap();
    assert_eq!(after.storage.events_head_seq, 0);
    assert_eq!(after.access_revision, status.access_revision);
}

async fn check_cursors(sdk: &HubClient, old: &str) {
    let fresh = advance(sdk, 7).await;
    assert_eq!(fresh.latest_seq, 7);
    assert_eq!(advance(sdk, 2).await.latest_seq, 9);
    let original = EventCursor::parse(old).unwrap();
    let current = EventCursor::parse(&fresh.next_cursor).unwrap();
    assert_eq!(original.seq, 7);
    assert_eq!(current.seq, 7);
    assert_ne!(original.history_id, current.history_id);

    // Keep the new administrator and filters fixed to isolate history fencing.
    let changed = EventCursor {
        history_id: original.history_id,
        ..current.clone()
    }
    .encode()
    .unwrap();
    for stale in [old, &changed] {
        let page_error = sdk.events(Some(stale), None, &[]).await.unwrap_err();
        let stream_error = sdk.stream_events(Some(stale), &[]).await.err().unwrap();
        for err in [page_error, stream_error] {
            assert_eq!(err.status(), Some(StatusCode::GONE));
            let problem = err.problem().unwrap();
            assert_eq!(problem.code, "resync_required");
            assert_eq!(problem.extensions["oldest_available_seq"], 1);
            assert_eq!(problem.extensions["latest_seq"], 9);
        }
    }
    let invalid = sdk.events(Some("7"), None, &[]).await.unwrap_err();
    assert_eq!(invalid.status(), Some(StatusCode::BAD_REQUEST));

    let mut query = SubjectPageQuery {
        page: PageQuery {
            limit: Some(1),
            cursor: None,
        },
        ..Default::default()
    };
    let tokens = sdk.list_tokens(&query).await.unwrap();
    let mut page_cursor = PageCursor::parse(&tokens.next_cursor.unwrap()).unwrap();
    page_cursor.history_id = original.history_id;
    query.page.cursor = Some(page_cursor.encode().unwrap());
    assert_eq!(
        sdk.list_tokens(&query).await.unwrap_err().status(),
        Some(StatusCode::GONE)
    );

    let page = sdk
        .events(Some(&fresh.next_cursor), None, &[])
        .await
        .unwrap();
    assert_eq!(
        page.items.iter().map(|item| item.seq).collect::<Vec<_>>(),
        [8, 9]
    );
    assert_eq!(page.next_cursor, page.head_cursor);
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut frames = sdk
            .stream_events(Some(&fresh.next_cursor), &[])
            .await
            .unwrap();
        for expected in page.items {
            let frame = frames.next_frame().await.unwrap().unwrap();
            let EventStreamFrame::Event { event, next_cursor } = frame else {
                panic!("expected a replayed event")
            };
            assert_eq!(event, expected);
            assert_eq!(event.history_id, current.history_id);
            assert_eq!(
                EventCursor::parse(&next_cursor).unwrap(),
                EventCursor {
                    seq: event.seq,
                    ..current.clone()
                }
            );
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn bootstrap_snapshot_restore_and_offline_recovery() {
    let client = client();
    let dir = RunDir::new();
    let state = dir.path("state");
    let bootstrap_path = dir.path("bootstrap");
    let output = hub()
        .args(["init", "--state-dir"])
        .arg(&state)
        .arg("--admin-token-out")
        .arg(&bootstrap_path)
        .output()
        .unwrap();
    assert!(success(output).is_empty());
    let original = token(fs::read(&bootstrap_path).unwrap());
    assert_eq!(mode(&state), 0o700);
    assert_eq!(mode(&bootstrap_path), 0o600);
    let key = state.join("hub.master.key");
    assert_eq!(mode(&key), 0o600);
    fs::set_permissions(&key, fs::Permissions::from_mode(0o400)).unwrap();

    let server = Server::start(&state, "1", None);
    let health = json(
        client
            .get(server.url("health"))
            .header("Host", "probe.example"),
        StatusCode::OK,
    )
    .await;
    assert_eq!(health["status"], "ok");
    let info = server.info().await;
    assert_eq!(info.contract_version, API_CONTRACT_VERSION);
    let me = json(
        pinned(client.get(server.url("me")), &info).bearer_auth(&original),
        StatusCode::OK,
    )
    .await;
    assert_eq!(me["principal"]["kind"], "admin");

    let spec = client.get(server.url("openapi.json")).send().await.unwrap();
    assert_eq!(spec.status(), StatusCode::OK);
    let etag = spec.headers()[reqwest::header::ETAG].clone();
    let bytes = spec.bytes().await.unwrap();
    assert!(bytes.as_ref() == include_bytes!("../../../contracts/openapi-hub.json"));
    let unchanged = client
        .get(server.url("openapi.json"))
        .header(reqwest::header::IF_NONE_MATCH, etag)
        .send()
        .await
        .unwrap();
    assert_eq!(unchanged.status(), StatusCode::NOT_MODIFIED);
    assert!(unchanged.bytes().await.unwrap().is_empty());
    let spec: Value = serde_json::from_slice(&bytes).unwrap();
    for (path, code) in [
        ("/v1/me", "401"),
        ("/v1/tokens", "403"),
        ("/v1/nodes/{id}", "404"),
    ] {
        assert!(
            spec["paths"][path]["get"]["responses"][code]["content"]["application/problem+json"]
                .is_object()
        );
    }
    let status = json(
        pinned(client.get(server.url("admin/status")), &info).bearer_auth(&original),
        StatusCode::OK,
    )
    .await;
    assert_eq!(status["max_page_count"], 1_048_576);

    let output = hub()
        .args(["admin", "create-token", "--state-dir"])
        .arg(&state)
        .args(["--principal", "admin"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());

    let snapshot = dir.path("backup.sqlite3");
    assert!(success(make_snapshot(&state, &snapshot)).is_empty());
    assert!(!make_snapshot(&state, &snapshot).status.success());
    assert_eq!(mode(&snapshot), 0o600);
    server.stop("TERM");

    let server = Server::start(&state, "16", None);
    let restarted = server.info().await;
    assert_eq!(restarted.hub_id, info.hub_id);
    assert_eq!(restarted.history_id, info.history_id);
    let sdk = server.sdk(&restarted, &original);
    assert_eq!(sdk.admin_status().await.unwrap().mode, HubMode::Live);
    check_closed_routes(&server, &restarted, &original).await;
    let old = advance(&sdk, 7).await;
    assert_eq!(old.latest_seq, 7);
    server.stop("INT");

    let bytes = fs::read(&snapshot).unwrap();
    let mut histories = vec![info.history_id];
    for name in ["first", "second"] {
        let restore = dir.path(name);
        let fresh = token(success(
            restore_command(&snapshot, &key, &restore).output().unwrap(),
        ));
        let server = Server::start_recovery(&restore, "127.0.0.1:0");
        let current = server.info().await;
        assert_eq!(current.hub_id, info.hub_id);
        assert!(!histories.contains(&current.history_id));
        histories.push(current.history_id);
        check_recovery(&server, &current, &info, &fresh, &original).await;
        server.stop("TERM");
        let server = Server::start_recovery(&restore, "[::1]:0");
        let after = server.info().await;
        assert_eq!(after.history_id, current.history_id);
        assert_eq!(after.hub_id, current.hub_id);
        check_recovery(&server, &after, &info, &fresh, &original).await;
        if name == "first" {
            let sdk = server.sdk(&after, &fresh);
            check_cursors(&sdk, &old.next_cursor).await;
        }
        server.stop("TERM");
        assert_eq!(fs::read(&snapshot).unwrap(), bytes);
    }
    let restore = dir.path("second");
    let denied = mint_recovery_token(&restore, "1");
    assert!(!denied.status.success());
    assert!(denied.stdout.is_empty());
    let recovery = token(success(mint_recovery_token(&restore, "2")));
    let server = Server::start(&restore, "1", None);
    let info = server.info().await;
    let tokens = json(
        pinned(client.get(server.url("tokens")), &info).bearer_auth(&recovery),
        StatusCode::OK,
    )
    .await;
    assert_eq!(tokens["items"].as_array().unwrap().len(), 3);
    let sdk = server.sdk(&info, &recovery);
    let token_id = sdk.me().await.unwrap().token_scope.token_id;
    let before = sdk.admin_status().await.unwrap();
    let unfinished = stream::iter([Ok::<_, std::io::Error>("x")]).chain(stream::pending());
    let invalid = json(
        pinned(
            client.post(server.url(&format!("tokens/{token_id}/revoke"))),
            &info,
        )
        .bearer_auth(&recovery)
        .body(reqwest::Body::wrap_stream(unfinished)),
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_eq!(invalid["code"], "invalid_input");
    let after = sdk.admin_status().await.unwrap();
    assert_eq!(
        after.storage.events_head_seq,
        before.storage.events_head_seq
    );
    sdk.revoke_token(token_id).await.unwrap();
    assert_eq!(
        sdk.me().await.unwrap_err().status(),
        Some(StatusCode::UNAUTHORIZED)
    );
    server.stop("TERM");
}

#[tokio::test]
async fn enrollment_and_revocation_preserve_node_identity() {
    let client = client();
    let dir = RunDir::new();
    let state = dir.path("state");
    let admin = token(success(
        hub()
            .args(["init", "--state-dir"])
            .arg(&state)
            .output()
            .unwrap(),
    ));
    let server = Server::start(&state, "64", None);
    let info = server.info().await;
    let ticket = json(
        pinned(client.post(server.url("enrollment/tokens")), &info)
            .bearer_auth(&admin)
            .json(&json!({"target_node_name":"runner", "tags":["test"]})),
        StatusCode::CREATED,
    )
    .await;
    let enrollment = ticket["enrollment_token"].as_str().unwrap();
    let exchange =
        |intent| pinned(client.post(server.url("enrollment/exchange")), &info).json(&intent);
    let denied = json(
        pinned(client.get(server.url("me")), &info).bearer_auth(enrollment),
        StatusCode::UNAUTHORIZED,
    )
    .await;
    assert_eq!(denied["code"], "unauthenticated");
    json(
        exchange(json!({"kind":"new"})).bearer_auth(&admin),
        StatusCode::UNAUTHORIZED,
    )
    .await;
    let original = json(
        exchange(json!({"kind":"new"})).bearer_auth(enrollment),
        StatusCode::OK,
    )
    .await;
    let node_id = original["node_id"].as_str().unwrap();
    let old_node_token = original["node_token"].as_str().unwrap();
    json(
        exchange(json!({"kind":"new"})).bearer_auth(enrollment),
        StatusCode::UNAUTHORIZED,
    )
    .await;
    let handshake = |credential: &str, version: &'static str| {
        pinned(client.get(server.url("bridge/connect")), &info)
            .bearer_auth(credential)
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", version)
            .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
    };
    let unauthorized = json(handshake(&admin, "12"), StatusCode::UNAUTHORIZED).await;
    assert_eq!(unauthorized["code"], "unauthenticated");
    let plain_get = pinned(client.get(server.url("bridge/connect")), &info)
        .bearer_auth(old_node_token)
        .send()
        .await
        .unwrap();
    assert_eq!(plain_get.status(), StatusCode::UPGRADE_REQUIRED);
    assert_eq!(plain_get.headers()["upgrade"], "websocket");
    assert_eq!(plain_get.headers()["sec-websocket-version"], "13");
    let plain_body: Value = plain_get.json().await.unwrap();
    assert_eq!(plain_body["code"], "invalid_input");
    let malformed = json(handshake(old_node_token, "12"), StatusCode::BAD_REQUEST).await;
    assert_eq!(malformed["code"], "invalid_input");
    for (header, value) in [
        ("Sec-WebSocket-Protocol", "example"),
        ("Sec-WebSocket-Extensions", "permessage-deflate"),
    ] {
        let partial = json(
            pinned(client.get(server.url("bridge/connect")), &info)
                .bearer_auth(old_node_token)
                .header("Connection", "Upgrade")
                .header(header, value),
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_eq!(partial["code"], "invalid_input");
    }
    let upgraded = handshake(old_node_token, "13").send().await.unwrap();
    assert_eq!(upgraded.status(), StatusCode::SWITCHING_PROTOCOLS);
    drop(upgraded);

    let reenroll = || {
        pinned(
            client.post(server.url(&format!("nodes/{node_id}/reenroll-tokens"))),
            &info,
        )
        .bearer_auth(&admin)
        .json(&json!({}))
    };
    let pre_revoke = json(reenroll(), StatusCode::CREATED).await;
    let status = pinned(
        client.post(server.url(&format!("nodes/{node_id}/revoke"))),
        &info,
    )
    .bearer_auth(&admin)
    .send()
    .await
    .unwrap()
    .status();
    assert_eq!(status, StatusCode::NO_CONTENT);
    json(
        exchange(json!({"kind":"rotate","expected_node_id":node_id}))
            .bearer_auth(pre_revoke["enrollment_token"].as_str().unwrap()),
        StatusCode::UNAUTHORIZED,
    )
    .await;
    let fresh = json(reenroll(), StatusCode::CREATED).await;
    let restored = json(
        exchange(json!({"kind":"rotate","expected_node_id":node_id}))
            .bearer_auth(fresh["enrollment_token"].as_str().unwrap()),
        StatusCode::OK,
    )
    .await;
    assert_eq!(restored["hub_id"], original["hub_id"]);
    assert_eq!(restored["node_id"], node_id);
    assert!(restored["node_token"].as_str().unwrap() != old_node_token);
    let node = json(
        pinned(client.get(server.url(&format!("nodes/{node_id}"))), &info).bearer_auth(&admin),
        StatusCode::OK,
    )
    .await;
    assert_eq!(node["tags"], json!(["test"]));
    assert!(node["revoked_at_ms"].is_null());
    assert_eq!(node["live_status"], "offline");
    server.stop("TERM");
}

#[test]
fn invalid_launch_configuration_leaves_state_untouched() {
    let dir = RunDir::new();
    let missing = dir.path("missing");
    let bad_config = dir.path("hub.toml");
    fs::write(&bad_config, "unknown_key = true\n").unwrap();

    let cases = [
        hub()
            .args(["serve", "--state-dir"])
            .arg(&missing)
            .output()
            .unwrap(),
        hub()
            .args(["serve", "--state-dir"])
            .arg(&missing)
            .args(["--listen", "0.0.0.0:0"])
            .output()
            .unwrap(),
        hub()
            .args(["serve", "--state-dir"])
            .arg(&missing)
            .arg("--config")
            .arg(&bad_config)
            .output()
            .unwrap(),
        hub()
            .args(["admin", "create-token", "--state-dir"])
            .arg(&missing)
            .args(["--principal", "admin"])
            .output()
            .unwrap(),
    ];
    for output in cases {
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!missing.exists());
    }
}

#[test]
fn init_rejects_a_fifo_output_parent_without_waiting() {
    let dir = RunDir::new();
    let state = dir.path("state");
    let fifo = dir.path("fifo");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );

    let mut child = hub()
        .args(["init", "--state-dir"])
        .arg(&state)
        .arg("--admin-token-out")
        .arg(fifo.join("token"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_exit(&mut child, Instant::now() + Duration::from_secs(5));
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("output parent is not a directory"));
    assert!(!state.join("hub.master.key").exists());
    assert!(!state.join("hub.sqlite3").exists());
}

fn closed_stdout() -> Stdio {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    Stdio::from(writer)
}

#[test]
fn failed_stdout_delivery_reports_committed_init_and_mint() {
    let dir = RunDir::new();
    let state = dir.path("state");
    let init = hub()
        .args(["init", "--state-dir"])
        .arg(&state)
        .stdout(closed_stdout())
        .output()
        .unwrap();
    assert!(!init.status.success());
    let stderr = String::from_utf8_lossy(&init.stderr);
    assert!(stderr.contains("Hub was initialized, but token output failed"));
    assert!(stderr.contains("admin create-token"));
    assert!(!stderr.contains("eff_tok_"));

    let mint = || {
        let mut command = hub();
        command
            .args(["admin", "create-token", "--state-dir"])
            .arg(&state)
            .args(["--principal", "admin"]);
        command
    };
    let failed = mint().stdout(closed_stdout()).output().unwrap();
    assert!(!failed.status.success());
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(stderr.contains("new token was committed, but token output failed"));
    assert!(!stderr.contains("eff_tok_"));
    token(success(mint().output().unwrap()));

    let db = rusqlite::Connection::open_with_flags(
        state.join("hub.sqlite3"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let tokens: i64 = db
        .query_row("SELECT count(*) FROM auth_tokens", [], |row| row.get(0))
        .unwrap();
    assert_eq!(tokens, 3);
}

#[tokio::test]
async fn failed_restore_stdout_preserves_offline_admin_access() {
    let dir = RunDir::new();
    let source = dir.path("source");
    let snapshot = dir.path("backup.sqlite3");
    let restored = dir.path("restored");
    success(
        hub()
            .args(["init", "--state-dir"])
            .arg(&source)
            .output()
            .unwrap(),
    );
    success(make_snapshot(&source, &snapshot));
    let failed = restore_command(&snapshot, &source.join("hub.master.key"), &restored)
        .stdout(closed_stdout())
        .output()
        .unwrap();
    assert_eq!(failed.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(stderr.starts_with(concat!(
        "error: Hub restored in recovery mode, but token output failed. ",
        "Recover access with admin create-token: could not write the token to stdout: "
    )));
    assert!(!stderr.contains("eff_tok_"));

    let recovery = token(success(mint_recovery_token(&restored, "2")));
    let server = Server::start(&restored, "2", None);
    let sdk = server.sdk(&server.info().await, &recovery);
    let me = sdk.me().await.unwrap();
    assert_eq!(me.principal.name, "recovery-admin");
    assert_eq!(me.token_scope.label, "offline-admin");
    assert_eq!(sdk.admin_status().await.unwrap().mode, HubMode::Recovery);
    let tokens = sdk.list_tokens(&SubjectPageQuery::default()).await.unwrap();
    assert!(tokens.items.iter().any(|token| {
        token.principal_id == me.principal.principal_id
            && token.label == "recovery-bootstrap"
            && token.revoked_at_ms.is_none()
    }));
    server.stop("TERM");
}

#[tokio::test]
async fn serve_accepts_allowed_hosts_and_allowed_origins_flags() {
    let client = client();
    let dir = RunDir::new();
    let state = dir.path("state");
    success(
        hub()
            .args(["init", "--state-dir"])
            .arg(&state)
            .output()
            .unwrap(),
    );

    let mut command = Server::command(&state, "127.0.0.1:0");
    command.args([
        "--allowed-hosts",
        "hub.example:443,127.0.0.1:8080",
        "--allowed-origins",
        "https://console.example:443,http://app.example:80",
    ]);
    let server = Server::spawn(command);
    json(
        client
            .get(server.url("info"))
            .header("Host", "hub.example:443")
            .header("Origin", "https://console.example"),
        StatusCode::OK,
    )
    .await;
    json(
        client
            .get(server.url("info"))
            .header("Host", "hub.example:443")
            .header("Origin", "http://app.example"),
        StatusCode::OK,
    )
    .await;
    json(
        client
            .get(server.url("info"))
            .header("Host", "other.example:443"),
        StatusCode::FORBIDDEN,
    )
    .await;
    json(
        client
            .get(server.url("info"))
            .header("Host", "hub.example:443")
            .header("Origin", "https://evil.example"),
        StatusCode::FORBIDDEN,
    )
    .await;
    server.stop("TERM");
}

#[tokio::test]
async fn incomplete_wal_checkpoint_warning_flushes_before_hub_exits() {
    use rusqlite::Connection;

    let dir = RunDir::new();
    let state = dir.path("state");
    let bootstrap = dir.path("bootstrap");
    success(
        hub()
            .args(["init", "--state-dir"])
            .arg(&state)
            .arg("--admin-token-out")
            .arg(&bootstrap)
            .output()
            .unwrap(),
    );
    let bearer = token(fs::read(bootstrap).unwrap());

    let mut command = Server::command(&state, "127.0.0.1:0");
    command
        .args(["--max-active-tokens-per-principal", "4"])
        .env("RUST_LOG", "off");
    let server = Server::spawn(command);
    let info = server.info().await;
    let sdk = server.sdk(&info, &bearer);

    let reader = Connection::open(state.join("hub.sqlite3")).unwrap();
    reader
        .execute_batch("BEGIN DEFERRED; SELECT COUNT(*) FROM hub_meta;")
        .unwrap();

    // Advance the WAL while an external reader pins an older snapshot so the
    // shutdown truncate checkpoint returns `busy != 0`.
    let _ = advance(&sdk, 1).await;

    let diagnostics = server.stop_with_diagnostics("TERM");
    drop(reader);

    assert!(
        diagnostics.iter().any(|line| {
            line.contains("warning: Hub stopped with an incomplete WAL checkpoint")
        }),
        "expected incomplete WAL checkpoint warning on stderr before exit, got: {diagnostics:?}"
    );
}

#[test]
fn serve_error_exits_bounded_on_blocked_and_closed_stderr() {
    use std::io::Write as _;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    let dir = RunDir::new();
    let missing = dir.path("missing-state");

    // 1. Full blocked stderr buffer: both `serve` errors and pre-`serve` CLI
    //    errors must remain bounded by diagnostics' flush timeout rather than
    //    hanging indefinitely in write(2).
    let snapshot_out = dir.path("blocked.sqlite3");
    for (args, expected_code) in [
        (
            vec![
                "serve".to_owned(),
                "--state-dir".to_owned(),
                missing.to_string_lossy().into_owned(),
                "--listen".to_owned(),
                "127.0.0.1:0".to_owned(),
            ],
            1,
        ),
        (
            vec![
                "serve".to_owned(),
                "--listen".to_owned(),
                "not-an-addr".to_owned(),
            ],
            2,
        ),
        (
            vec![
                "sqlite-snapshot".to_owned(),
                "--state-dir".to_owned(),
                missing.to_string_lossy().into_owned(),
                "--out".to_owned(),
                snapshot_out.to_string_lossy().into_owned(),
            ],
            1,
        ),
    ] {
        let (reader_end, mut writer_end) = UnixStream::pair().unwrap();
        writer_end.set_nonblocking(true).unwrap();
        let chunk = [b'x'; 4096];
        let mut filled = 0usize;
        loop {
            match writer_end.write(&chunk) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(err) => panic!("failed to fill stderr buffer: {err}"),
            }
        }
        assert!(filled > 0);
        writer_end.set_nonblocking(false).unwrap();
        let started = Instant::now();
        let mut child = hub()
            .args(&args)
            .stdout(Stdio::null())
            .stderr(Stdio::from(OwnedFd::from(writer_end)))
            .spawn()
            .unwrap();
        let status = wait_for_exit(&mut child, Instant::now() + Duration::from_secs(3));
        drop(reader_end);
        assert_eq!(
            status.code(),
            Some(expected_code),
            "blocked stderr exit status for {args:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "blocked stderr error exit must stay bounded for {args:?}, elapsed={:?}",
            started.elapsed()
        );
    }

    // 2. Closed stderr pipe (`EPIPE`): error exits must return exit code 1 or 2,
    //    never Rust panic exit code 101.
    for (args, expected_code) in [
        (
            vec![
                "serve".to_owned(),
                "--state-dir".to_owned(),
                missing.to_string_lossy().into_owned(),
                "--listen".to_owned(),
                "127.0.0.1:0".to_owned(),
            ],
            1,
        ),
        (vec!["--not-a-valid-flag".to_owned()], 2),
    ] {
        let (closed_rx, closed_tx) = UnixStream::pair().unwrap();
        drop(closed_rx);
        let mut child = hub()
            .args(&args)
            .stdout(Stdio::null())
            .stderr(Stdio::from(OwnedFd::from(closed_tx)))
            .spawn()
            .unwrap();
        let status = wait_for_exit(&mut child, Instant::now() + Duration::from_secs(3));
        assert_eq!(
            status.code(),
            Some(expected_code),
            "closed stderr exit for {args:?}"
        );
    }

    // 3. Offline `admin create-token` with a held SQLite reader (incomplete
    //    WAL checkpoint) and a full blocked stderr pipe must emit its warning
    //    through bounded diagnostics instead of hanging in write(2).
    let state = dir.path("create-token-blocked");
    let bootstrap = dir.path("create-token-bootstrap");
    assert!(
        success(
            hub()
                .args(["init", "--state-dir"])
                .arg(&state)
                .arg("--admin-token-out")
                .arg(&bootstrap)
                .output()
                .unwrap()
        )
        .is_empty()
    );
    let reader = rusqlite::Connection::open_with_flags(
        state.join("hub.sqlite3"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    reader
        .execute_batch("BEGIN DEFERRED; SELECT COUNT(*) FROM auth_tokens;")
        .unwrap();
    let (reader_end, mut writer_end) = UnixStream::pair().unwrap();
    writer_end.set_nonblocking(true).unwrap();
    let chunk = [b'x'; 4096];
    loop {
        match writer_end.write(&chunk) {
            Ok(0) => break,
            Ok(_) => continue,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(err) => panic!("failed to fill stderr buffer: {err}"),
        }
    }
    writer_end.set_nonblocking(false).unwrap();
    let minted_out = dir.path("minted-blocked-token");
    let mut child = hub()
        .args(["admin", "create-token", "--state-dir"])
        .arg(&state)
        .args(["--principal", "admin", "--out"])
        .arg(&minted_out)
        .stdout(Stdio::null())
        .stderr(Stdio::from(OwnedFd::from(writer_end)))
        .spawn()
        .unwrap();
    let status = wait_for_exit(&mut child, Instant::now() + Duration::from_secs(12));
    drop(reader_end);
    drop(reader);
    assert!(
        status.success(),
        "admin create-token must not hang on blocked stderr during incomplete WAL checkpoint: {status:?}"
    );
    assert!(fs::read_to_string(&minted_out).unwrap().starts_with("eff_"));
}

#[tokio::test]
#[ignore = "writes a SQLite fixture over 4 GiB for the offline recovery acceptance check"]
async fn offline_recovery_respects_page_budget_over_four_gib() {
    use rusqlite::{Connection, params};

    let dir = RunDir::new();
    let state = dir.path("state");
    let config = dir.path("hub.toml");
    fs::write(&config, "max_page_count = 1100000\n").unwrap();
    let bootstrap = dir.path("bootstrap");
    success(
        hub()
            .args(["init", "--state-dir"])
            .arg(&state)
            .arg("--admin-token-out")
            .arg(&bootstrap)
            .output()
            .unwrap(),
    );
    let original = token(fs::read(bootstrap).unwrap());

    let mut db = Connection::open(state.join("hub.sqlite3")).unwrap();
    db.pragma_update(None, "journal_mode", "DELETE").unwrap();
    db.pragma_update(None, "max_page_count", 1_100_000).unwrap();
    let tx = db.transaction().unwrap();
    for index in 0..1_368 {
        tx.execute(
            "INSERT INTO accounts(account_id,slug,owner_principal_id,visibility,kind,
                        sealed_secret_blob,created_at_ms,updated_at_ms)
             SELECT ?1,?1,principal_id,'private','secret_kv',zeroblob(?2),0,0
             FROM auth_tokens WHERE label = 'bootstrap'",
            params![format!("fixture-{index}"), 3 * 1024 * 1024],
        )
        .unwrap();
    }
    tx.commit().unwrap();
    let pages: u32 = db
        .pragma_query_value(None, "page_count", |row| row.get(0))
        .unwrap();
    assert!(pages > 1_048_576);
    drop(db);

    let mint = || {
        let mut command = hub();
        command
            .args(["admin", "create-token", "--state-dir"])
            .arg(&state)
            .args(["--principal", "admin"]);
        command
    };
    let denied = mint().output().unwrap();
    assert!(!denied.status.success());
    assert!(denied.stdout.is_empty());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("is below the SQLite page count"));
    let recovery = token(success(
        mint()
            .arg("--config")
            .arg(&config)
            .args(["--max-active-tokens-per-principal", "2"])
            .output()
            .unwrap(),
    ));
    let server = Server::start(&state, "1", Some(&config));
    let client = client();
    let info = server.info().await;
    let tokens = json(
        pinned(client.get(server.url("tokens")), &info).bearer_auth(&recovery),
        StatusCode::OK,
    )
    .await;
    let items = tokens["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    let bootstrap = items
        .iter()
        .find(|item| item["label"] == "bootstrap")
        .unwrap();
    let token_id = bootstrap["token_id"].as_str().unwrap();
    let revoked = pinned(
        client.post(server.url(&format!("tokens/{token_id}/revoke"))),
        &info,
    )
    .bearer_auth(&recovery)
    .send()
    .await
    .unwrap();
    assert_eq!(revoked.status(), StatusCode::NO_CONTENT);
    json(
        pinned(client.get(server.url("me")), &info).bearer_auth(&original),
        StatusCode::UNAUTHORIZED,
    )
    .await;
    server.stop("TERM");
}
