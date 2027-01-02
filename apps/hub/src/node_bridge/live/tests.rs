#![allow(
    clippy::unwrap_used,
    reason = "fixtures require known frames and state"
)]

mod dispatch;
mod local;
mod receipts;

use std::{convert::Infallible, future::pending};

use efferian_protocol::{
    API_CONTRACT_VERSION, BRIDGE_CLOSE_EPOCH_MISMATCH, BRIDGE_CLOSE_HISTORY_CHANGED,
    BRIDGE_CLOSE_INCOMPATIBLE_PROTOCOL, BRIDGE_CLOSE_NODE_REVOKED, BRIDGE_CLOSE_SUPERSEDED,
    BridgeReceiver, ExecuteResPayload, HEADER_CONTRACT_VERSION, HEADER_HISTORY_ID, HEADER_HUB_ID,
    HelloAckPayload, HistoryId, HubId, PlatformOs, PrincipalId, RequestId, RequestKey,
    RosterSyncPayload, SyncCompletePayload, TerminalExecutionState, ToolDefinition, ToolId,
    canonical_json_sha256, decode_bridge_frame,
};
use futures_util::{SinkExt, StreamExt, poll};
use http::{Method, header::AUTHORIZATION};
use rusqlite::params;
use serde_json::{Value, json};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinHandle,
};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async,
    tungstenite::{Message, client::IntoClientRequest},
};

use super::*;
use crate::{
    config::Config,
    http as hub_http, http_transport,
    storage::{PriorityKind, StorageError, WriteTxError},
    test_support::{TestHub, TestResult, pause_writer, wait_for_queue},
};

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

struct Fixture {
    hub: TestHub,
    live: LiveNodeBridge,
    url: String,
    server: JoinHandle<std::io::Result<()>>,
}

impl Fixture {
    async fn start() -> TestResult<Self> {
        Self::with_cap(64).await
    }

    async fn with_cap(cap: usize) -> TestResult<Self> {
        let mut config = Config::default();
        config.max_node_concurrent_executions = cap;
        let mut hub =
            TestHub::start("live-bridge", config, RequestId::new().timestamp_ms()).await?;
        let (live, url, server) = Self::bind(&mut hub, cap).await?;
        Ok(Self {
            hub,
            live,
            url,
            server,
        })
    }

    async fn bind(
        hub: &mut TestHub,
        cap: usize,
    ) -> TestResult<(LiveNodeBridge, String, JoinHandle<std::io::Result<()>>)> {
        let live =
            LiveNodeBridge::new(hub.state.storage.clone(), Arc::clone(&hub.state.vault), cap);
        hub.state.bridge = Arc::new(live.clone());
        hub.router = hub_http::router(hub.state.clone(), 8080)?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let router = hub_http::router(hub.state.clone(), address.port())?;
        let server = tokio::spawn(http_transport::serve(
            listener,
            router,
            None,
            512,
            pending(),
        ));
        Ok((live, format!("ws://{address}/v1/bridge/connect"), server))
    }

    async fn restart_bridge(&mut self, cap: usize) -> TestResult {
        self.live.shutdown_graceful(false).await;
        self.server.abort();
        (self.live, self.url, self.server) = Self::bind(&mut self.hub, cap).await?;
        Ok(())
    }

    async fn enrollment(&self, name: &str) -> TestResult<(NodeId, String)> {
        let (status, ticket) = self
            .hub
            .request_admin(
                Method::POST,
                "/v1/enrollment/tokens",
                Some(json!({"target_node_name":name,"tags":[]})),
            )
            .await?;
        assert_eq!(status, StatusCode::CREATED);
        let (status, response) = self
            .hub
            .request(
                Method::POST,
                "/v1/enrollment/exchange",
                ticket["enrollment_token"]
                    .as_str()
                    .ok_or("ticket missing")?,
                Some(json!({"kind":"new"})),
            )
            .await?;
        assert_eq!(status, StatusCode::OK);
        Ok((
            serde_json::from_value(response["node_id"].clone())?,
            response["node_token"]
                .as_str()
                .ok_or("token missing")?
                .to_owned(),
        ))
    }

    async fn upgrade(&self, token: &str) -> TestResult<Result<Socket, StatusCode>> {
        let storage = &self.hub.state.storage;
        self.upgrade_with(
            token,
            Some(API_CONTRACT_VERSION),
            Some(*storage.hub_id()),
            Some(*storage.history_id()),
        )
        .await
    }

    async fn upgrade_with(
        &self,
        token: &str,
        version: Option<u32>,
        hub_id: Option<HubId>,
        history_id: Option<HistoryId>,
    ) -> TestResult<Result<Socket, StatusCode>> {
        let mut request = self.url.as_str().into_client_request()?;
        for (header, value) in [
            (HEADER_CONTRACT_VERSION, version.map(|v| v.to_string())),
            (HEADER_HUB_ID, hub_id.map(|id| id.to_string())),
            (HEADER_HISTORY_ID, history_id.map(|id| id.to_string())),
        ] {
            if let Some(value) = value {
                request.headers_mut().insert(header, value.parse()?);
            }
        }
        request
            .headers_mut()
            .insert(AUTHORIZATION, format!("Bearer {token}").parse()?);
        match tokio::time::timeout(Duration::from_secs(7), connect_async(request)).await? {
            Ok((socket, response)) => {
                assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
                Ok(Ok(socket))
            }
            Err(tokio_tungstenite::tungstenite::Error::Http(response)) => {
                Ok(Err(response.status()))
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn connect(&self, token: &str) -> TestResult<Socket> {
        self.upgrade(token)
            .await?
            .map_err(|status| format!("unexpected HTTP {status}").into())
    }

    async fn ready_socket(&self, node: NodeId, token: &str) -> TestResult<(Socket, u64)> {
        let mut socket = self.connect(token).await?;
        let greeting = hello(&mut socket).await?;
        assert_eq!(greeting.hub_id, *self.hub.state.storage.hub_id());
        assert_eq!(greeting.history_id, *self.hub.state.storage.history_id());
        assert_eq!(greeting.node_id, node);
        let epoch = greeting.session_epoch;
        roster(&mut socket, epoch, vec![]).await?;
        complete(&mut socket, epoch).await?;
        self.ready(node, epoch).await?;
        Ok((socket, epoch))
    }

    async fn tool(&self, node: NodeId) -> TestResult<TestTool> {
        self.stage_tool(node, None).await
    }

    async fn stage_tool(&self, node: NodeId, account: Option<Value>) -> TestResult<TestTool> {
        let slug = format!("echo-{node}");
        let mut body = json!({
            "expected":{"kind":"absent"},
            "proposed_version":1,"pins":{"kind":"managed","node_ids":[node]},
            "candidate":{
                "example":{},
                "kind":"managed",
                "definition":{
                    "description":"Bridge fixture tool","input_schema":{"type":"object"},
                    "spec":{"kind":"command","program":"/bin/echo","cwd":"/work","args":[],
                        "io":"text","env":{},"target_selector":{"kind":"fixed","node_ids":[node]},
                        "runtime_ms":30_000,"max_output_bytes":8}
                }
            }
        });
        if let Some(pin) = &account {
            body["pins"]["account"] = pin.clone();
            body["candidate"]["account"] = pin.clone();
            let spec = &mut body["candidate"]["definition"]["spec"];
            spec["account_id"] = pin["account_id"].clone();
            spec["env"] = json!({"TOKEN":{"kind":"secret","key":"token"}});
        }
        let definition = serde_json::from_value(body["candidate"]["definition"].clone())?;
        let (status, response) = self
            .hub
            .request_admin(Method::PUT, &format!("/v1/tools/{slug}"), Some(body))
            .await?;
        assert_eq!(status, StatusCode::CREATED, "{response}");
        Ok(TestTool {
            node,
            slug,
            id: serde_json::from_value(response["tool_id"].clone())?,
            digest: serde_json::from_value(response["definition_digest"].clone())?,
            definition,
            account,
        })
    }

    fn key(&self) -> RequestKey {
        RequestKey {
            origin_history_id: *self.hub.state.storage.history_id(),
            caller_principal_id: self.hub.admin_id,
            request_id: RequestId::new(),
        }
    }

    async fn dispatch(&self, tool: &TestTool, epoch: u64) -> TestResult<Job> {
        let key = self.key();
        let (status, response) = self
            .hub
            .request_admin(Method::POST, &tool.path(), Some(tool.body(self, key)))
            .await?;
        assert_eq!(status, StatusCode::ACCEPTED, "{response}");
        assert_eq!(self.epoch(tool.node).await?, epoch);
        Ok(Job {
            id: serde_json::from_value(response["execution_id"].clone())?,
            key,
        })
    }

    async fn state(&self, job: Job) -> TestResult<Execution> {
        Ok(self.hub.state.storage.read_snapshot(move |conn| {
            conn.query_row(
                "SELECT state, revision, summary_json, result_status, sealed_result_blob,
                    (SELECT count(*) FROM events WHERE aggregate_id=?1 AND kind='execution.finished'),
                    (SELECT count(*) FROM events WHERE aggregate_id=?1 AND kind='execution.late_receipt')
                 FROM executions WHERE execution_id=?1",
                [job.id.to_string()],
                |row| Ok(Execution {
                    state: row.get(0)?, revision: row.get(1)?, summary: crate::storage::json(row, 2)?,
                    result_status: row.get(3)?, blob: row.get(4)?, finished: row.get(5)?, late: row.get(6)?,
                }),
            ).map_err(StorageError::from)
        }).await?)
    }

    async fn epoch(&self, node: NodeId) -> TestResult<u64> {
        Ok(self
            .hub
            .state
            .storage
            .read_snapshot(move |conn| {
                conn.query_row(
                    "SELECT session_epoch FROM nodes WHERE node_id=?1",
                    [node.to_string()],
                    |row| row.get(0),
                )
                .map_err(StorageError::from)
            })
            .await?)
    }

    async fn ready(&self, id: NodeId, epoch: u64) -> TestResult {
        tokio::time::timeout(Duration::from_secs(2), async {
            while self.live.ready_node(id).map(|node| node.epoch) != Some(epoch) {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        Ok(())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
        self.live.shared.force_close();
    }
}

async fn send(socket: &mut Socket, epoch: u64, message: BridgeMessage) -> TestResult {
    let bytes = encode_bridge_frame(&BridgeEnvelope { epoch, message })?;
    socket
        .send(Message::text(std::str::from_utf8(&bytes)?.to_owned()))
        .await?;
    Ok(())
}

async fn receive(socket: &mut Socket) -> TestResult<Message> {
    Ok(tokio::time::timeout(Duration::from_secs(3), socket.next())
        .await?
        .ok_or("socket closed without a frame")??)
}

async fn data(socket: &mut Socket) -> TestResult<BridgeEnvelope> {
    let msg = receive(socket).await?;
    assert!(msg.is_text() || msg.is_binary(), "expected data");
    Ok(decode_bridge_frame(&msg.into_data(), BridgeReceiver::Node)?)
}

async fn hello(socket: &mut Socket) -> TestResult<HelloAckPayload> {
    let frame = data(socket).await?;
    match frame.message {
        BridgeMessage::HelloAck(hello) if hello.session_epoch == frame.epoch && frame.epoch > 0 => {
            Ok(hello)
        }
        _ => Err("expected HelloAck".into()),
    }
}

async fn roster(socket: &mut Socket, epoch: u64, active: Vec<ExecutionId>) -> TestResult {
    roster_with_cap(socket, epoch, active, 4, 0).await
}

async fn roster_with_cap(
    socket: &mut Socket,
    epoch: u64,
    active: Vec<ExecutionId>,
    cap: u32,
    pending_receipt_count: u32,
) -> TestResult {
    send(
        socket,
        epoch,
        BridgeMessage::RosterSync(RosterSyncPayload {
            platform_os: PlatformOs::Linux,
            platform_arch: "x86_64".into(),
            allowed_cwd_roots: vec!["/work".into()],
            max_concurrent_executions: cap,
            active_execution_ids: active,
            pending_receipt_count,
        }),
    )
    .await
}

async fn close_code(socket: &mut Socket) -> TestResult<u16> {
    match receive(socket).await? {
        Message::Close(Some(close)) => Ok(close.code.into()),
        _ => Err("expected a WebSocket Close frame".into()),
    }
}

async fn complete(socket: &mut Socket, epoch: u64) -> TestResult {
    send(
        socket,
        epoch,
        BridgeMessage::SyncComplete(SyncCompletePayload {}),
    )
    .await
}

struct TestTool {
    node: NodeId,
    id: ToolId,
    slug: String,
    definition: ToolDefinition,
    digest: String,
    account: Option<Value>,
}

impl TestTool {
    fn path(&self) -> String {
        format!("/v1/tools/{}/test", self.slug)
    }

    fn body(&self, fixture: &Fixture, key: RequestKey) -> Value {
        let mut body = json!({
            "hub_id": fixture.hub.state.storage.hub_id(),
            "history_id": key.origin_history_id,
            "caller_principal_id": key.caller_principal_id,
            "request_id": key.request_id,
            "node_id": self.node,
            "tool_id": self.id,
            "tool_version": 1,
            "definition_digest": self.digest,
            "arguments": {},
        });
        if let Some(pin) = &self.account {
            body["account"] = pin.clone();
        }
        body
    }

    fn frame(&self, epoch: u64, job: Job) -> TestResult<ExecuteFrame> {
        let request = self.definition.resolve_managed(
            job.id,
            job.key,
            &Default::default(),
            None,
            30_000,
            &Default::default(),
        )?;
        Ok(ExecuteFrame::new(self.node, epoch, request)?)
    }
}

#[derive(Clone, Copy)]
struct Job {
    id: ExecutionId,
    key: RequestKey,
}

#[derive(Debug, PartialEq)]
struct Execution {
    state: String,
    revision: u64,
    summary: Value,
    result_status: String,
    blob: Option<Vec<u8>>,
    finished: u64,
    late: u64,
}

impl Job {
    fn result(self) -> ExecuteResPayload {
        ExecuteResPayload {
            execution_id: self.id,
            request_key: self.key,
            state: TerminalExecutionState::Succeeded,
            effect_may_have_occurred: true,
            exit_code: Some(0),
            http_status: None,
            error_code: None,
            error_message: None,
            stdout_b64: Some("YWJjZA==".into()),
            stderr_b64: None,
            truncated: false,
            stdout_truncated: false,
            stderr_truncated: false,
            body_truncation_reason: None,
            loss_reason: None,
            finished_at_ms: 10_001,
        }
    }

    fn terminal(self) -> BridgeMessage {
        BridgeMessage::ExecuteRes(self.result())
    }

    async fn dispatched(self, socket: &mut Socket, epoch: u64) -> TestResult {
        let frame = data(socket).await?;
        assert_eq!(frame.epoch, epoch);
        assert!(matches!(frame.message, BridgeMessage::ExecuteReq(request)
            if request.execution_id == self.id && request.request_key == self.key));
        Ok(())
    }

    async fn acknowledged(self, socket: &mut Socket, epoch: u64) -> TestResult {
        let ack = data(socket).await?;
        assert_eq!(ack.epoch, epoch);
        assert!(
            matches!(ack.message, BridgeMessage::ReceiptAck(ack) if ack.execution_ids == [self.id])
        );
        Ok(())
    }
}

#[tokio::test]
async fn sync_complete_fences_old_work_and_replays_cancel_before_admission() -> TestResult {
    let fixture = Fixture::start().await?;
    let (node, token) = fixture.enrollment("bridge").await?;
    let tool = fixture.tool(node).await?;
    let (mut old, old_epoch) = fixture.ready_socket(node, &token).await?;
    let active = fixture.dispatch(&tool, old_epoch).await?;
    let lost = fixture.dispatch(&tool, old_epoch).await?;
    for job in [active, lost] {
        job.dispatched(&mut old, old_epoch).await?;
    }
    let storage = &fixture.hub.state.storage;
    assert!(storage.subscribe_waiter(lost.id).await?.is_some());

    let mut current = fixture.connect(&token).await?;
    let epoch = hello(&mut current).await?.session_epoch;
    assert_eq!(epoch, old_epoch + 1);
    assert_eq!(close_code(&mut old).await?, BRIDGE_CLOSE_SUPERSEDED);
    fixture
        .live
        .close_session(node, old_epoch, BridgeCloseReason::Superseded);
    assert_eq!(fixture.live.live_status(node), NodeLiveStatus::Syncing);
    assert_eq!(
        fixture.live.try_send_execute(tool.frame(epoch, active)?),
        Err(NodeSendError::Closed)
    );
    assert!(storage.cancel_execution(active.id).await?);
    roster(&mut current, epoch, vec![active.id]).await?;
    complete(&mut current, epoch).await?;
    fixture.ready(node, epoch).await?;
    let foreign = Job {
        key: RequestKey {
            origin_history_id: HistoryId::new(),
            ..active.key
        },
        ..active
    };
    assert_eq!(
        fixture.live.try_send_execute(tool.frame(epoch, foreign)?),
        Err(NodeSendError::Closed)
    );
    let new = fixture.dispatch(&tool, epoch).await?;
    let cancellation = data(&mut current).await?;
    assert!(
        matches!(cancellation.message, BridgeMessage::CancelReq(cancel) if cancel.execution_id == active.id)
    );
    new.dispatched(&mut current, epoch).await?;
    let resumed = fixture.state(active).await?;
    assert_eq!(resumed.state, "running");
    assert_eq!(resumed.revision, 3);
    let unknown = fixture.state(lost).await?;
    assert_eq!(unknown.state, "unknown");
    assert_eq!(unknown.revision, 2);
    assert_eq!(unknown.summary["error_code"], "node_execution_lost");
    assert!(storage.subscribe_waiter(lost.id).await?.is_none());
    send(&mut current, old_epoch, new.terminal()).await?;
    assert_eq!(close_code(&mut current).await?, BRIDGE_CLOSE_EPOCH_MISMATCH);
    assert_eq!(fixture.state(new).await?.state, "accepted");
    Ok(())
}

#[tokio::test]
async fn valid_upgrade_rechecks_credentials_history_and_mode_in_the_writer() -> TestResult {
    let fixture = Fixture::start().await?;
    for (name, statement, close) in [
        (
            "revoke",
            "UPDATE nodes SET revoked_at_ms=10001 WHERE node_id=?1",
            BRIDGE_CLOSE_NODE_REVOKED,
        ),
        (
            "rotate",
            "UPDATE nodes SET credential_hmac=printf('%064d', 0) WHERE node_id=?1",
            BRIDGE_CLOSE_NODE_REVOKED,
        ),
        (
            "manager",
            "UPDATE principals SET disabled_at_ms=10001
             WHERE principal_id=(SELECT managed_by_principal_id FROM nodes WHERE node_id=?1)",
            BRIDGE_CLOSE_NODE_REVOKED,
        ),
        (
            "history",
            "UPDATE nodes SET history_id='hist_00000000000070008000000000000000' WHERE node_id=?1",
            BRIDGE_CLOSE_HISTORY_CHANGED,
        ),
        (
            "overflow",
            "UPDATE nodes SET session_epoch=9223372036854775807 WHERE node_id=?1",
            CLOSE_OVERLOAD,
        ),
        (
            "mode",
            "UPDATE hub_meta SET mode='recovery' WHERE id=1 AND ?1 IS NOT NULL",
            BRIDGE_CLOSE_HISTORY_CHANGED,
        ),
    ] {
        let (node, token) = fixture.enrollment(name).await?;
        if name == "manager" {
            let manager = PrincipalId::new_service();
            fixture.hub.write(move |conn| {
                conn.execute(
                    "INSERT INTO principals(principal_id,name,kind,is_orchestrator,created_at_ms,updated_at_ms)
                     VALUES(?1,'orchestrator','service',1,1,1)",
                    [manager.to_string()],
                )?;
                conn.execute(
                    "UPDATE nodes SET managed_by_principal_id=?1 WHERE node_id=?2",
                    params![manager.to_string(), node.to_string()],
                )?;
                Ok(())
            }).await?;
        }
        let (release, writer) = pause_writer(&fixture.hub.state.storage).await?;
        let mut socket = fixture.connect(&token).await?;
        // RO authentication produced a 101 while the writer was held. Commit an
        // invalidation on the priority lane before the handshake work can run.
        let invalidate = fixture.hub.state.storage.execute_priority(
            PriorityKind::RevokeNode,
            move |tx| -> Result<_, WriteTxError<Infallible>> {
                tx.conn().execute(statement, params![node.to_string()])?;
                Ok(())
            },
        );
        tokio::pin!(invalidate);
        assert!(poll!(&mut invalidate).is_pending());
        release.send(()).map_err(|_| "writer stopped")?;
        writer.await?;
        invalidate.await?;
        assert_eq!(close_code(&mut socket).await?, close);
        assert_eq!(fixture.live.live_status(node), NodeLiveStatus::Offline);
        let connected: (u64, Option<i64>) = fixture
            .hub
            .state
            .storage
            .read_snapshot(move |conn| {
                conn.query_row(
                    "SELECT session_epoch,last_connected_at_ms FROM nodes WHERE node_id=?1",
                    [node.to_string()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .map_err(StorageError::from)
            })
            .await?;
        assert_eq!(
            connected,
            (
                if name == "overflow" {
                    i64::MAX as u64
                } else {
                    0
                },
                None
            )
        );
    }
    Ok(())
}

fn session_queue() -> (
    SessionIo,
    mpsc::Receiver<Outgoing>,
    watch::Receiver<Option<u16>>,
) {
    let (sender, receiver) = mpsc::channel(2);
    let (close, watch) = watch::channel(None);
    let io = SessionIo {
        outgoing: sender,
        close,
        data_budget: Arc::new(Semaphore::new(8)),
        data_slots: Arc::new(Semaphore::new(1)),
    };
    (io, receiver, watch)
}

#[tokio::test]
async fn execute_reserves_capacity_for_cancels_and_full_cancel_tears_down_ready() -> TestResult {
    let fixture = Fixture::start().await?;
    let node = NodeId::new();
    let (io, mut receiver, watch) = session_queue();
    fixture.live.shared.registry().nodes.insert(
        node,
        Session {
            epoch: 1,
            enqueued: 0,
            socket: io.clone(),
            ready: Some(ReadyNode {
                epoch: 1,
                max_concurrent_executions: 1,
            }),
        },
    );
    let frame = || efferian_protocol::ZeroizingBytes::zeroed(4096);
    {
        let mut registry = fixture.live.shared.registry();
        let session = registry.nodes.get_mut(&node).unwrap();
        session.enqueue_execute(frame()).unwrap();
        assert_eq!(session.enqueue_execute(frame()), Err(NodeSendError::Full));
        assert_eq!(session.enqueued, 1);
    }
    assert_eq!(io.data_budget.available_permits(), 4);
    let cancel = CancelReqPayload {
        execution_id: ExecutionId::new(),
    };
    fixture
        .live
        .try_send_cancel(node, 1, cancel.clone())
        .unwrap();
    assert_eq!(
        fixture.live.try_send_cancel(node, 0, cancel.clone()),
        Err(NodeSendError::Closed)
    );
    assert_eq!(*watch.borrow(), None);
    assert_eq!(
        fixture.live.try_send_cancel(node, 1, cancel),
        Err(NodeSendError::Full)
    );
    assert_eq!(*watch.borrow(), Some(CLOSE_OVERLOAD));
    assert_eq!(fixture.live.ready_node(node), None);
    drop(receiver.try_recv()?);
    assert_eq!(io.data_budget.available_permits(), 8);
    Ok(())
}

#[test]
fn reconnect_quota_recovers_without_evicting_another_active_node() {
    let mut registry = Registry::default();
    let now = Instant::now();
    let primary = NodeId::new();
    assert!((0..4).all(|_| registry.reconnect(primary, now)));
    assert!(!registry.reconnect(primary, now));
    for _ in 1..BUCKET_CAPACITY {
        assert!(registry.reconnect(NodeId::new(), now));
    }
    assert!(!registry.reconnect(NodeId::new(), now));
    assert!(registry.reconnect(NodeId::new(), now + RATE_COST));
    assert!(registry.reconnect(primary, now + RATE_COST));
    assert!(!registry.reconnect(primary, now + RATE_COST));
}

#[tokio::test]
async fn blocked_result_worker_keeps_pong_live_and_bounds_heavy_frames() -> TestResult {
    use efferian_protocol::ExecuteAckPayload;

    let fixture = Fixture::start().await?;
    let (node, token) = fixture.enrollment("backpressure").await?;
    let (mut socket, epoch) = fixture.ready_socket(node, &token).await?;

    let (release, writer) = pause_writer(&fixture.hub.state.storage).await?;
    for _ in 0..4 {
        send(
            &mut socket,
            epoch,
            BridgeMessage::ExecuteAck(ExecuteAckPayload {
                execution_id: ExecutionId::new(),
                started_at_ms: 10_000,
            }),
        )
        .await?;
    }
    for _ in 0..4 {
        send(
            &mut socket,
            epoch,
            Job {
                id: ExecutionId::new(),
                key: fixture.key(),
            }
            .terminal(),
        )
        .await?;
    }
    let challenge = bytes::Bytes::from_static(b"writer-stalled");
    socket.send(Message::Ping(challenge.clone())).await?;
    assert_eq!(receive(&mut socket).await?, Message::Pong(challenge));
    send(
        &mut socket,
        epoch,
        Job {
            id: ExecutionId::new(),
            key: fixture.key(),
        }
        .terminal(),
    )
    .await?;
    let closed = close_code(&mut socket).await?;
    release.send(()).map_err(|_| "writer stopped")?;
    writer.await?;
    assert_eq!(closed, CLOSE_OVERLOAD);
    Ok(())
}

#[tokio::test]
async fn peer_close_before_registration_preserves_the_live_epoch() -> TestResult {
    use tokio_tungstenite::tungstenite::protocol::{CloseFrame, frame::coding::CloseCode};

    let fixture = Fixture::start().await?;
    let (node, token) = fixture.enrollment("disconnect-before-register").await?;
    let (mut healthy, epoch) = fixture.ready_socket(node, &token).await?;

    let (release, writer) = pause_writer(&fixture.hub.state.storage).await?;
    let mut peer = fixture.connect(&token).await?;
    let close = Message::Close(Some(CloseFrame {
        code: CloseCode::Normal,
        reason: "peer closed".into(),
    }));
    peer.send(close.clone()).await?;
    let echoed = receive(&mut peer).await?;
    release.send(()).map_err(|_| "writer stopped")?;
    writer.await?;
    assert_eq!(echoed, close);
    fixture.hub.state.storage.work_barrier().await?;
    assert_eq!(
        fixture.live.ready_node(node).map(|ready| ready.epoch),
        Some(epoch)
    );
    let connects: i64 = fixture
        .hub
        .state
        .storage
        .read_snapshot(move |conn| {
            conn.query_row(
                "SELECT count(*) FROM events WHERE kind='node.connected' AND node_id=?1",
                [node.to_string()],
                |row| row.get(0),
            )
            .map_err(StorageError::from)
        })
        .await?;
    assert_eq!(connects, 1);
    healthy.send(close.clone()).await?;
    assert_eq!(receive(&mut healthy).await?, close);
    Ok(())
}

#[tokio::test]
async fn cancellation_backlog_from_larger_hub_cap_replays_before_ready() -> TestResult {
    let mut fixture = Fixture::with_cap(80).await?;
    let (node, token) = fixture.enrollment("smaller-cap").await?;
    let tool = fixture.tool(node).await?;
    let mut previous = fixture.connect(&token).await?;
    let epoch = hello(&mut previous).await?.session_epoch;
    roster_with_cap(&mut previous, epoch, vec![], 80, 0).await?;
    complete(&mut previous, epoch).await?;
    fixture.ready(node, epoch).await?;
    let mut active = Vec::new();
    for _ in 0..70 {
        let job = fixture.dispatch(&tool, epoch).await?;
        job.dispatched(&mut previous, epoch).await?;
        active.push(job.id);
    }
    fixture.restart_bridge(1).await?;
    for id in &active {
        assert!(fixture.hub.state.storage.cancel_execution(*id).await?);
    }
    let mut current = fixture.connect(&token).await?;
    let next_epoch = hello(&mut current).await?.session_epoch;
    assert_eq!(next_epoch, epoch + 1);
    roster_with_cap(&mut current, next_epoch, active.clone(), 80, 0).await?;
    complete(&mut current, next_epoch).await?;
    fixture.ready(node, next_epoch).await?;
    let mut expected: std::collections::HashSet<_> = active.into_iter().collect();
    for _ in 0..70 {
        let frame = data(&mut current).await?;
        assert_eq!(frame.epoch, next_epoch);
        let BridgeMessage::CancelReq(cancel) = frame.message else {
            return Err("expected a replayed cancellation".into());
        };
        assert!(expected.remove(&cancel.execution_id));
    }
    assert!(expected.is_empty());
    Ok(())
}

#[tokio::test]
async fn http_upgrade_authentication_and_reconnect_limits_use_separate_admission() -> TestResult {
    let fixture = Fixture::start().await?;
    let (node, token) = fixture.enrollment("limited").await?;
    let (_, other) = fixture.enrollment("independent").await?;
    let permits = Arc::clone(&fixture.live.shared.handshakes)
        .acquire_many_owned(128)
        .await?;
    let unauthenticated =
        tokio::time::timeout(Duration::from_secs(1), fixture.upgrade("invalid")).await??;
    assert!(matches!(unauthenticated, Err(StatusCode::UNAUTHORIZED)));
    assert!(fixture.live.shared.registry().reconnect.is_empty());
    assert_eq!(fixture.epoch(node).await?, 0);
    let before = Instant::now();
    assert!(matches!(
        fixture.upgrade(&token).await?,
        Err(StatusCode::SERVICE_UNAVAILABLE)
    ));
    assert!(before.elapsed() >= HANDSHAKE_TIMEOUT);
    drop(permits);

    // Send the burst concurrently so time spent elsewhere in the suite
    // cannot replenish this Node's bucket between attempts.
    let burst = futures_util::future::join_all((0..5).map(|_| fixture.upgrade(&token))).await;
    let mut upgraded = 0;
    let mut limited = 0;
    for attempt in burst {
        match attempt? {
            Ok(_) => upgraded += 1,
            Err(StatusCode::TOO_MANY_REQUESTS) => limited += 1,
            Err(_) => return Err("unexpected reconnect response".into()),
        }
    }
    assert_eq!((upgraded, limited), (4, 1));
    let mut healthy = fixture.connect(&other).await?;
    assert!(hello(&mut healthy).await?.session_epoch > 0);
    Ok(())
}

#[tokio::test]
async fn hub_shutdown_drains_an_accepted_receipt_without_a_disconnect_event() -> TestResult {
    let fixture = Fixture::start().await?;
    let (node, token) = fixture.enrollment("shutdown-live").await?;
    let tool = fixture.tool(node).await?;
    let (mut socket, epoch) = fixture.ready_socket(node, &token).await?;
    let job = fixture.dispatch(&tool, epoch).await?;
    job.dispatched(&mut socket, epoch).await?;
    let (release, writer) = pause_writer(&fixture.hub.state.storage).await?;
    send(&mut socket, epoch, job.terminal()).await?;
    wait_for_queue(&fixture.hub.state.storage, 1).await?;

    fixture.live.begin_shutdown();
    assert!(fixture.live.ready_node(node).is_none());
    release.send(()).map_err(|_| "writer stopped")?;
    let closing = fixture.live.shutdown_graceful(true);
    let drain = async {
        job.acknowledged(&mut socket, epoch).await?;
        close_code(&mut socket).await
    };
    let ((), code) = tokio::join!(closing, drain);
    writer.await?;
    assert_eq!(code?, CLOSE_AWAY);
    assert_eq!(fixture.state(job).await?.state, "succeeded");
    assert!(fixture.live.shared.registry().sockets.is_empty());
    assert_eq!(fixture.live.live_status(node), NodeLiveStatus::Offline);
    fixture.hub.state.storage.work_barrier().await?;
    let disconnects: i64 = fixture
        .hub
        .state
        .storage
        .read_snapshot(move |conn| {
            conn.query_row(
                "SELECT count(*) FROM events WHERE kind='node.disconnected' AND node_id=?1",
                [node.to_string()],
                |row| row.get(0),
            )
            .map_err(StorageError::from)
        })
        .await?;
    assert_eq!(disconnects, 0);
    Ok(())
}

#[tokio::test]
async fn receipt_overload_closes_the_socket_without_acknowledging_uncommitted_work() -> TestResult {
    let fixture = Fixture::start().await?;
    let (node, token) = fixture.enrollment("receipt-overload").await?;
    let tool = fixture.tool(node).await?;
    let (mut socket, epoch) = fixture.ready_socket(node, &token).await?;
    let job = fixture.dispatch(&tool, epoch).await?;
    job.dispatched(&mut socket, epoch).await?;

    let (release, writer) = pause_writer(&fixture.hub.state.storage).await?;
    let storage = &fixture.hub.state.storage;
    let mut queued = Vec::new();
    for _ in 0..256 {
        let mut work = Box::pin(storage.execute_work(0, |_| Ok::<_, WriteTxError<Infallible>>(())));
        assert!(poll!(work.as_mut()).is_pending());
        queued.push(work);
    }
    let mut receipt = job.result();
    receipt.stdout_b64 = None;
    send(&mut socket, epoch, BridgeMessage::ExecuteRes(receipt)).await?;
    let code = close_code(&mut socket).await?;
    release.send(()).map_err(|_| "writer stopped")?;
    writer.await?;
    assert_eq!(code, CLOSE_OVERLOAD);
    assert_eq!(fixture.state(job).await?.state, "accepted");
    drop(queued);
    Ok(())
}

#[tokio::test]
async fn contract_and_pins_are_checked_before_handshake_admission() -> TestResult {
    let fixture = Fixture::start().await?;
    let (node, token) = fixture.enrollment("pinned").await?;
    let storage = &fixture.hub.state.storage;
    let hub = Some(*storage.hub_id());
    let history = Some(*storage.history_id());
    let permits = Arc::clone(&fixture.live.shared.handshakes)
        .acquire_many_owned(128)
        .await?;
    for (contract, hub, history, expected) in [
        (None, hub, history, StatusCode::UPGRADE_REQUIRED),
        (Some(1), hub, history, StatusCode::UPGRADE_REQUIRED),
        (Some(2), None, history, StatusCode::BAD_REQUEST),
        (Some(2), hub, None, StatusCode::BAD_REQUEST),
        (Some(2), Some(HubId::new()), history, StatusCode::CONFLICT),
        (Some(2), hub, Some(HistoryId::new()), StatusCode::CONFLICT),
    ] {
        let response = tokio::time::timeout(
            Duration::from_secs(2),
            fixture.upgrade_with(&token, contract, hub, history),
        )
        .await??;
        assert!(matches!(response, Err(status) if status == expected));
    }
    assert!(fixture.live.shared.registry().reconnect.is_empty());
    assert_eq!(fixture.epoch(node).await?, 0);
    drop(permits);
    let (_socket, epoch) = fixture.ready_socket(node, &token).await?;
    assert_eq!(epoch, 1);
    Ok(())
}

#[tokio::test]
async fn incompatible_frames_close_before_and_after_roster() -> TestResult {
    let fixture = Fixture::start().await?;
    for (name, ready) in [("before-roster", false), ("after-roster", true)] {
        let (node, token) = fixture.enrollment(name).await?;
        for (version, offset, expected) in [
            (1, 0, BRIDGE_CLOSE_INCOMPATIBLE_PROTOCOL),
            (3, 0, BRIDGE_CLOSE_INCOMPATIBLE_PROTOCOL),
            (2, 1, BRIDGE_CLOSE_EPOCH_MISMATCH),
            (2, 0, 1002),
        ] {
            let mut socket = fixture.connect(&token).await?;
            let epoch = hello(&mut socket).await?.session_epoch;
            if ready {
                roster(&mut socket, epoch, vec![]).await?;
                complete(&mut socket, epoch).await?;
                fixture.ready(node, epoch).await?;
            }
            let frame = if version == 3 {
                json!({"v":3,"epoch":epoch,"kind":"future","options":{},"payload":{}})
            } else {
                // SyncComplete is invalid both before RosterSync and as a duplicate.
                json!({"v":version,"epoch":epoch+offset,"kind":"sync_complete","payload":{}})
            };
            socket.send(Message::text(frame.to_string())).await?;
            assert_eq!(close_code(&mut socket).await?, expected);
            assert_eq!(fixture.epoch(node).await?, epoch);
        }
    }
    Ok(())
}

#[tokio::test]
async fn bridge_register_respects_hard_storage_pressure_and_preserves_revocation() -> TestResult {
    let config: Config = toml::from_str("max_page_count = 132")?;
    let mut hub = TestHub::start("live-bridge-pressure", config, 10_000).await?;
    let (live, url, server) = Fixture::bind(&mut hub, 64).await?;
    let fixture = Fixture {
        hub,
        live,
        url,
        server,
    };
    let (node, token) = fixture.enrollment("flapper").await?;
    // Push SQLite to >= 85% hard storage pressure.
    fixture
        .hub
        .write(|conn| {
            for id in 0..132u32 {
                let count: u32 = conn.pragma_query_value(None, "page_count", |r| r.get(0))?;
                let free: u32 = conn.pragma_query_value(None, "freelist_count", |r| r.get(0))?;
                if (count - free) * 100 >= 85 * 132 {
                    break;
                }
                conn.execute(
                    "INSERT INTO upstreams(upstream_id, slug, url, registration_mode, discovered_tools_json, created_at_ms, updated_at_ms)
                     VALUES (?1, ?1, 'https://example.test', 'explicit', hex(zeroblob(2048)), 0, 0)",
                    [id],
                )?;
            }
            Ok(())
        })
        .await?;
    let before = fixture.hub.state.storage.status_snapshot().await?;
    assert!((85..100).contains(&before.used_percent));

    // Connecting under hard pressure closes with 1013 without bumping epoch or events.
    let mut socket = fixture.connect(&token).await?;
    assert_eq!(close_code(&mut socket).await?, CLOSE_OVERLOAD);
    assert_eq!(fixture.epoch(node).await?, 0);
    assert_eq!(fixture.hub.state.storage.status_snapshot().await?, before);

    // Revoking the node still succeeds using the emergency reserve.
    let (status, _) = fixture
        .hub
        .request_admin(Method::POST, &format!("/v1/nodes/{node}/revoke"), None)
        .await?;
    assert_eq!(status, StatusCode::NO_CONTENT);
    Ok(())
}

#[tokio::test]
async fn active_node_can_reconnect_under_admission_reserve_while_idle_node_is_rejected()
-> TestResult {
    let mut config: Config = toml::from_str("max_page_count = 160")?;
    config.max_node_concurrent_executions = 64;
    let mut hub = TestHub::start(
        "live-bridge-active-reconnect",
        config,
        RequestId::new().timestamp_ms(),
    )
    .await?;
    let (live, url, server) = Fixture::bind(&mut hub, 64).await?;
    let fixture = Fixture {
        hub,
        live,
        url,
        server,
    };
    let (active_node, active_token) = fixture.enrollment("active").await?;
    let (idle_node, idle_token) = fixture.enrollment("idle").await?;
    let tool = fixture.tool(active_node).await?;

    // Connect active_node with capacity 32 and dispatch 24 active executions so
    // actual usage stays below 85% while used + active >= 85%.
    let mut socket = fixture.connect(&active_token).await?;
    let epoch = hello(&mut socket).await?.session_epoch;
    roster_with_cap(&mut socket, epoch, vec![], 32, 0).await?;
    complete(&mut socket, epoch).await?;
    fixture.ready(active_node, epoch).await?;
    let mut jobs = Vec::new();
    for _ in 0..24 {
        let job = fixture.dispatch(&tool, epoch).await?;
        job.dispatched(&mut socket, epoch).await?;
        jobs.push(job);
    }
    assert!(!jobs.is_empty());
    // Push actual page usage so that used + active >= 85% while actual < 85%
    // and used + active/2 < 90% (matching post-ExecuteAck/NodeDisconnected growth).
    let active_count = jobs.len() as u32;
    fixture
        .hub
        .write(move |conn| {
            for id in 0..160u32 {
                let count: u32 = conn.pragma_query_value(None, "page_count", |r| r.get(0))?;
                let free: u32 = conn.pragma_query_value(None, "freelist_count", |r| r.get(0))?;
                let used = count - free;
                if (used + active_count) * 100 >= 85 * 160 {
                    break;
                }
                conn.execute(
                    "INSERT INTO upstreams(upstream_id, slug, url, registration_mode, discovered_tools_json, created_at_ms, updated_at_ms)
                     VALUES (?1, ?1, 'https://example.test', 'explicit', hex(zeroblob(2048)), 0, 0)",
                    [id],
                )?;
            }
            Ok(())
        })
        .await?;
    let status = fixture.hub.state.storage.status_snapshot().await?;
    assert!(status.used_percent < 85, "status={status:?}");

    // Drop the active node's socket and wait until Hub marks it offline.
    drop(socket);
    tokio::time::timeout(Duration::from_secs(5), async {
        while fixture.live.live_status(active_node) != NodeLiveStatus::Offline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;

    // Idle node without active work is rejected with 1013 because used + active >= 85%.
    let mut idle_socket = fixture.connect(&idle_token).await?;
    assert_eq!(close_code(&mut idle_socket).await?, CLOSE_OVERLOAD);
    assert_eq!(fixture.epoch(idle_node).await?, 0);

    // Active node owning in-flight executions CAN reconnect and settle them.
    let (_reconnected, new_epoch) = fixture.ready_socket(active_node, &active_token).await?;
    assert_eq!(new_epoch, epoch + 1);
    Ok(())
}

#[tokio::test]
async fn aborted_registration_records_disconnect_after_commit() -> TestResult {
    let fixture = Fixture::start().await?;
    let storage = &fixture.hub.state.storage;
    let (node, token) = fixture.enrollment("abort-reg").await?;
    let (mut s1, e1) = fixture.ready_socket(node, &token).await?;
    assert_eq!(e1, 1);

    let read_disconnect_state = |expected_events: i64| {
        let storage = storage.clone();
        let live = fixture.live.clone();
        async move {
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let offline = live.live_status(node) == NodeLiveStatus::Offline;
                    let (connected_at, disconnected_at, disconnect_events): (
                        Option<i64>,
                        Option<i64>,
                        i64,
                    ) = storage
                        .read_snapshot(move |conn| {
                            let (conn_ts, disc_ts): (Option<i64>, Option<i64>) = conn.query_row(
                                "SELECT last_connected_at_ms, last_disconnected_at_ms
                                 FROM nodes WHERE node_id = ?1",
                                [node.to_string()],
                                |r| Ok((r.get(0)?, r.get(1)?)),
                            )?;
                            let ev: i64 = conn.query_row(
                                "SELECT count(*) FROM events
                                 WHERE aggregate_id = ?1 AND kind = 'node.disconnected'",
                                [node.to_string()],
                                |r| r.get(0),
                            )?;
                            Ok::<_, StorageError>((conn_ts, disc_ts, ev))
                        })
                        .await?;
                    if offline
                        && disconnect_events == expected_events
                        && let (Some(c), Some(d)) = (connected_at, disconnected_at)
                        && d >= c
                    {
                        break Ok::<i64, Box<dyn std::error::Error + Send + Sync>>(d);
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await?
        }
    };

    // Window A: abort after SQLite commits `NodeConnected` (epoch 2), BEFORE
    // `s2`'s `tx.on_commit` runs. Exercises `tx.on_commit`'s aborted `else`
    // spawn of `disconnect()`.
    {
        let (release, writer) = pause_writer(storage).await?;
        let (ready, committed) = oneshot::channel();
        let (resume, wait) = oneshot::channel();
        let mut hook = std::pin::pin!(storage.execute_work(0, move |tx| {
            tx.on_commit(move || {
                let _ = ready.send(());
                let _ = wait.blocking_recv();
            });
            Ok::<_, WriteTxError<Infallible>>(())
        }));
        assert!(poll!(hook.as_mut()).is_pending());
        let mut s2 = fixture.connect(&token).await?;
        wait_for_queue(storage, 2).await?;
        release.send(()).map_err(|_| "writer stopped")?;
        writer.await?;
        tokio::time::timeout(Duration::from_secs(3), committed).await??;

        // `s2`'s SQLite commit has finished, but `s2`'s `on_commit` is blocked
        // behind `hook`. Sending a premature frame now aborts inside `select!`
        // (`registered_epoch == 0`), so no `HelloAck` is sent before `1002`.
        s2.send(Message::Text("{\"v\":2}".into())).await?;
        assert_eq!(close_code(&mut s2).await?, 1002);

        resume.send(()).map_err(|_| "hook skipped")?;
        hook.await?;
        assert_eq!(close_code(&mut s1).await?, BRIDGE_CLOSE_SUPERSEDED);
        assert_eq!(fixture.epoch(node).await?, 2);
        read_disconnect_state(1).await?;
    }

    // Window B: abort AFTER `s4`'s `tx.on_commit` registers epoch 4 and closes
    // `s3`, BEFORE `DbActor` sends `command.reply` to wake `register()`.
    // Exercises `HandshakeGuard::abort()` returning `Some(epoch)` directly.
    {
        fixture
            .hub
            .clock
            .set(crate::storage::StorageClock::wall_now_ms(&*fixture.hub.clock) + 1);
        let (mut s3, e3) = fixture.ready_socket(node, &token).await?;
        assert_eq!(e3, 3);
        let (release, writer) = pause_writer(storage).await?;
        let mut s4 = fixture.connect(&token).await?;
        wait_for_queue(storage, 1).await?;
        let (ready, committed) = oneshot::channel();
        let (resume, wait) = oneshot::channel();
        let mut hook = std::pin::pin!(storage.execute_work(0, move |tx| {
            tx.on_commit(move || {
                let _ = ready.send(());
                let _ = wait.blocking_recv();
            });
            Ok::<_, WriteTxError<Infallible>>(())
        }));
        assert!(poll!(hook.as_mut()).is_pending());
        release.send(()).map_err(|_| "writer stopped")?;
        writer.await?;
        tokio::time::timeout(Duration::from_secs(3), committed).await??;

        // `s4`'s `on_commit` has already superseded `s3` and stored
        // `registered_epoch = 4`, while `register()` is still pending behind
        // `hook`. Aborting `s4` now returns `Some(4)` from `HandshakeGuard::abort`,
        // unregisters immediately, sends `1002` with no `HelloAck`, and runs
        // `disconnect(4)` once the writer resumes.
        assert_eq!(close_code(&mut s3).await?, BRIDGE_CLOSE_SUPERSEDED);
        s4.send(Message::Text("{\"v\":2}".into())).await?;
        assert_eq!(close_code(&mut s4).await?, 1002);
        assert_eq!(fixture.live.live_status(node), NodeLiveStatus::Offline);

        resume.send(()).map_err(|_| "hook skipped")?;
        hook.await?;
        assert_eq!(fixture.epoch(node).await?, 4);
        read_disconnect_state(2).await?;
    }
    Ok(())
}
