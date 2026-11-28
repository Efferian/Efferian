#![allow(
    clippy::unwrap_used,
    reason = "fixtures require known frames and state"
)]

use std::{convert::Infallible, future::pending};

use efferian_protocol::{
    BRIDGE_CLOSE_EPOCH_MISMATCH, BRIDGE_CLOSE_NODE_REVOKED, BRIDGE_CLOSE_SUPERSEDED,
    BridgeReceiver, ExecuteResPayload, ExecutionId, HelloAckPayload, PlatformOs, RosterSyncPayload,
    SyncCompletePayload, TerminalExecutionState, decode_bridge_frame,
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
    test_support::{TestHub, TestResult},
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
        let mut hub = TestHub::start("live-bridge", config, 10_000).await?;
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
        let server = tokio::spawn(http_transport::serve(listener, router, 512, pending()));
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
                Some(json!({})),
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
        let mut request = self.url.as_str().into_client_request()?;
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

    async fn tool(&self, node: NodeId) -> TestResult {
        let (status, response) = self.hub.request_admin(Method::PUT, "/v1/tools/echo", Some(json!({
            "description":"Bridge fixture tool","input_schema":{"type":"object"},
            "spec":{"kind":"command","program":"/bin/echo","cwd":"/work","args":[],"env":{},
                "target_selector":{"kind":"fixed","node_ids":[node]},"runtime_ms":30_000,"max_output_bytes":4}
        }))).await?;
        assert_eq!(status, StatusCode::CREATED, "{response}");
        Ok(())
    }

    async fn invoke(&self, expected: StatusCode) -> TestResult<Value> {
        let (status, reply) = self
            .hub
            .request_admin(
                Method::POST,
                "/v1/tools/echo/test",
                Some(json!({
                    "wait_ms":0,
                })),
            )
            .await?;
        assert_eq!(status, expected, "{reply}");
        Ok(reply)
    }

    async fn state(&self, id: ExecutionId) -> TestResult<Value> {
        let (status, reply) = self
            .hub
            .request_admin(Method::GET, &format!("/v1/executions/{id}"), None)
            .await?;
        assert_eq!(status, StatusCode::OK, "{reply}");
        Ok(reply)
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
    match data(socket).await?.message {
        BridgeMessage::HelloAck(hello) => Ok(hello),
        _ => Err("expected HelloAck".into()),
    }
}

async fn roster(socket: &mut Socket, epoch: u64, active: Vec<ExecutionId>) -> TestResult {
    roster_with_cap(socket, epoch, active, 4).await
}

async fn roster_with_cap(
    socket: &mut Socket,
    epoch: u64,
    active: Vec<ExecutionId>,
    cap: u32,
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
            pending_receipt_count: 0,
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

fn terminal(id: ExecutionId) -> BridgeMessage {
    BridgeMessage::ExecuteRes(ExecuteResPayload {
        execution_id: id,
        state: TerminalExecutionState::Succeeded,
        effect_may_have_occurred: true,
        exit_code: Some(0),
        http_status: None,
        error_code: None,
        error_message: None,
        stdout_b64: Some("YWJjZGVmZ2g=".into()),
        stderr_b64: None,
        truncated: false,
        output_discarded_reason: None,
        finished_at_ms: 10_001,
    })
}

#[tokio::test]
async fn sync_complete_fences_old_work_and_replays_cancel_before_admission() -> TestResult {
    let fixture = Fixture::start().await?;
    let (node, token) = fixture.enrollment("bridge").await?;
    fixture.tool(node).await?;
    let mut old = fixture.connect(&token).await?;
    let old_epoch = hello(&mut old).await?.session_epoch;
    roster(&mut old, old_epoch, vec![]).await?;
    send(
        &mut old,
        old_epoch,
        BridgeMessage::SyncComplete(SyncCompletePayload {}),
    )
    .await?;
    fixture.ready(node, old_epoch).await?;

    let active: ExecutionId = serde_json::from_value(
        fixture.invoke(StatusCode::ACCEPTED).await?["execution_id"].clone(),
    )?;
    let lost: ExecutionId = serde_json::from_value(
        fixture.invoke(StatusCode::ACCEPTED).await?["execution_id"].clone(),
    )?;
    for id in [active, lost] {
        let request = data(&mut old).await?;
        assert!(
            matches!(request.message, BridgeMessage::ExecuteReq(request) if request.execution_id == id)
        );
    }
    assert!(
        fixture
            .hub
            .state
            .storage
            .subscribe_waiter(lost)
            .await?
            .is_some()
    );

    let mut current = fixture.connect(&token).await?;
    let epoch = hello(&mut current).await?.session_epoch;
    assert_eq!(epoch, old_epoch + 1);
    assert_eq!(close_code(&mut old).await?, BRIDGE_CLOSE_SUPERSEDED);
    fixture
        .live
        .close_session(node, old_epoch, BridgeCloseReason::Superseded);
    assert_eq!(fixture.live.live_status(node), NodeLiveStatus::Syncing);
    let reply = fixture.invoke(StatusCode::SERVICE_UNAVAILABLE).await?;
    assert_eq!(reply["code"], "node_offline");
    assert_eq!(reply["retryable"], true);
    let (status, _) = fixture
        .hub
        .request_admin(
            Method::POST,
            &format!("/v1/executions/{active}/cancel"),
            None,
        )
        .await?;
    assert_eq!(status, StatusCode::ACCEPTED);

    roster(&mut current, epoch, vec![active]).await?;
    send(
        &mut current,
        epoch,
        BridgeMessage::SyncComplete(SyncCompletePayload {}),
    )
    .await?;
    fixture.ready(node, epoch).await?;
    let new: ExecutionId = serde_json::from_value(
        fixture.invoke(StatusCode::ACCEPTED).await?["execution_id"].clone(),
    )?;
    let cancellation = data(&mut current).await?;
    assert!(
        matches!(cancellation.message, BridgeMessage::CancelReq(cancel) if cancel.execution_id == active)
    );
    let dispatch = data(&mut current).await?;
    assert_eq!(dispatch.epoch, epoch);
    assert!(matches!(dispatch.message, BridgeMessage::ExecuteReq(req) if req.execution_id == new));
    assert_eq!(fixture.state(active).await?["state"], "running");
    let lost_result = fixture.state(lost).await?;
    assert_eq!(lost_result["state"], "unknown");
    assert_eq!(lost_result["summary"]["error_code"], "node_execution_lost");
    assert!(
        fixture
            .hub
            .state
            .storage
            .subscribe_waiter(lost)
            .await?
            .is_none()
    );

    // A terminal execution accepts an oversized late receipt for its old
    // revision. The receipt leaves the stored result alone.
    for _ in 0..2 {
        send(&mut current, epoch, terminal(lost)).await?;
        let ack = data(&mut current).await?;
        assert!(
            matches!(ack.message, BridgeMessage::ReceiptAck(ack) if ack.execution_ids == [lost])
        );
    }
    assert_eq!(fixture.state(lost).await?, lost_result);
    let occurrences: i64 = fixture.hub.state.storage.read_snapshot(move |conn| {
        conn.query_row("SELECT count(*) FROM events WHERE kind='execution.late_receipt' AND aggregate_id=?1",
            [lost.to_string()], |row| row.get(0)).map_err(StorageError::from)
    }).await?;
    assert_eq!(occurrences, 1);

    send(&mut current, old_epoch, terminal(new)).await?;
    assert_eq!(close_code(&mut current).await?, BRIDGE_CLOSE_EPOCH_MISMATCH);
    assert_eq!(fixture.state(new).await?["state"], "accepted");
    Ok(())
}

#[tokio::test]
async fn valid_upgrade_rechecks_revocation_and_rotated_verifier_in_the_writer() -> TestResult {
    let fixture = Fixture::start().await?;
    for (name, statement) in [
        (
            "revoke",
            "UPDATE nodes SET revoked_at_ms=10_001 WHERE node_id=?1",
        ),
        (
            "rotate",
            "UPDATE nodes SET credential_hmac=printf('%064d', 0) WHERE node_id=?1",
        ),
    ] {
        let (node, token) = fixture.enrollment(name).await?;
        let storage = fixture.hub.state.storage.clone();
        let (entered, started) = oneshot::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let writer = tokio::spawn(async move {
            storage
                .execute_work(0, move |_| -> Result<_, WriteTxError<Infallible>> {
                    let _ = entered.send(());
                    let _ = blocked.recv_timeout(Duration::from_secs(5));
                    Ok(())
                })
                .await
        });
        started.await?;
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
        release.send(())?;
        writer.await??;
        invalidate.await?;
        assert_eq!(close_code(&mut socket).await?, BRIDGE_CLOSE_NODE_REVOKED);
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
        assert_eq!(connected, (0, None));
    }
    Ok(())
}

#[tokio::test]
async fn execute_reserves_capacity_for_cancels_and_full_cancel_tears_down_ready() -> TestResult {
    let fixture = Fixture::start().await?;
    let node = NodeId::new();
    let (sender, mut receiver) = mpsc::channel(2);
    let (close, watch) = watch::channel(None);
    let io = SessionIo {
        outgoing: sender,
        close,
        data_budget: Arc::new(Semaphore::new(8)),
        data_slots: Arc::new(Semaphore::new(1)),
    };
    fixture.live.shared.registry().nodes.insert(
        node,
        Session {
            epoch: 1,
            socket: io.clone(),
            ready: Some(ReadyNode {
                epoch: 1,
                max_concurrent_executions: 1,
            }),
        },
    );
    let frame = || Zeroizing::new(vec![0; 4096]);
    io.enqueue_execute(frame()).unwrap();
    assert_eq!(io.enqueue_execute(frame()), Err(NodeSendError::Full));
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
    let mut socket = fixture.connect(&token).await?;
    let epoch = hello(&mut socket).await?.session_epoch;
    roster(&mut socket, epoch, vec![]).await?;
    send(
        &mut socket,
        epoch,
        BridgeMessage::SyncComplete(SyncCompletePayload {}),
    )
    .await?;
    fixture.ready(node, epoch).await?;

    let storage = fixture.hub.state.storage.clone();
    let (entered, started) = oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    let writer = tokio::spawn(async move {
        storage
            .execute_work(0, move |_| -> Result<_, WriteTxError<Infallible>> {
                let _ = entered.send(());
                let _ = blocked.recv_timeout(Duration::from_secs(4));
                Ok(())
            })
            .await
    });
    started.await?;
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
        send(&mut socket, epoch, terminal(ExecutionId::new())).await?;
    }
    let challenge = bytes::Bytes::from_static(b"writer-stalled");
    socket.send(Message::Ping(challenge.clone())).await?;
    assert_eq!(receive(&mut socket).await?, Message::Pong(challenge));
    send(&mut socket, epoch, terminal(ExecutionId::new())).await?;
    let closed = close_code(&mut socket).await?;
    release.send(())?;
    writer.await??;
    assert_eq!(closed, CLOSE_OVERLOAD);
    Ok(())
}

#[tokio::test]
async fn peer_close_before_registration_preserves_the_live_epoch() -> TestResult {
    use tokio_tungstenite::tungstenite::protocol::{CloseFrame, frame::coding::CloseCode};

    let fixture = Fixture::start().await?;
    let (node, token) = fixture.enrollment("disconnect-before-register").await?;
    let mut healthy = fixture.connect(&token).await?;
    let epoch = hello(&mut healthy).await?.session_epoch;
    roster(&mut healthy, epoch, vec![]).await?;
    send(
        &mut healthy,
        epoch,
        BridgeMessage::SyncComplete(SyncCompletePayload {}),
    )
    .await?;
    fixture.ready(node, epoch).await?;

    let storage = fixture.hub.state.storage.clone();
    let (entered, started) = oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    let writer = tokio::spawn(async move {
        storage
            .execute_work(0, move |_| -> Result<_, WriteTxError<Infallible>> {
                let _ = entered.send(());
                let _ = blocked.recv_timeout(Duration::from_secs(4));
                Ok(())
            })
            .await
    });
    started.await?;
    let mut peer = fixture.connect(&token).await?;
    let close = Message::Close(Some(CloseFrame {
        code: CloseCode::Normal,
        reason: "peer closed".into(),
    }));
    peer.send(close.clone()).await?;
    let echoed = receive(&mut peer).await?;
    release.send(())?;
    writer.await??;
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
    fixture.tool(node).await?;
    let mut previous = fixture.connect(&token).await?;
    let epoch = hello(&mut previous).await?.session_epoch;
    roster_with_cap(&mut previous, epoch, vec![], 80).await?;
    send(
        &mut previous,
        epoch,
        BridgeMessage::SyncComplete(SyncCompletePayload {}),
    )
    .await?;
    fixture.ready(node, epoch).await?;
    let mut active = Vec::new();
    for _ in 0..70 {
        let id: ExecutionId = serde_json::from_value(
            fixture.invoke(StatusCode::ACCEPTED).await?["execution_id"].clone(),
        )?;
        active.push(id);
        assert!(
            matches!(data(&mut previous).await?.message, BridgeMessage::ExecuteReq(request) if request.execution_id == id)
        );
    }
    fixture.restart_bridge(1).await?;
    for id in &active {
        let (status, _) = fixture
            .hub
            .request_admin(Method::POST, &format!("/v1/executions/{id}/cancel"), None)
            .await?;
        assert_eq!(status, StatusCode::ACCEPTED);
    }

    let mut current = fixture.connect(&token).await?;
    let next_epoch = hello(&mut current).await?.session_epoch;
    assert_eq!(next_epoch, epoch + 1);
    roster_with_cap(&mut current, next_epoch, active.clone(), 80).await?;
    send(
        &mut current,
        next_epoch,
        BridgeMessage::SyncComplete(SyncCompletePayload {}),
    )
    .await?;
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
    let epoch: u64 = fixture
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
        .await?;
    assert_eq!(epoch, 0);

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
async fn hub_shutdown_closes_live_socket_without_a_disconnect_event() -> TestResult {
    let fixture = Fixture::start().await?;
    let (node, token) = fixture.enrollment("shutdown-live").await?;
    let mut socket = fixture.connect(&token).await?;
    let epoch = hello(&mut socket).await?.session_epoch;
    roster(&mut socket, epoch, vec![]).await?;
    send(
        &mut socket,
        epoch,
        BridgeMessage::SyncComplete(SyncCompletePayload {}),
    )
    .await?;
    fixture.ready(node, epoch).await?;

    fixture.live.begin_shutdown();
    let closing = fixture.live.shutdown_graceful(true);
    let ((), code) = tokio::join!(closing, close_code(&mut socket));
    assert_eq!(code?, CLOSE_AWAY);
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
    fixture.tool(node).await?;
    let mut socket = fixture.connect(&token).await?;
    let epoch = hello(&mut socket).await?.session_epoch;
    roster(&mut socket, epoch, vec![]).await?;
    send(
        &mut socket,
        epoch,
        BridgeMessage::SyncComplete(SyncCompletePayload {}),
    )
    .await?;
    fixture.ready(node, epoch).await?;
    let id: ExecutionId = serde_json::from_value(
        fixture.invoke(StatusCode::ACCEPTED).await?["execution_id"].clone(),
    )?;
    assert!(
        matches!(data(&mut socket).await?.message, BridgeMessage::ExecuteReq(req) if req.execution_id == id)
    );

    let storage = fixture.hub.state.storage.clone();
    let (entered, started) = oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    let writer = tokio::spawn(async move {
        storage
            .execute_work(0, move |_| -> Result<_, WriteTxError<Infallible>> {
                let _ = entered.send(());
                let _ = blocked.recv_timeout(Duration::from_secs(4));
                Ok(())
            })
            .await
    });
    started.await?;
    let storage = &fixture.hub.state.storage;
    let mut queued = Vec::new();
    for _ in 0..256 {
        let mut work = Box::pin(storage.execute_work(0, |_| Ok::<_, WriteTxError<Infallible>>(())));
        assert!(poll!(work.as_mut()).is_pending());
        queued.push(work);
    }
    let BridgeMessage::ExecuteRes(mut receipt) = terminal(id) else {
        return Err("expected receipt fixture".into());
    };
    receipt.stdout_b64 = None;
    send(&mut socket, epoch, BridgeMessage::ExecuteRes(receipt)).await?;
    let code = close_code(&mut socket).await?;
    release.send(())?;
    writer.await??;
    assert_eq!(code, CLOSE_OVERLOAD);
    assert_eq!(fixture.state(id).await?["state"], "accepted");
    drop(queued);
    Ok(())
}

#[tokio::test]
async fn receipt_for_a_settled_execution_survives_deletion_of_its_revision() -> TestResult {
    let fixture = Fixture::start().await?;
    let (node, token) = fixture.enrollment("retired-revision").await?;
    fixture.tool(node).await?;
    let mut old = fixture.connect(&token).await?;
    let epoch = hello(&mut old).await?.session_epoch;
    roster(&mut old, epoch, vec![]).await?;
    send(
        &mut old,
        epoch,
        BridgeMessage::SyncComplete(SyncCompletePayload {}),
    )
    .await?;
    fixture.ready(node, epoch).await?;
    let id: ExecutionId = serde_json::from_value(
        fixture.invoke(StatusCode::ACCEPTED).await?["execution_id"].clone(),
    )?;
    assert!(
        matches!(data(&mut old).await?.message, BridgeMessage::ExecuteReq(req) if req.execution_id == id)
    );

    let mut current = fixture.connect(&token).await?;
    let next_epoch = hello(&mut current).await?.session_epoch;
    roster(&mut current, next_epoch, vec![]).await?;
    send(
        &mut current,
        next_epoch,
        BridgeMessage::SyncComplete(SyncCompletePayload {}),
    )
    .await?;
    fixture.ready(node, next_epoch).await?;
    let settled = fixture.state(id).await?;
    assert_eq!(settled["state"], "unknown");
    let (status, _) = fixture
        .hub
        .request_admin(Method::DELETE, "/v1/tools/echo", None)
        .await?;
    assert_eq!(status, StatusCode::NO_CONTENT);

    send(&mut current, next_epoch, terminal(id)).await?;
    let ack = data(&mut current).await?;
    assert!(matches!(ack.message, BridgeMessage::ReceiptAck(ack) if ack.execution_ids == [id]));
    assert_eq!(fixture.state(id).await?, settled);
    Ok(())
}
