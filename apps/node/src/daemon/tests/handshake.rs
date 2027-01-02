use efferian_platform::PrivateFs;
use efferian_protocol::{BRIDGE_CLOSE_EPOCH_MISMATCH, BRIDGE_CLOSE_SUPERSEDED, OutputLossReason};
use serde_json::{Value, json};

use super::*;

struct Restart {
    temp: Temp,
    identity: Identity,
    peer: TcpListener,
    running: ExecutionIdentity,
    expired: ExecutionIdentity,
}

impl Restart {
    async fn prepare() -> TestResult<Self> {
        let Fixture {
            temp,
            state,
            identity,
            peer,
            store,
            hub,
            executor,
        } = Fixture::start().await?;
        store.close().await?;
        drop((executor, hub));
        PrivateFs::write_private_file_atomic(
            state.path(),
            "node.token",
            format!("eff_{}.{}", identity.node_id, "a".repeat(64)).as_bytes(),
        )?;
        let (conn, _) = storage::open_existing(&state, storage::DEFAULT_MAX_PAGE_COUNT)?;
        let running = ExecutionIdentity {
            id: ExecutionId::new(),
            key: fixture_key(identity.history_id),
        };
        let expired = ExecutionIdentity {
            id: ExecutionId::new(),
            key: fixture_key(identity.history_id),
        };
        storage::insert_running(&conn, running.id, running.key, now_ms(), RUNTIME_MS)?;
        let mut failure = Completed::failure(expired, error_codes::NODE_BUSY, false).metadata;
        failure.finished_at_ms = now_ms() - storage::UNACKED_TTL_MS - 1;
        storage::reject(&conn, &failure)?;
        // NO_CKPT_ON_CLOSE leaves the terminal and running records in the WAL.
        drop(conn);
        assert!(fs::metadata(state.path().join("node.sqlite3-wal"))?.len() > 0);
        Ok(Self {
            temp,
            identity,
            peer,
            running,
            expired,
        })
    }

    fn image(&self) -> TestResult<(Vec<u8>, Vec<u8>)> {
        let root = self.temp.0.join("state");
        Ok((
            fs::read(root.join("node.sqlite3"))?,
            fs::read(root.join("node.sqlite3-wal"))?,
        ))
    }

    fn hello(&self) -> Value {
        hello_ack(&self.identity, 1)
    }

    async fn rejected(&self, frame: Message, close: Option<u16>) -> TestResult {
        let response = async {
            let mut socket = upgrade(&self.peer, &self.identity).await?;
            socket.send(frame).await?;
            if let Some(expected) = close {
                assert_close(&mut socket, expected).await?;
            }
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
        };
        let args = self.temp.serve_args()?;
        let (outcome, peer) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(serve(args, None), response)
        })
        .await?;
        peer?;
        assert!(
            matches!(outcome, Err(Error::Fatal(_) | Error::Revoked)),
            "{outcome:?}"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(5), self.peer.accept())
                .await
                .is_err()
        );
        Ok(())
    }
}

fn hello_ack(identity: &Identity, epoch: u64) -> Value {
    json!({
        "v": 2, "kind": "hello_ack", "epoch": epoch,
        "payload": {
            "hub_id": identity.hub_id,
            "history_id": identity.history_id,
            "node_id": identity.node_id,
            "session_epoch": epoch
        }
    })
}

pub(super) async fn assert_close(socket: &mut Peer, expected: u16) -> TestResult {
    let Message::Close(Some(frame)) = socket.next().await.ok_or("no close reply")?? else {
        return Err("expected a WebSocket close code".into());
    };
    assert_eq!(u16::from(frame.code), expected);
    Ok(())
}

#[tokio::test]
async fn fatal_without_retry_preserves_database_and_wal_before_hello() -> TestResult {
    let fixture = Restart::prepare().await?;
    let image = fixture.image()?;
    for code in [
        BRIDGE_CLOSE_NODE_REVOKED,
        BRIDGE_CLOSE_HISTORY_CHANGED,
        BRIDGE_CLOSE_INCOMPATIBLE_PROTOCOL,
    ] {
        fixture.rejected(close(code), None).await?;
        assert_eq!(fixture.image()?, image);
    }
    let incompatible = Some(BRIDGE_CLOSE_INCOMPATIBLE_PROTOCOL);
    let mut missing = fixture.hello();
    missing["payload"]
        .as_object_mut()
        .ok_or("bad fixture")?
        .remove("history_id");
    let mut v1 = fixture.hello();
    v1["v"] = json!(1);
    let mut zero = fixture.hello();
    zero["epoch"] = json!(0);
    zero["payload"]["session_epoch"] = json!(0);
    let cancellation = json!({
        "v":2,"epoch":1,"kind":"cancel_req","payload":{"execution_id":fixture.running.id}
    });
    for invalid in [
        missing.to_string(),
        v1.to_string(),
        zero.to_string(),
        cancellation.to_string(),
        "{".to_owned(),
    ] {
        fixture
            .rejected(Message::text(invalid), incompatible)
            .await?;
        assert_eq!(fixture.image()?, image);
    }
    for (field, value, code) in [
        ("hub_id", json!(HubId::new()), incompatible),
        ("node_id", json!(NodeId::new()), incompatible),
        ("session_epoch", json!(2), incompatible),
        (
            "history_id",
            json!(HistoryId::new()),
            Some(BRIDGE_CLOSE_HISTORY_CHANGED),
        ),
    ] {
        let mut invalid = fixture.hello();
        invalid["payload"][field] = value;
        fixture
            .rejected(Message::text(invalid.to_string()), code)
            .await?;
        assert_eq!(fixture.image()?, image);
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_confirmed_session_gates_writer_and_recovery_runs_once() -> TestResult {
    let fixture = Restart::prepare().await?;
    let observer = rusqlite::Connection::open(fixture.temp.0.join("state/node.sqlite3"))?;
    observer.execute_batch("BEGIN IMMEDIATE")?;
    let node = tokio::spawn(serve(fixture.temp.serve_args()?, None));
    let check = async {
        let mut first = enter(&fixture.peer, &fixture.identity).await?;
        // Hold the writer across the first handshake. A spawned worker is not
        // proof of completed recovery and must never release the roster.
        assert!(
            tokio::time::timeout(Duration::from_millis(100), first.next())
                .await
                .is_err()
        );
        first.send(close(BRIDGE_CLOSE_SUPERSEDED)).await?;
        drop(first);
        observer.execute_batch("ROLLBACK")?;
        let mut second = enter(&fixture.peer, &fixture.identity).await?;
        assert!(
            matches!(pull(&mut second).await?, BridgeMessage::RosterSync(roster)
            if roster.active_execution_ids.is_empty() && roster.pending_receipt_count == 1)
        );
        let BridgeMessage::ExecuteRes(receipt) = pull(&mut second).await? else {
            return Err("missing recovered receipt".into());
        };
        assert_eq!(receipt.execution_id, fixture.running.id);
        assert_eq!(receipt.request_key, fixture.running.key);
        assert_eq!(receipt.state, TerminalExecutionState::Unknown);
        assert_eq!(
            receipt.error_code.as_deref(),
            Some(error_codes::NODE_RESTARTED)
        );
        assert_eq!(receipt.loss_reason, Some(OutputLossReason::NodeRestarted));
        assert!(receipt.effect_may_have_occurred && receipt.truncated);
        assert!(receipt.stdout_b64.is_none() && receipt.stderr_b64.is_none());
        assert_eq!(
            storage::lookup(&observer, fixture.expired.id, fixture.expired.key, now_ms())?,
            Lookup::Missing
        );
        acknowledge(&mut second, receipt.execution_id).await?;
        assert!(matches!(
            pull(&mut second).await?,
            BridgeMessage::SyncComplete(_)
        ));

        // An ordinary reconnect must preserve active work and its reservation.
        let marker = fixture.temp.0.join("work/active");
        let req = request(
            fixture.identity.history_id,
            &fixture.temp.0.join("work/cwd"),
            &marker,
            "touch {path}; exec /bin/sleep 15",
        )?;
        let id = req.execution_id;
        started(&mut second, req, &marker).await?;
        second.send(close(BRIDGE_CLOSE_SUPERSEDED)).await?;
        drop(second);
        let mut third = enter(&fixture.peer, &fixture.identity).await?;
        assert!(
            matches!(pull(&mut third).await?, BridgeMessage::RosterSync(roster)
            if roster.active_execution_ids == [id] && roster.pending_receipt_count == 0)
        );
        assert!(matches!(
            pull(&mut third).await?,
            BridgeMessage::SyncComplete(_)
        ));
        let active: String = observer.query_row(
            "SELECT state FROM execution_receipts WHERE execution_id=?1",
            [id.to_string()],
            |row| row.get(0),
        )?;
        assert_eq!(active, "running");
        revoke(&mut third).await
    };
    tokio::time::timeout(Duration::from_secs(8), check).await??;
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(3), node).await??,
        Err(Error::Revoked)
    ));
    Ok(())
}

#[tokio::test]
async fn malformed_recovered_receipt_stops_after_one_connection() -> TestResult {
    let fixture = Restart::prepare().await?;
    let observer = rusqlite::Connection::open(fixture.temp.0.join("state/node.sqlite3"))?;
    assert_eq!(
        observer.execute(
            "UPDATE execution_receipts SET request_id='invalid' WHERE execution_id=?1",
            [fixture.running.id.to_string()],
        )?,
        1
    );
    let args = fixture.temp.serve_args()?;
    let (result, socket) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(serve(args, None), enter(&fixture.peer, &fixture.identity))
    })
    .await?;
    drop(socket?);
    assert!(matches!(
        result,
        Err(Error::Fatal("invalid stored receipt metadata"))
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(5), fixture.peer.accept())
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn queue_overflow_allows_reconnect_unless_a_fatal_frame_follows() -> TestResult {
    async fn overflow(socket: &mut Peer, epoch: u64) -> TestResult {
        for _ in 0..=link::capacity(4) {
            send_at(
                socket,
                epoch,
                BridgeMessage::ReceiptAck(ReceiptAckPayload {
                    execution_ids: vec![ExecutionId::new()],
                }),
            )
            .await?;
        }
        Ok(())
    }

    let fixture = Fixture::start().await?;
    let (control, _) = watch::channel(Stop::Running);
    let mut connections = Connector::new(&fixture.hub, 4);
    let check = async {
        let (first, socket) = tokio::join!(
            connections.next(&control),
            enter(&fixture.peer, &fixture.identity)
        );
        let (mut link, epoch) = first?.ok_or("no first session")?;
        let mut socket = socket?;
        overflow(&mut socket, epoch).await?;
        Link::ended(&mut link.end_signal()).await;
        assert_eq!(link.inbound.len(), link::capacity(4));
        assert!(ack_execute(&link, epoch, ExecutionId::new(), now_ms()).is_err());
        assert!(link.finish_if_closed().await.is_none());
        assert!(*control.borrow() == Stop::Running);
        drop((link, socket));
        let (next, socket) = tokio::join!(
            connections.next(&control),
            enter_at(&fixture.peer, &fixture.identity, 2)
        );
        let (mut link, epoch) = next?.ok_or("no second session")?;
        assert_eq!(epoch, 2);
        let mut socket = socket?;
        overflow(&mut socket, epoch).await?;
        let mut frame = hello_ack(&fixture.identity, epoch);
        frame["payload"]["history_id"] = json!(HistoryId::new());
        socket.send(Message::text(frame.to_string())).await?;
        assert_close(&mut socket, BRIDGE_CLOSE_HISTORY_CHANGED).await?;
        assert_eq!(link.inbound.len(), link::capacity(4));
        assert!(matches!(
            link.finish_if_closed().await,
            Some(Error::Fatal(_))
        ));
        assert!(*control.borrow() == Stop::Revoked);
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    };
    tokio::time::timeout(Duration::from_secs(3), check).await??;
    fixture.store.close().await?;
    Ok(())
}

#[tokio::test]
async fn repeated_hello_checks_identity_before_epoch_after_sync() -> TestResult {
    for (field, value, epoch, code) in [
        (
            "history_id",
            json!(HistoryId::new()),
            1,
            BRIDGE_CLOSE_HISTORY_CHANGED,
        ),
        (
            "history_id",
            json!(HistoryId::new()),
            2,
            BRIDGE_CLOSE_HISTORY_CHANGED,
        ),
        (
            "hub_id",
            json!(HubId::new()),
            1,
            BRIDGE_CLOSE_INCOMPATIBLE_PROTOCOL,
        ),
        (
            "node_id",
            json!(NodeId::new()),
            1,
            BRIDGE_CLOSE_INCOMPATIBLE_PROTOCOL,
        ),
        (
            "session_epoch",
            json!(2),
            1,
            BRIDGE_CLOSE_INCOMPATIBLE_PROTOCOL,
        ),
    ] {
        let fixture = Fixture::start().await?;
        let mut frame = hello_ack(&fixture.identity, epoch);
        frame["payload"][field] = value;
        reject_after_sync(fixture, frame, code).await?;
    }
    Ok(())
}

#[tokio::test]
async fn first_frame_ws_protocol_error_is_fatal() -> TestResult {
    use tokio_tungstenite::tungstenite::handshake::derive_accept_key;

    let fixture = Fixture::start().await?;
    let info_body = json!({
        "hub_id": fixture.identity.hub_id,
        "history_id": fixture.identity.history_id,
        "contract_version": 2,
        "version": "0.1.0",
    })
    .to_string();

    let server = async {
        // 1. Anonymous GET /v1/info
        let (mut s1, _) = fixture.peer.accept().await?;
        let mut buf = [0u8; 4096];
        let _ = s1.read(&mut buf).await?;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{info_body}",
            info_body.len()
        );
        s1.write_all(resp.as_bytes()).await?;
        drop(s1);

        // 2. WebSocket upgrade followed by a server-masked frame (RFC 6455 protocol violation).
        let (mut s2, _) = fixture.peer.accept().await?;
        let n = s2.read(&mut buf).await?;
        let req = String::from_utf8_lossy(&buf[..n]);
        let key = req
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| v.trim().to_owned())
            })
            .ok_or("missing websocket key")?;
        let accept = derive_accept_key(key.as_bytes());
        let upgrade = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        s2.write_all(upgrade.as_bytes()).await?;
        // FIN + Text opcode (0x81), MASK bit set + len 0 (0x80), 4-byte mask key.
        s2.write_all(&[0x81, 0x80, 0x11, 0x22, 0x33, 0x44]).await?;
        s2.flush().await?;
        // Ensure no second connect attempt is made.
        let extra = tokio::time::timeout(Duration::from_millis(200), fixture.peer.accept()).await;
        assert!(
            extra.is_err(),
            "node must not reconnect after first-frame WS protocol error"
        );
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    };
    let (control, _) = watch::channel(Stop::Running);
    let runtime = Runtime::new(&fixture.store, fixture.executor, 4);
    let (status, server_res) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(runtime.run_hub(&fixture.hub, control), server)
    })
    .await?;
    server_res?;
    assert!(matches!(status, Err(Error::Fatal(_))), "{status:?}");
    fixture.store.close().await?;
    Ok(())
}

#[tokio::test]
async fn future_frame_with_new_fields_is_fatal_after_sync() -> TestResult {
    let frame = json!({"v":3,"epoch":1,"kind":"future","options":{},"payload":{}});
    reject_after_sync(
        Fixture::start().await?,
        frame,
        BRIDGE_CLOSE_INCOMPATIBLE_PROTOCOL,
    )
    .await
}

async fn reject_after_sync(fixture: Fixture, frame: Value, code: u16) -> TestResult {
    let check = async {
        let mut socket = enter(&fixture.peer, &fixture.identity).await?;
        ready(&mut socket).await?;
        socket.send(Message::text(frame.to_string())).await?;
        assert_close(&mut socket, code).await
    };
    let (control, _) = watch::channel(Stop::Running);
    let runtime = Runtime::new(&fixture.store, fixture.executor, 4);
    let (status, peer) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(runtime.run_hub(&fixture.hub, control), check)
    })
    .await?;
    peer?;
    assert!(matches!(status, Err(Error::Fatal(_))), "{status:?}");
    fixture.store.close().await?;
    Ok(())
}

#[tokio::test]
async fn node_rejects_execute_req_with_wrong_origin_history() -> TestResult {
    reject_foreign_request(false).await?;
    reject_foreign_request(true).await
}

async fn reject_foreign_request(stale_epoch: bool) -> TestResult {
    let Fixture {
        temp,
        state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let marker = temp.0.join("work/forbidden");
    let wrong = request(
        HistoryId::new(),
        &temp.0.join("work/cwd"),
        &marker,
        "touch {path}",
    )?;
    let check = async {
        let mut socket = enter(&peer, &identity).await?;
        ready(&mut socket).await?;
        if stale_epoch {
            // Only the epoch differs. The Node must reconnect and synchronize.
            let mut local = wrong.clone();
            local.request_key.origin_history_id = identity.history_id;
            send_at(&mut socket, 2, BridgeMessage::ExecuteReq(local)).await?;
            assert_close(&mut socket, BRIDGE_CLOSE_EPOCH_MISMATCH).await?;
            socket = enter_at(&peer, &identity, 2).await?;
            assert!(matches!(
                pull_at(&mut socket, 2).await?,
                BridgeMessage::RosterSync(_)
            ));
            assert!(matches!(
                pull_at(&mut socket, 2).await?,
                BridgeMessage::SyncComplete(_)
            ));
        }
        send(&mut socket, BridgeMessage::ExecuteReq(wrong)).await?;
        assert_close(&mut socket, BRIDGE_CLOSE_HISTORY_CHANGED).await
    };
    let (control, _) = watch::channel(Stop::Running);
    let runtime = Runtime::new(&store, executor, 4);
    let (status, peer) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(runtime.run_hub(&hub, control), check)
    })
    .await?;
    peer?;
    assert!(matches!(status, Err(Error::Fatal(_))));
    assert!(!marker.exists());
    assert_eq!(
        store
            .call(|conn| Ok(conn.query_row(
                "SELECT count(*) FROM execution_receipts",
                [],
                |row| row.get::<_, u32>(0)
            )?))
            .await?,
        0
    );
    store.close().await?;
    drop((state, temp));
    Ok(())
}
