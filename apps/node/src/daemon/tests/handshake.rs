use efferian_platform::PrivateFs;
use efferian_protocol::{BRIDGE_CLOSE_SUPERSEDED, OutputLossReason};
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
        storage::insert_running(&conn, running.id, running.key, now_ms())?;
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
        json!({
            "v": 2, "kind": "hello_ack", "epoch": 1,
            "payload": {
                "hub_id": self.identity.hub_id,
                "history_id": self.identity.history_id,
                "node_id": self.identity.node_id,
                "session_epoch": 1
            }
        })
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
        let settings = self.temp.settings()?;
        let (outcome, peer) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(serve(settings), response)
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

pub(super) async fn assert_close(socket: &mut Peer, expected: u16) -> TestResult {
    let next = socket.next().await.ok_or("no close reply")??;
    assert!(matches!(next, Message::Close(Some(frame)) if u16::from(frame.code) == expected));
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
    let node = tokio::spawn(serve(fixture.temp.settings()?));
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
    let settings = fixture.temp.settings()?;
    let (result, socket) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(serve(settings), enter(&fixture.peer, &fixture.identity))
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
async fn queue_overflow_without_a_terminal_frame_allows_reconnect() -> TestResult {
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
        for _ in 0..=link::capacity(4) {
            acknowledge(&mut socket, ExecutionId::new()).await?;
        }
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
        assert!(matches!(next?, Some((_, 2))));
        drop(socket?);
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    };
    tokio::time::timeout(Duration::from_secs(3), check).await??;
    fixture.store.close().await?;
    Ok(())
}

#[tokio::test]
async fn node_rejects_execute_req_with_wrong_origin_history() -> TestResult {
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
    let task = tokio::spawn(async move {
        let mut socket = enter(&peer, &identity).await?;
        ready(&mut socket).await?;
        send(&mut socket, BridgeMessage::ExecuteReq(wrong)).await?;
        assert_close(&mut socket, BRIDGE_CLOSE_HISTORY_CHANGED).await
    });
    let (control, _) = watch::channel(Stop::Running);
    let status = tokio::time::timeout(
        Duration::from_secs(3),
        Runtime::new(&store, executor, 4).run_hub(&hub, control),
    )
    .await?;
    task.await??;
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
