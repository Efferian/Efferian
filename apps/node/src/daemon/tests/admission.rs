use efferian_protocol::BRIDGE_CLOSE_SUPERSEDED;

use super::*;

async fn collisions(socket: &mut Peer, original: &ExecuteReqPayload) -> TestResult {
    let mut same_id = original.clone();
    same_id.request_key = fixture_key(original.request_key.origin_history_id);
    send(socket, BridgeMessage::ExecuteReq(same_id)).await?;
    let mut same_key = original.clone();
    same_key.execution_id = ExecutionId::new();
    send(socket, BridgeMessage::ExecuteReq(same_key)).await?;
    Ok(())
}

#[tokio::test]
async fn receipt_identity_on_active_pending_and_acknowledged_retries() -> TestResult {
    let Fixture {
        temp,
        state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let marker = temp.0.join("work/runs");
    let cwd = temp.0.join("work/cwd");
    let original = request(
        identity.history_id,
        &cwd,
        &marker,
        "printf x >> {path}; until [ -e {path}.done ]; do /bin/sleep 0.02; done",
    )?;
    let next = request(identity.history_id, &cwd, &marker, "true")?;
    let id = original.execution_id;
    let key = original.request_key;
    let runs = marker.clone();
    let task = tokio::spawn(async move {
        let mut socket = enter(&peer, &identity).await?;
        ready(&mut socket).await?;
        send(&mut socket, BridgeMessage::ExecuteReq(original.clone())).await?;
        let BridgeMessage::ExecuteAck(first) = pull(&mut socket).await? else {
            return Err("missing initial ExecuteAck".into());
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            while !runs.is_file() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;

        // Neither partial match grants an ACK. A complete active retry
        // returns the same start time and consumes no additional slot.
        collisions(&mut socket, &original).await?;
        send(&mut socket, BridgeMessage::ExecuteReq(original.clone())).await?;
        assert_eq!(pull(&mut socket).await?, BridgeMessage::ExecuteAck(first));
        fs::write(runs.with_extension("done"), b"")?;
        let BridgeMessage::ExecuteRes(result) = pull(&mut socket).await? else {
            return Err("missing terminal receipt".into());
        };
        assert_eq!(result.state, TerminalExecutionState::Succeeded);
        assert_eq!(result.request_key, key);

        // A complete pending retry resends its cached result, never the action.
        collisions(&mut socket, &original).await?;
        send(&mut socket, BridgeMessage::ExecuteReq(original.clone())).await?;
        assert_eq!(pull(&mut socket).await?, BridgeMessage::ExecuteRes(result));
        acknowledge(&mut socket, id).await?;

        // Once ACKed none of these requests can run or release a result.
        collisions(&mut socket, &original).await?;
        send(&mut socket, BridgeMessage::ExecuteReq(original)).await?;
        let next_id = next.execution_id;
        send(&mut socket, BridgeMessage::ExecuteReq(next)).await?;
        assert!(
            matches!(pull(&mut socket).await?, BridgeMessage::ExecuteAck(ack) if ack.execution_id == next_id)
        );
        assert!(
            matches!(pull(&mut socket).await?, BridgeMessage::ExecuteRes(done) if done.execution_id == next_id)
        );
        revoke(&mut socket).await
    });
    let (control, _) = watch::channel(Stop::Running);
    let status = tokio::time::timeout(
        Duration::from_secs(6),
        Runtime::new(&store, executor, 4).run_hub(&hub, control),
    )
    .await?;
    task.await??;
    assert!(matches!(status, Err(Error::Revoked)));
    assert_eq!(fs::read(marker)?, b"x");
    assert_eq!(
        store
            .call(move |conn| storage::lookup(conn, id, key, now_ms()))
            .await?,
        Lookup::Known
    );
    store.close().await?;
    drop((state, temp));
    Ok(())
}

#[tokio::test]
async fn busy_refusal_survives_reconnect_and_restart_exactly_once_per_roster() -> TestResult {
    let Fixture {
        temp,
        state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let marker = temp.0.join("work/active");
    let forbidden = temp.0.join("work/refused");
    let cwd = temp.0.join("work/cwd");
    let active = request(
        identity.history_id,
        &cwd,
        &marker,
        "touch {path}; exec /bin/sleep 15",
    )?;
    let refused = request(identity.history_id, &cwd, &forbidden, "touch {path}")?;
    let active_id = active.execution_id;
    let refused_id = refused.execution_id;
    let refused_key = refused.request_key;
    let exchange = async {
        let mut first = enter(&peer, &identity).await?;
        ready(&mut first).await?;
        started(&mut first, active, &marker).await?;
        send(&mut first, BridgeMessage::ExecuteReq(refused)).await?;
        let BridgeMessage::ExecuteRes(failure) = pull(&mut first).await? else {
            return Err("missing pre-start refusal".into());
        };
        assert_eq!(failure.request_key, refused_key);
        assert_eq!(failure.error_code.as_deref(), Some(error_codes::NODE_BUSY));
        assert!(!failure.effect_may_have_occurred);
        let row = store
            .call(move |conn| storage::lookup(conn, refused_id, refused_key, now_ms()))
            .await?;
        assert!(matches!(row, Lookup::Pending(ref receipt, _) if receipt == &failure));
        first.send(close(BRIDGE_CLOSE_SUPERSEDED)).await?;
        drop(first);

        // This refusal is in both RAM and SQLite. A foreign acknowledgement
        // cannot release its slot or allow SyncComplete.
        let mut second = enter(&peer, &identity).await?;
        assert!(
            matches!(pull(&mut second).await?, BridgeMessage::RosterSync(roster)
            if roster.active_execution_ids == [active_id] && roster.pending_receipt_count == 1)
        );
        assert_eq!(
            pull(&mut second).await?,
            BridgeMessage::ExecuteRes(failure.clone())
        );
        acknowledge(&mut second, active_id).await?;
        assert!(
            tokio::time::timeout(Duration::from_millis(50), second.next())
                .await
                .is_err()
        );
        revoke(&mut second).await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(failure)
    };
    let (control, _) = watch::channel(Stop::Running);
    let node = Runtime::new(&store, executor, 1).run_hub(&hub, control);
    let (status, receipt) = tokio::time::timeout(Duration::from_secs(6), async {
        tokio::join!(node, exchange)
    })
    .await?;
    let receipt = receipt?;
    assert!(matches!(status, Err(Error::Revoked)));
    store.close().await?;

    let (conn, _) = storage::open_existing(&state, storage::DEFAULT_MAX_PAGE_COUNT)?;
    let store = Store::start(conn).await?;
    let executor = Executor::new(temp.settings()?, state.path())?;
    let task = tokio::spawn(async move {
        let mut third = enter(&peer, &identity).await?;
        assert!(
            matches!(pull(&mut third).await?, BridgeMessage::RosterSync(roster)
            if roster.active_execution_ids.is_empty() && roster.pending_receipt_count == 2)
        );
        let mut recovered = false;
        let mut preserved = false;
        for _ in 0..2 {
            let BridgeMessage::ExecuteRes(result) = pull(&mut third).await? else {
                return Err("missing restart receipt".into());
            };
            if result.execution_id == active_id {
                assert_eq!(result.state, TerminalExecutionState::Unknown);
                assert!(result.effect_may_have_occurred);
                recovered = true;
            } else {
                assert_eq!(result, receipt);
                preserved = true;
            }
            acknowledge(&mut third, result.execution_id).await?;
        }
        assert!(recovered && preserved);
        assert!(matches!(
            pull(&mut third).await?,
            BridgeMessage::SyncComplete(_)
        ));
        revoke(&mut third).await
    });
    let (control, _) = watch::channel(Stop::Running);
    let outcome = tokio::time::timeout(
        Duration::from_secs(4),
        Runtime::new(&store, executor, 1).run_hub(&hub, control),
    )
    .await?;
    task.await??;
    assert!(matches!(outcome, Err(Error::Revoked)));
    assert_eq!(
        store
            .call(move |conn| storage::lookup(conn, refused_id, refused_key, now_ms()))
            .await?,
        Lookup::Known
    );
    assert!(!forbidden.exists());
    store.close().await?;
    drop((state, temp));
    Ok(())
}

#[tokio::test]
async fn stale_epoch_ack_cannot_settle_a_replayed_receipt() -> TestResult {
    let Fixture {
        temp,
        state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let request = request(
        identity.history_id,
        &temp.0.join("work/cwd"),
        &temp.0,
        "printf verified",
    )?;
    let id = request.execution_id;
    let key = request.request_key;
    let task = tokio::spawn(async move {
        let mut first = enter(&peer, &identity).await?;
        ready(&mut first).await?;
        send(&mut first, BridgeMessage::ExecuteReq(request)).await?;
        assert!(
            matches!(pull(&mut first).await?, BridgeMessage::ExecuteAck(ack) if ack.execution_id == id)
        );
        let result = pull(&mut first).await?;
        assert!(
            matches!(&result, BridgeMessage::ExecuteRes(done) if done.request_key == key && done.stdout_b64.is_some())
        );
        drop(first);

        let mut second = enter_at(&peer, &identity, 2).await?;
        assert!(
            matches!(pull_at(&mut second, 2).await?, BridgeMessage::RosterSync(roster) if roster.pending_receipt_count == 1)
        );
        assert_eq!(pull_at(&mut second, 2).await?, result);
        acknowledge(&mut second, id).await?; // ACK carries the old epoch 1.
        handshake::assert_close(&mut second, efferian_protocol::BRIDGE_CLOSE_EPOCH_MISMATCH)
            .await?;
        drop(second);

        let mut third = enter_at(&peer, &identity, 3).await?;
        assert!(
            matches!(pull_at(&mut third, 3).await?, BridgeMessage::RosterSync(roster) if roster.pending_receipt_count == 1)
        );
        assert_eq!(pull_at(&mut third, 3).await?, result);
        send_at(
            &mut third,
            3,
            BridgeMessage::ReceiptAck(ReceiptAckPayload {
                execution_ids: vec![id],
            }),
        )
        .await?;
        assert!(matches!(
            pull_at(&mut third, 3).await?,
            BridgeMessage::SyncComplete(_)
        ));
        revoke(&mut third).await
    });
    let (control, _) = watch::channel(Stop::Running);
    let status = tokio::time::timeout(
        Duration::from_secs(6),
        Runtime::new(&store, executor, 4).run_hub(&hub, control),
    )
    .await?;
    task.await??;
    assert!(matches!(status, Err(Error::Revoked)));
    assert_eq!(
        store
            .call(move |conn| storage::lookup(conn, id, key, now_ms()))
            .await?,
        Lookup::Known
    );
    store.close().await?;
    drop((state, temp));
    Ok(())
}

fn reservation_request(
    temp: &Temp,
    identity: &Identity,
) -> TestResult<(ExecuteReqPayload, PathBuf)> {
    let marker = temp.0.join("work/reservation");
    let request = request(
        identity.history_id,
        &temp.0.join("work/cwd"),
        &marker,
        "touch {path}",
    )?;
    Ok((request, marker))
}

async fn refusal(
    socket: &mut Peer,
    id: ExecutionId,
    key: RequestKey,
    code: &str,
) -> TestResult<ExecuteResPayload> {
    let BridgeMessage::ExecuteRes(receipt) = pull(socket).await? else {
        return Err("missing reservation refusal".into());
    };
    assert_eq!(receipt.execution_id, id);
    assert_eq!(receipt.request_key, key);
    assert_eq!(receipt.state, TerminalExecutionState::Failed);
    assert_eq!(receipt.error_code.as_deref(), Some(code));
    assert!(!receipt.effect_may_have_occurred);
    Ok(receipt)
}

async fn block_reservation(
    peer: &TcpListener,
    identity: &Identity,
    state: &LockedState,
    store: &Store,
    request: ExecuteReqPayload,
) -> TestResult<(Peer, rusqlite::Connection)> {
    let mut socket = enter(peer, identity).await?;
    ready(&mut socket).await?;
    let blocker = rusqlite::Connection::open(state.path().join("node.sqlite3"))?;
    blocker.execute_batch("BEGIN IMMEDIATE")?;
    send(&mut socket, BridgeMessage::ExecuteReq(request)).await?;
    // A read can still finish. Wait until the writer has actually queued
    // the reservation and is waiting to acquire the SQLite write lock.
    loop {
        let probe = tokio::time::timeout(Duration::from_millis(50), store.call(|_| Ok(()))).await;
        let Ok(outcome) = probe else { break };
        outcome?;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    Ok((socket, blocker))
}

#[tokio::test]
async fn superseded_while_reserving_persists_a_refusal_without_starting() -> TestResult {
    let Fixture {
        temp,
        state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let (request, marker) = reservation_request(&temp, &identity)?;
    let id = request.execution_id;
    let key = request.request_key;
    let check = async {
        let (mut first, blocker) =
            block_reservation(&peer, &identity, &state, &store, request).await?;
        first.send(close(BRIDGE_CLOSE_SUPERSEDED)).await?;
        handshake::assert_close(&mut first, BRIDGE_CLOSE_SUPERSEDED).await?;
        blocker.execute_batch("ROLLBACK")?;
        let mut second = enter(&peer, &identity).await?;
        assert!(
            matches!(pull(&mut second).await?, BridgeMessage::RosterSync(roster) if
            roster.pending_receipt_count == 1 && roster.active_execution_ids.is_empty())
        );
        refusal(&mut second, id, key, error_codes::NODE_WS_BACKPRESSURE).await?;
        acknowledge(&mut second, id).await?;
        assert!(matches!(
            pull(&mut second).await?,
            BridgeMessage::SyncComplete(_)
        ));
        revoke(&mut second).await
    };
    let (control, _) = watch::channel(Stop::Running);
    let node = Runtime::new(&store, executor, 1).run_hub(&hub, control);
    let (status, peer) =
        tokio::time::timeout(Duration::from_secs(8), async { tokio::join!(node, check) }).await?;
    peer?;
    assert!(matches!(status, Err(Error::Revoked)));
    assert!(!marker.exists());
    assert_eq!(
        store
            .call(move |conn| storage::lookup(conn, id, key, now_ms()))
            .await?,
        Lookup::Known
    );
    store.close().await?;
    drop((state, temp));
    Ok(())
}

async fn query_only(store: &Store, enabled: bool) -> Result<(), Error> {
    store
        .call(move |conn| {
            conn.pragma_update(None, "query_only", enabled)?;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn failed_cancellation_keeps_the_reservation_until_a_durable_ack() -> TestResult {
    let Fixture {
        temp,
        state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let (request, marker) = reservation_request(&temp, &identity)?;
    let id = request.execution_id;
    let key = request.request_key;
    let (control, _) = watch::channel(Stop::Running);
    let mut runtime = Runtime::new(&store, executor, 1);
    let session = async {
        let (mut link, epoch) = Connector::new(&hub, 1)
            .next(&control)
            .await?
            .ok_or(Error::Invalid("no handshake"))?;
        runtime
            .session(&mut link, &control, epoch, &mut Window::default())
            .await
    };
    let interrupt = async {
        let (mut first, blocker) =
            block_reservation(&peer, &identity, &state, &store, request).await?;
        first.send(close(BRIDGE_CLOSE_SUPERSEDED)).await?;
        handshake::assert_close(&mut first, BRIDGE_CLOSE_SUPERSEDED).await?;
        // Queue the write failure between the blocked INSERT and its cancellation.
        let deny = query_only(&store, true);
        tokio::pin!(deny);
        assert!(futures_util::poll!(&mut deny).is_pending());
        blocker.execute_batch("ROLLBACK")?;
        deny.await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    };
    let (status, interrupted) = tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(session, interrupt)
    })
    .await?;
    interrupted?;
    assert!(matches!(status, Err(Error::HubConnection)));
    let expires = store
        .call(move |conn| {
            Ok(conn.query_row(
                "SELECT expires_at_ms FROM execution_receipts
                 WHERE execution_id=?1 AND state='running' AND acked_by_hub=0",
                [id.to_string()],
                |row| row.get::<_, i64>(0),
            )?)
        })
        .await?;
    assert!(runtime.pending.expired(expires - 1).is_empty());
    assert_eq!(runtime.pending.expired(expires), [(id, true)]);

    let replay = async {
        let mut second = enter(&peer, &identity).await?;
        assert!(
            matches!(pull(&mut second).await?, BridgeMessage::RosterSync(roster)
            if roster.pending_receipt_count == 1 && roster.active_execution_ids.is_empty())
        );
        let failure = refusal(&mut second, id, key, error_codes::NODE_STORAGE_ERROR).await?;
        // The first ACK cannot commit. The same receipt must survive the disconnect.
        acknowledge(&mut second, id).await?;
        handshake::assert_close(&mut second, u16::from(CloseCode::Away)).await?;
        query_only(&store, false).await?;
        let mut third = enter(&peer, &identity).await?;
        assert!(
            matches!(pull(&mut third).await?, BridgeMessage::RosterSync(roster)
            if roster.pending_receipt_count == 1)
        );
        assert_eq!(pull(&mut third).await?, BridgeMessage::ExecuteRes(failure));
        acknowledge(&mut third, id).await?;
        assert!(matches!(
            pull(&mut third).await?,
            BridgeMessage::SyncComplete(_)
        ));
        revoke(&mut third).await
    };
    let (status, replayed) = tokio::time::timeout(Duration::from_secs(6), async {
        tokio::join!(runtime.run_hub(&hub, control), replay)
    })
    .await?;
    replayed?;
    assert!(matches!(status, Err(Error::Revoked)));
    assert!(!marker.exists());
    store.close().await?;

    let (conn, _) = storage::open_existing(&state, storage::DEFAULT_MAX_PAGE_COUNT)?;
    let restarted = Store::start(conn).await?;
    restarted
        .call(move |conn| {
            assert_eq!(storage::recovered_count(conn, now_ms())?, 0);
            assert_eq!(storage::lookup(conn, id, key, now_ms())?, Lookup::Known);
            assert!(conn.query_row(
                "SELECT state='failed' AND error_code=?2 AND effect_may_have_occurred=0
                        AND acked_by_hub=1 AND expires_at_ms<?3
                 FROM execution_receipts WHERE execution_id=?1",
                rusqlite::params![id.to_string(), error_codes::NODE_STORAGE_ERROR, expires],
                |row| row.get::<_, bool>(0),
            )?);
            Ok(())
        })
        .await?;
    restarted.close().await?;
    drop((state, temp));
    Ok(())
}

#[tokio::test]
async fn failed_insert_leaves_only_a_volatile_refusal() -> TestResult {
    let Fixture {
        temp,
        state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let (request, marker) = reservation_request(&temp, &identity)?;
    let id = request.execution_id;
    let key = request.request_key;
    let exchange = async {
        let mut socket = enter(&peer, &identity).await?;
        ready(&mut socket).await?;
        query_only(&store, true).await?;
        send(&mut socket, BridgeMessage::ExecuteReq(request.clone())).await?;
        refusal(&mut socket, id, key, error_codes::NODE_STORAGE_ERROR).await?;
        assert!(!marker.exists());
        assert_eq!(
            store
                .call(move |conn| storage::lookup(conn, id, key, now_ms()))
                .await?,
            Lookup::Missing
        );
        acknowledge(&mut socket, id).await?;
        query_only(&store, false).await?;
        started(&mut socket, request, &marker).await?;
        revoke(&mut socket).await
    };
    let (control, _) = watch::channel(Stop::Running);
    let node = Runtime::new(&store, executor, 1).run_hub(&hub, control);
    let (status, peer) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(node, exchange)
    })
    .await?;
    peer?;
    assert!(matches!(status, Err(Error::Revoked)));
    store.close().await?;
    drop((state, temp));
    Ok(())
}

#[tokio::test]
async fn shutdown_settles_an_insert_that_commits_after_the_wait_is_cancelled() -> TestResult {
    let Fixture {
        temp,
        state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let (request, marker) = reservation_request(&temp, &identity)?;
    let id = request.execution_id;
    let key = request.request_key;
    let (control, _) = watch::channel(Stop::Running);
    let node = Runtime::new(&store, executor, 1).run_hub(&hub, control.clone());
    let interrupt = async {
        let (mut socket, blocker) =
            block_reservation(&peer, &identity, &state, &store, request).await?;
        control.send_replace(Stop::Shutdown);
        handshake::assert_close(&mut socket, u16::from(CloseCode::Away)).await?;
        blocker.execute_batch("ROLLBACK")?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    };
    let (status, peer) = tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(node, interrupt)
    })
    .await?;
    peer?;
    status?;
    assert!(!marker.exists());
    let row = store
        .call(move |conn| storage::lookup(conn, id, key, now_ms()))
        .await?;
    assert!(matches!(row, Lookup::Pending(receipt, _) if
        receipt.state == TerminalExecutionState::Failed && !receipt.effect_may_have_occurred &&
        receipt.error_code.as_deref() == Some(error_codes::NODE_SHUTTING_DOWN)));
    store.close().await?;
    drop((state, temp));
    Ok(())
}

#[tokio::test]
async fn spawn_failure_persists_before_restart_without_becoming_unknown() -> TestResult {
    let Fixture {
        temp,
        state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let cwd = temp.0.join("work/cwd");
    let marker = temp.0.join("work/never");
    let mut request = request(identity.history_id, &cwd, &marker, "true")?;
    request.action = ResolvedAction::Command {
        program: "/nonexistent-efferian-binary-for-spawn-test".to_owned(),
        io: ProcessInput::Text { args: vec![] },
        cwd: cwd.to_string_lossy().into_owned(),
        env: Default::default(),
    };
    let id = request.execution_id;
    let key = request.request_key;
    let (control, _) = watch::channel(Stop::Running);
    let runtime = Runtime::new(&store, executor, 1);
    let exchange = async {
        let mut socket = enter(&peer, &identity).await?;
        ready(&mut socket).await?;
        send(&mut socket, BridgeMessage::ExecuteReq(request)).await?;
        assert!(
            matches!(pull(&mut socket).await?, BridgeMessage::ExecuteAck(ack) if ack.execution_id == id)
        );
        let receipt = refusal(&mut socket, id, key, error_codes::NODE_SPAWN_FAILED).await?;
        assert!(!receipt.effect_may_have_occurred);
        // Simulate abrupt stop before ReceiptAck is sent.
        revoke(&mut socket).await
    };
    let (status, peer_res) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(runtime.run_hub(&hub, control), exchange)
    })
    .await?;
    peer_res?;
    assert!(matches!(status, Err(Error::Revoked)));
    store.close().await?;

    // Reopen Node storage as a fresh process restart: recovery must keep the
    // durable pre-start failure instead of converting it to unknown/node_restarted.
    let (conn, _) = storage::open_existing(&state, storage::DEFAULT_MAX_PAGE_COUNT)?;
    let restarted = Store::start(conn).await?;
    let recovered = restarted
        .call(move |conn| storage::lookup(conn, id, key, now_ms()))
        .await?;
    assert!(matches!(
        recovered,
        Lookup::Pending(receipt, _)
            if receipt.state == TerminalExecutionState::Failed
                && !receipt.effect_may_have_occurred
                && receipt.error_code.as_deref() == Some(error_codes::NODE_SPAWN_FAILED)
                && receipt.loss_reason.is_none()
    ));
    restarted.close().await?;
    drop((state, temp));
    Ok(())
}

#[tokio::test]
async fn expire_pending_preserves_in_flight_window_receipts() -> TestResult {
    let Fixture {
        temp,
        state,
        identity,
        store,
        executor,
        ..
    } = Fixture::start().await?;
    let mut runtime = Runtime::new(&store, executor, 1);
    let exec = ExecutionIdentity {
        id: ExecutionId::new(),
        key: fixture_key(identity.history_id),
    };
    let started = now_ms();
    let expires = store
        .call(move |conn| storage::insert_running(conn, exec.id, exec.key, started, RUNTIME_MS))
        .await?;
    let completed = Completed::new(exec, TerminalExecutionState::Succeeded, true, None);
    let metadata = completed.metadata.clone();
    assert!(runtime.pending.insert(completed, Backing::Running, expires));

    let mut window = Window::default();
    window.in_flight.insert(
        exec.id,
        Flight {
            frames: 1,
            metadata,
            durable: true,
            sent_at: MonotonicClock::now()?,
        },
    );
    // Past TTL while still in_flight: GC must keep the row so the pending ACK succeeds.
    runtime
        .expire_pending(expires + 1_000, Some(&window))
        .await?;
    assert!(runtime.pending.get(exec.id).is_some());
    runtime.stage_acks(
        &mut window,
        ReceiptAckPayload {
            execution_ids: vec![exec.id],
        },
    );
    runtime.persist_acks(&mut window).await?;
    assert!(runtime.pending.get(exec.id).is_none());
    let after = store
        .call(move |conn| storage::lookup(conn, exec.id, exec.key, now_ms()))
        .await?;
    assert_eq!(after, Lookup::Known);
    store.close().await?;
    drop((state, temp));
    Ok(())
}

#[tokio::test]
async fn clean_reconnect_drains_queued_receipt_ack_before_dropping_link() -> TestResult {
    let Fixture {
        temp,
        state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let cwd = temp.0.join("work/cwd");
    let marker_a = temp.0.join("work/marker-a");
    let marker_b = temp.0.join("work/marker-b");
    let req_a = request(identity.history_id, &cwd, &marker_a, "printf a > {path}")?;
    let req_b = request(identity.history_id, &cwd, &marker_b, "printf b > {path}")?;
    let id_a = req_a.execution_id;
    let id_b = req_b.execution_id;
    let key_b = req_b.request_key;
    let (control, _) = watch::channel(Stop::Running);
    let runtime = Runtime::new(&store, executor, 2);
    let exchange = async {
        let mut socket = enter(&peer, &identity).await?;
        ready(&mut socket).await?;
        send(&mut socket, BridgeMessage::ExecuteReq(req_a)).await?;
        send(&mut socket, BridgeMessage::ExecuteReq(req_b)).await?;
        let mut results = 0;
        while results < 2 {
            match pull(&mut socket).await? {
                BridgeMessage::ExecuteAck(_) => {}
                BridgeMessage::ExecuteRes(_) => results += 1,
                other => return Err(format!("unexpected frame {other:?}").into()),
            }
        }
        // Hold SQLite so persist_acks(A) blocks while ACK(B) + Close(1001) arrive.
        let blocker = rusqlite::Connection::open(state.path().join("node.sqlite3"))?;
        blocker.execute_batch("BEGIN IMMEDIATE")?;
        acknowledge(&mut socket, id_a).await?;
        tokio::time::sleep(Duration::from_millis(40)).await;
        acknowledge(&mut socket, id_b).await?;
        socket
            .send(Message::Close(Some(CloseFrame {
                code: CloseCode::Away,
                reason: "".into(),
            })))
            .await?;
        tokio::time::sleep(Duration::from_millis(40)).await;
        blocker.execute_batch("ROLLBACK")?;
        drop(blocker);

        // On reconnect, neither A nor B should be pending anymore.
        let mut second = enter(&peer, &identity).await?;
        assert!(matches!(
            pull(&mut second).await?,
            BridgeMessage::RosterSync(roster) if roster.pending_receipt_count == 0
        ));
        assert!(matches!(
            pull(&mut second).await?,
            BridgeMessage::SyncComplete(_)
        ));
        revoke(&mut second).await
    };
    let (status, peer_res) = tokio::time::timeout(Duration::from_secs(6), async {
        tokio::join!(runtime.run_hub(&hub, control), exchange)
    })
    .await?;
    peer_res?;
    assert!(matches!(status, Err(Error::Revoked)));
    assert!(marker_a.exists() && marker_b.exists());
    assert_eq!(
        store
            .call(move |conn| storage::lookup(conn, id_b, key_b, now_ms()))
            .await?,
        Lookup::Known
    );
    store.close().await?;
    drop((state, temp));
    Ok(())
}

#[tokio::test]
async fn full_collect_and_capacity_preserve_in_flight_terminal_receipt() -> TestResult {
    let Fixture {
        temp,
        state,
        identity,
        store,
        executor,
        ..
    } = Fixture::start().await?;
    let mut runtime = Runtime::new(&store, executor, 2);
    let terminal_exec = ExecutionIdentity {
        id: ExecutionId::new(),
        key: fixture_key(identity.history_id),
    };
    let settled_exec = ExecutionIdentity {
        id: ExecutionId::new(),
        key: fixture_key(identity.history_id),
    };
    let expired_at = now_ms() - RESERVED_TTL_MS - 5_000;
    let mut terminal = Completed::failure(terminal_exec, error_codes::NODE_BUSY, false);
    terminal.metadata.finished_at_ms = expired_at;
    let mut settled = Completed::failure(settled_exec, error_codes::NODE_SPAWN_FAILED, false);
    settled.metadata.finished_at_ms = expired_at;
    let t_meta = terminal.metadata.clone();
    let s_meta = settled.metadata.clone();
    store
        .call(move |conn| {
            storage::reject(conn, &t_meta)?;
            storage::insert_running(
                conn,
                settled_exec.id,
                settled_exec.key,
                expired_at,
                RUNTIME_MS,
            )?;
            storage::reject_running(conn, &s_meta)?;
            Ok(())
        })
        .await?;
    let t_flight = terminal.metadata.clone();
    let s_flight = settled.metadata.clone();
    assert!(
        runtime
            .pending
            .insert(terminal, Backing::Terminal, expired_at)
    );
    assert!(
        runtime
            .pending
            .insert(settled, Backing::Running, expired_at)
    );
    runtime.pending.mark_settled(settled_exec.id);

    let mut window = Window::default();
    for (id, metadata) in [(terminal_exec.id, t_flight), (settled_exec.id, s_flight)] {
        window.in_flight.insert(
            id,
            Flight {
                frames: 1,
                metadata,
                durable: true,
                sent_at: MonotonicClock::now()?,
            },
        );
    }

    // Run full Runtime::collect (expire_pending + storage::collect) and capacity check.
    runtime.collect(Some(&window)).await;
    let protected = runtime.protected_ids(Some(&window));
    assert!(
        store
            .call(move |conn| storage::has_receipt_capacity(conn, &protected))
            .await?
    );
    assert!(runtime.pending.get(terminal_exec.id).is_some());
    assert!(runtime.pending.get(settled_exec.id).is_some());

    // Both protected rows must remain on disk so the ACK batch commits cleanly.
    runtime.stage_acks(
        &mut window,
        ReceiptAckPayload {
            execution_ids: vec![terminal_exec.id, settled_exec.id],
        },
    );
    runtime.persist_acks(&mut window).await?;
    assert_eq!(
        store
            .call(move |conn| storage::lookup(conn, terminal_exec.id, terminal_exec.key, now_ms()))
            .await?,
        Lookup::Known
    );
    assert_eq!(
        store
            .call(move |conn| storage::lookup(conn, settled_exec.id, settled_exec.key, now_ms()))
            .await?,
        Lookup::Known
    );
    store.close().await?;
    drop((state, temp));
    Ok(())
}

#[tokio::test]
async fn pre_start_failures_above_rejection_limit_do_not_drop_session() -> TestResult {
    let Fixture {
        temp,
        state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let cwd = temp.0.join("work/cwd");
    let marker = temp.0.join("work/never");
    let mut requests = Vec::new();
    for _ in 0..66 {
        let mut req = request(identity.history_id, &cwd, &marker, "true")?;
        req.action = ResolvedAction::Command {
            program: "/nonexistent-efferian-binary-for-burst-test".to_owned(),
            io: ProcessInput::Text { args: vec![] },
            cwd: cwd.to_string_lossy().into_owned(),
            env: Default::default(),
        };
        requests.push(req);
    }
    let (control, _) = watch::channel(Stop::Running);
    // Concurrency >= 66 ensures all 66 requests are admitted (not NODE_BUSY)
    // and settle simultaneously in `PendingAckMap` as `Backing::Settled`,
    // exceeding REJECTION_LIMIT = 64 without disconnecting the live session.
    let runtime = Runtime::new(&store, executor, 66);
    let exchange = async {
        let mut socket = enter(&peer, &identity).await?;
        ready(&mut socket).await?;
        let mut expected = std::collections::HashSet::new();
        for req in requests {
            expected.insert(req.execution_id);
            send(&mut socket, BridgeMessage::ExecuteReq(req)).await?;
        }
        let mut acks = 0usize;
        let mut results = std::collections::HashSet::new();
        let mut pending_acks = Vec::new();
        // Wait for all 66 ExecuteAcks and the first full RECEIPT_WINDOW (3)
        // before sending any ReceiptAck, so all 66 settle simultaneously in RAM.
        while acks < 66 || results.len() < 3 {
            match pull(&mut socket).await? {
                BridgeMessage::ExecuteAck(_) => acks += 1,
                BridgeMessage::ExecuteRes(res) => {
                    assert_eq!(res.state, TerminalExecutionState::Failed);
                    assert!(!res.effect_may_have_occurred);
                    assert_eq!(
                        res.error_code.as_deref(),
                        Some(error_codes::NODE_SPAWN_FAILED)
                    );
                    results.insert(res.execution_id);
                    pending_acks.push(res.execution_id);
                }
                other => return Err(format!("unexpected frame {other:?}").into()),
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        send(
            &mut socket,
            BridgeMessage::ReceiptAck(ReceiptAckPayload {
                execution_ids: std::mem::take(&mut pending_acks),
            }),
        )
        .await?;
        while results.len() < 66 {
            match pull(&mut socket).await? {
                BridgeMessage::ExecuteRes(res) => {
                    assert_eq!(res.state, TerminalExecutionState::Failed);
                    assert!(!res.effect_may_have_occurred);
                    assert_eq!(
                        res.error_code.as_deref(),
                        Some(error_codes::NODE_SPAWN_FAILED)
                    );
                    results.insert(res.execution_id);
                    acknowledge(&mut socket, res.execution_id).await?;
                }
                other => return Err(format!("unexpected frame {other:?}").into()),
            }
        }
        assert_eq!(results, expected);
        revoke(&mut socket).await
    };
    let (status, peer_res) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(runtime.run_hub(&hub, control), exchange)
    })
    .await?;
    peer_res?;
    assert!(matches!(status, Err(Error::Revoked)));
    store.close().await?;
    drop((state, temp));
    Ok(())
}

#[tokio::test]
async fn pre_start_failure_during_syncing_does_not_skip_recovered_disk_receipt() -> TestResult {
    let Fixture {
        temp,
        state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let mut runtime = Runtime::new(&store, executor, 4);
    let now = now_ms();
    // Row A has a smaller rowid than recovered disk receipt B.
    let exec_a = ExecutionIdentity {
        id: ExecutionId::new(),
        key: fixture_key(identity.history_id),
    };
    let exec_b = ExecutionIdentity {
        id: ExecutionId::new(),
        key: fixture_key(identity.history_id),
    };
    let receipt_b = Completed::failure(exec_b, error_codes::NODE_BUSY, false).metadata;
    let b_copy = receipt_b.clone();
    let expires_at_ms = store
        .call(move |conn| {
            let expires = storage::insert_running(conn, exec_a.id, exec_a.key, now, RUNTIME_MS)?;
            storage::reject(conn, &b_copy)?;
            Ok(expires)
        })
        .await?;
    // Seed 3 RAM receipts so Syncing fills RECEIPT_WINDOW=3 before scanning disk.
    let mut ram_ids = Vec::new();
    for _ in 0..3 {
        let exec = ExecutionIdentity {
            id: ExecutionId::new(),
            key: fixture_key(identity.history_id),
        };
        let expires_at_ms = store
            .call(move |conn| storage::insert_running(conn, exec.id, exec.key, now, RUNTIME_MS))
            .await?;
        assert!(runtime.pending.insert(
            Completed::new(exec, TerminalExecutionState::Succeeded, true, None),
            Backing::Running,
            expires_at_ms,
        ));
        ram_ids.push(exec.id);
    }
    // Register active job A whose pre-start failure completes while Syncing is in progress.
    let trigger_a = std::sync::Arc::new(tokio::sync::Notify::new());
    let trigger_a_task = std::sync::Arc::clone(&trigger_a);
    let (stop_tx, _stop_rx) = watch::channel(Stop::Running);
    let (_started_tx, started_rx) = oneshot::channel();
    runtime.active.insert(
        exec_a.id,
        Active {
            key: exec_a.key,
            started_at_ms: now,
            expires_at_ms,
            stop: stop_tx,
            started: started_rx,
        },
    );
    runtime.jobs.spawn(async move {
        trigger_a_task.notified().await;
        Completed::failure(exec_a, error_codes::NODE_SPAWN_FAILED, false)
    });

    let (control, _) = watch::channel(Stop::Running);
    let exchange = async {
        let mut socket = enter(&peer, &identity).await?;
        let BridgeMessage::RosterSync(roster) = pull(&mut socket).await? else {
            return Err("expected RosterSync".into());
        };
        assert_eq!(roster.pending_receipt_count, 4);
        assert_eq!(roster.active_execution_ids, vec![exec_a.id]);
        for _ in 0..3 {
            let BridgeMessage::ExecuteRes(res) = pull(&mut socket).await? else {
                return Err("expected RAM receipt".into());
            };
            assert!(ram_ids.contains(&res.execution_id));
        }
        // Let A fail pre-start and run reject_running while Syncing still has B pending.
        trigger_a.notify_one();
        tokio::time::sleep(Duration::from_millis(60)).await;
        send(
            &mut socket,
            BridgeMessage::ReceiptAck(ReceiptAckPayload {
                execution_ids: ram_ids,
            }),
        )
        .await?;
        // Disk scan must skip A and deliver B before SyncComplete.
        let BridgeMessage::ExecuteRes(got_b) = pull(&mut socket).await? else {
            return Err("expected recovered disk receipt B before SyncComplete".into());
        };
        assert_eq!(got_b.execution_id, exec_b.id);
        acknowledge(&mut socket, exec_b.id).await?;
        assert!(matches!(
            pull(&mut socket).await?,
            BridgeMessage::SyncComplete(_)
        ));
        // After SyncComplete, A is delivered as a live completion in Ready.
        let BridgeMessage::ExecuteRes(got_a) = pull(&mut socket).await? else {
            return Err("expected live receipt A after SyncComplete".into());
        };
        assert_eq!(got_a.execution_id, exec_a.id);
        assert_eq!(
            got_a.error_code.as_deref(),
            Some(error_codes::NODE_SPAWN_FAILED)
        );
        acknowledge(&mut socket, exec_a.id).await?;
        revoke(&mut socket).await
    };
    let (status, peer_res) = tokio::time::timeout(Duration::from_secs(6), async {
        tokio::join!(runtime.run_hub(&hub, control), exchange)
    })
    .await?;
    peer_res?;
    assert!(matches!(status, Err(Error::Revoked)));
    store.close().await?;
    drop((state, temp));
    Ok(())
}

#[tokio::test]
async fn while_offline_stops_immediately_on_fatal_even_while_reject_running_waits() -> TestResult {
    let Fixture {
        temp,
        state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let mut runtime = Runtime::new(&store, executor, 2);
    let now = now_ms();
    let exec = ExecutionIdentity {
        id: ExecutionId::new(),
        key: fixture_key(identity.history_id),
    };
    let expires_at_ms = store
        .call(move |conn| storage::insert_running(conn, exec.id, exec.key, now, RUNTIME_MS))
        .await?;
    let trigger = std::sync::Arc::new(tokio::sync::Notify::new());
    let trigger_task = std::sync::Arc::clone(&trigger);
    let (stop_tx, _stop_rx) = watch::channel(Stop::Running);
    let (_started_tx, started_rx) = oneshot::channel();
    runtime.active.insert(
        exec.id,
        Active {
            key: exec.key,
            started_at_ms: now,
            expires_at_ms,
            stop: stop_tx,
            started: started_rx,
        },
    );
    runtime.jobs.spawn(async move {
        trigger_task.notified().await;
        Completed::failure(exec, error_codes::NODE_HTTP_CONNECT_FAILED, false)
    });

    let (control, _) = watch::channel(Stop::Running);
    let exchange = async {
        // Connect once, then close with 1001 so Node enters while_offline.
        let mut first = enter(&peer, &identity).await?;
        let _ = pull(&mut first).await?;
        let _ = pull(&mut first).await?;
        first
            .send(Message::Close(Some(CloseFrame {
                code: CloseCode::Away,
                reason: "".into(),
            })))
            .await?;
        // Wait for Node to echo Close(1001) and leave session() into while_offline.
        handshake::assert_close(&mut first, u16::from(CloseCode::Away)).await?;
        drop(first);
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Lock SQLite (5s busy timeout) and trigger pre-start failure while offline.
        let blocker = rusqlite::Connection::open(state.path().join("node.sqlite3"))?;
        blocker.execute_batch("BEGIN IMMEDIATE")?;
        trigger.notify_one();
        tokio::time::sleep(Duration::from_millis(40)).await;

        // Respond to Node's reconnect with HTTP 401 while SQLite is still locked.
        let (mut info_sock, _) = peer.accept().await?;
        let mut buf = Vec::new();
        while !buf.ends_with(b"\r\n\r\n") {
            buf.push(info_sock.read_u8().await?);
        }
        let info = serde_json::json!({
            "hub_id": identity.hub_id,
            "history_id": identity.history_id,
            "contract_version": 2,
            "version": "0.1.0"
        })
        .to_string();
        info_sock
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    info.len(),
                    info
                )
                .as_bytes(),
            )
            .await?;
        drop(info_sock);

        let (mut ws_sock, _) = peer.accept().await?;
        let mut req_buf = Vec::new();
        while !req_buf.ends_with(b"\r\n\r\n") {
            req_buf.push(ws_sock.read_u8().await?);
        }
        let body = r#"{"status":401,"code":"unauthenticated","detail":"revoked","retryable":false,"trace_id":"tr_00000000000000000000000000"}"#;
        ws_sock
            .write_all(
                format!(
                    "HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Type: application/problem+json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
                .as_bytes(),
            )
            .await?;
        drop(ws_sock);
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(blocker)
    };

    // Node must stop on 401 well under the 5-second SQLite busy timeout.
    let (status, blocker) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(runtime.run_hub(&hub, control), exchange)
    })
    .await?;
    let blocker = blocker?;
    assert!(matches!(status, Err(Error::Revoked)));
    blocker.execute_batch("ROLLBACK")?;
    drop(blocker);
    store.close().await?;
    drop((state, temp));
    Ok(())
}

#[tokio::test]
async fn shutdown_and_fatal_preserve_stopped_before_start_outcome() -> TestResult {
    // 1. Fatal (Stop::Revoked) arriving before a spawned task runs persists Failed/false.
    {
        let Fixture {
            temp,
            state,
            identity,
            store,
            executor,
            ..
        } = Fixture::start().await?;
        let (req, marker) = reservation_request(&temp, &identity)?;
        let id = req.execution_id;
        let key = req.request_key;
        let prepared = executor.prepare(req)?;
        let now = now_ms();
        let expires_at_ms = store
            .call(move |conn| storage::insert_running(conn, id, key, now, RUNTIME_MS))
            .await?;
        let (control, _) = watch::channel(Stop::Revoked);
        let (stop_tx, stop_rx) = watch::channel(Stop::Running);
        let (started_tx, started_rx) = oneshot::channel();
        let mut runtime = Runtime::new(&store, executor, 1);
        runtime.active.insert(
            id,
            Active {
                key,
                started_at_ms: now,
                expires_at_ms,
                stop: stop_tx,
                started: started_rx,
            },
        );
        runtime
            .jobs
            .spawn(prepared.run(stop_rx, control.subscribe(), started_tx));
        assert!(matches!(
            runtime.fatal(&control, Error::Revoked, None).await,
            Err(Error::Revoked)
        ));
        assert!(!marker.exists());
        assert!(matches!(
            store
                .call(move |conn| storage::lookup(conn, id, key, now_ms()))
                .await?,
            Lookup::Pending(receipt, _)
                if receipt.state == TerminalExecutionState::Failed
                    && !receipt.effect_may_have_occurred
                    && receipt.error_code.as_deref() == Some(error_codes::NODE_SHUTTING_DOWN)
        ));
        store.close().await?;
        drop((state, temp));
    }

    // 2. Online Stop::Shutdown arriving before a spawned task starts sends Failed/false
    // (not synthetic Unknown/true) and persists Failed/false if Hub closes without ACKing.
    {
        let Fixture {
            temp,
            state,
            identity,
            peer,
            store,
            hub,
            executor,
        } = Fixture::start().await?;
        let (req, marker) = reservation_request(&temp, &identity)?;
        let id = req.execution_id;
        let key = req.request_key;
        let prepared = executor.prepare(req)?;
        let now = now_ms();
        let expires_at_ms = store
            .call(move |conn| storage::insert_running(conn, id, key, now, RUNTIME_MS))
            .await?;
        let (control, _) = watch::channel(Stop::Running);
        let (link, epoch) = {
            let mut connector = Connector::new(&hub, 1);
            let connect = connector.next(&control);
            let accept = async {
                let socket = enter(&peer, &identity).await?;
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>(socket)
            };
            let (connected, socket) = tokio::join!(connect, accept);
            let (link, epoch) = connected?.ok_or("missing link")?;
            let socket = socket?;
            (link, (epoch, socket))
        };
        let (epoch, mut socket) = epoch;
        control.send_replace(Stop::Shutdown);
        let (stop_tx, stop_rx) = watch::channel(Stop::Running);
        let (started_tx, started_rx) = oneshot::channel();
        let mut runtime = Runtime::new(&store, executor, 1);
        runtime.active.insert(
            id,
            Active {
                key,
                started_at_ms: now,
                expires_at_ms,
                stop: stop_tx,
                started: started_rx,
            },
        );
        runtime
            .jobs
            .spawn(prepared.run(stop_rx, control.subscribe(), started_tx));

        let peer_task = async {
            let BridgeMessage::ExecuteRes(res) = pull(&mut socket).await? else {
                return Err("expected pre-start shutdown receipt".into());
            };
            assert_eq!(res.execution_id, id);
            assert_eq!(res.state, TerminalExecutionState::Failed);
            assert!(!res.effect_may_have_occurred);
            assert_eq!(
                res.error_code.as_deref(),
                Some(error_codes::NODE_SHUTTING_DOWN)
            );
            // Pre-start failure must already be durable on disk BEFORE ExecuteRes
            // arrived on the wire (and before peer closes or ACKs).
            let ro = rusqlite::Connection::open_with_flags(
                state.path().join("node.sqlite3"),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )?;
            assert!(matches!(
                storage::lookup(&ro, id, key, now_ms())?,
                Lookup::Pending(receipt, _)
                    if receipt.state == TerminalExecutionState::Failed
                        && !receipt.effect_may_have_occurred
                        && receipt.error_code.as_deref() == Some(error_codes::NODE_SHUTTING_DOWN)
            ));
            drop(ro);
            // Close without ACKing to verify disk persistence of Failed/false.
            socket
                .send(Message::Close(Some(CloseFrame {
                    code: CloseCode::Away,
                    reason: "".into(),
                })))
                .await?;
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
        };
        let (shutdown_res, peer_res) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                runtime.shutdown(Some((link, epoch, Window::default()))),
                peer_task
            )
        })
        .await?;
        peer_res?;
        shutdown_res?;
        assert!(!marker.exists());
        assert!(matches!(
            store
                .call(move |conn| storage::lookup(conn, id, key, now_ms()))
                .await?,
            Lookup::Pending(receipt, _)
                if receipt.state == TerminalExecutionState::Failed
                    && !receipt.effect_may_have_occurred
                    && receipt.error_code.as_deref() == Some(error_codes::NODE_SHUTTING_DOWN)
        ));
        store.close().await?;
        drop((state, temp));
    }
    Ok(())
}

#[tokio::test]
async fn early_hub_connection_exit_still_drains_queued_receipt_ack() -> TestResult {
    let Fixture {
        temp,
        state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let cwd = temp.0.join("work/cwd");
    let marker_a = temp.0.join("work/marker-a");
    let marker_b = temp.0.join("work/marker-b");
    let req_a = request(identity.history_id, &cwd, &marker_a, "printf a > {path}")?;
    let req_b = request(identity.history_id, &cwd, &marker_b, "printf b > {path}")?;
    let id_a = req_a.execution_id;
    let key_a = req_a.request_key;
    let id_b = req_b.execution_id;
    let (control, _) = watch::channel(Stop::Running);
    let runtime = Runtime::new(&store, executor, 2);
    let exchange = async {
        let mut socket = enter(&peer, &identity).await?;
        ready(&mut socket).await?;
        send(&mut socket, BridgeMessage::ExecuteReq(req_a)).await?;
        let mut got_a = false;
        while !got_a {
            match pull(&mut socket).await? {
                BridgeMessage::ExecuteAck(_) => {}
                BridgeMessage::ExecuteRes(res) if res.execution_id == id_a => got_a = true,
                other => return Err(format!("unexpected frame {other:?}").into()),
            }
        }
        // Hold SQLite so execute(B)'s insert_running blocks while ACK(A) + Close(1001) arrive.
        let blocker = rusqlite::Connection::open(state.path().join("node.sqlite3"))?;
        blocker.execute_batch("BEGIN IMMEDIATE")?;
        send(&mut socket, BridgeMessage::ExecuteReq(req_b)).await?;
        tokio::time::sleep(Duration::from_millis(40)).await;
        acknowledge(&mut socket, id_a).await?;
        socket
            .send(Message::Close(Some(CloseFrame {
                code: CloseCode::Away,
                reason: "".into(),
            })))
            .await?;
        tokio::time::sleep(Duration::from_millis(40)).await;
        blocker.execute_batch("ROLLBACK")?;
        drop(blocker);

        // On reconnect, A must already be acknowledged (only B's refusal remains pending).
        let mut second = enter(&peer, &identity).await?;
        assert!(matches!(
            pull(&mut second).await?,
            BridgeMessage::RosterSync(roster) if roster.pending_receipt_count == 1
        ));
        let BridgeMessage::ExecuteRes(res_b) = pull(&mut second).await? else {
            return Err("expected refusal receipt for B".into());
        };
        assert_eq!(res_b.execution_id, id_b);
        assert_eq!(
            res_b.error_code.as_deref(),
            Some(error_codes::NODE_WS_BACKPRESSURE)
        );
        acknowledge(&mut second, id_b).await?;
        assert!(matches!(
            pull(&mut second).await?,
            BridgeMessage::SyncComplete(_)
        ));
        revoke(&mut second).await
    };
    let (status, peer_res) = tokio::time::timeout(Duration::from_secs(6), async {
        tokio::join!(runtime.run_hub(&hub, control), exchange)
    })
    .await?;
    peer_res?;
    assert!(matches!(status, Err(Error::Revoked)));
    assert!(marker_a.exists() && !marker_b.exists());
    assert_eq!(
        store
            .call(move |conn| storage::lookup(conn, id_a, key_a, now_ms()))
            .await?,
        Lookup::Known
    );
    store.close().await?;
    drop((state, temp));
    Ok(())
}

#[tokio::test]
async fn online_shutdown_preserves_http_connect_failure_without_synthesizing_unknown() -> TestResult
{
    let Fixture {
        temp,
        state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let cwd = temp.0.join("work/cwd");
    let marker = temp.0.join("work/unused");
    let mut req = request(identity.history_id, &cwd, &marker, "true")?;
    req.action = ResolvedAction::Http {
        method: efferian_protocol::HttpMethod::Get,
        url: "http://127.0.0.1:1/blocked".to_owned(),
        headers: Default::default(),
        body: None,
    };
    let id = req.execution_id;
    let key = req.request_key;
    let prepared = executor.prepare(req)?;
    let now = now_ms();
    let expires_at_ms = store
        .call(move |conn| storage::insert_running(conn, id, key, now, RUNTIME_MS))
        .await?;

    let (control, _) = watch::channel(Stop::Running);
    let (link, epoch, mut socket) = {
        let mut connector = Connector::new(&hub, 1);
        let connect = connector.next(&control);
        let accept = async { enter(&peer, &identity).await };
        let (connected, socket) = tokio::join!(connect, accept);
        let (link, epoch) = connected?.ok_or("missing link")?;
        (link, epoch, socket?)
    };

    let (stop_tx, stop_rx) = watch::channel(Stop::Running);
    let (started_tx, started_rx) = oneshot::channel();
    // Run the HTTP action to completion first so we deterministically verify:
    // (1) http::run drops `started` without sending (so shutdown cannot synthesize Unknown/true),
    // (2) spawning the pre-computed outcome into JoinSet without yielding exercises
    //     shutdown's `entry.started.await` -> `awaiting_immediate` path rather than `try_join_next()`.
    let outcome = tokio::time::timeout(
        Duration::from_secs(2),
        prepared.run(stop_rx, control.subscribe(), started_tx),
    )
    .await?;
    assert_eq!(outcome.metadata.state, TerminalExecutionState::Failed);
    assert!(!outcome.metadata.effect_may_have_occurred);
    assert_eq!(
        outcome.metadata.error_code.as_deref(),
        Some(error_codes::NODE_HTTP_CONNECT_FAILED)
    );
    // Leave `started_rx` unpolled so `shutdown()` itself awaits it and verifies
    // `http::run` dropped `started` without signalling `Ok(())`.

    let mut runtime = Runtime::new(&store, executor, 1);
    runtime.active.insert(
        id,
        Active {
            key,
            started_at_ms: now,
            expires_at_ms,
            stop: stop_tx,
            started: started_rx,
        },
    );
    runtime.jobs.spawn(async move { outcome });
    control.send_replace(Stop::Shutdown);

    let peer_task = async {
        let BridgeMessage::ExecuteRes(res) = pull(&mut socket).await? else {
            return Err("expected HTTP pre-start failure receipt".into());
        };
        assert_eq!(res.execution_id, id);
        assert_eq!(res.state, TerminalExecutionState::Failed);
        assert!(!res.effect_may_have_occurred);
        assert_eq!(
            res.error_code.as_deref(),
            Some(error_codes::NODE_HTTP_CONNECT_FAILED)
        );
        // Must already be persisted as Failed/false on disk before Hub sends ReceiptAck.
        let ro = rusqlite::Connection::open_with_flags(
            state.path().join("node.sqlite3"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        assert!(matches!(
            storage::lookup(&ro, id, key, now_ms())?,
            Lookup::Pending(receipt, _)
                if receipt.state == TerminalExecutionState::Failed
                    && !receipt.effect_may_have_occurred
                    && receipt.error_code.as_deref() == Some(error_codes::NODE_HTTP_CONNECT_FAILED)
        ));
        drop(ro);
        acknowledge(&mut socket, id).await?;
        handshake::assert_close(&mut socket, u16::from(CloseCode::Away)).await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    };
    let (shutdown_res, peer_res) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            runtime.shutdown(Some((link, epoch, Window::default()))),
            peer_task
        )
    })
    .await?;
    peer_res?;
    shutdown_res?;
    assert_eq!(
        store
            .call(move |conn| storage::lookup(conn, id, key, now_ms()))
            .await?,
        Lookup::Known
    );
    store.close().await?;
    drop((state, temp));
    Ok(())
}

#[tokio::test]
async fn while_offline_preserves_popped_pre_start_result_when_op_fails_on_second_poll() -> TestResult
{
    let Fixture {
        temp,
        state,
        identity,
        store,
        executor,
        ..
    } = Fixture::start().await?;
    let mut runtime = Runtime::new(&store, executor, 1);
    let now = now_ms();
    let exec = ExecutionIdentity {
        id: ExecutionId::new(),
        key: fixture_key(identity.history_id),
    };
    let expires_at_ms = store
        .call(move |conn| storage::insert_running(conn, exec.id, exec.key, now, RUNTIME_MS))
        .await?;
    let (stop_tx, _stop_rx) = watch::channel(Stop::Running);
    let (_started_tx, started_rx) = oneshot::channel();
    runtime.active.insert(
        exec.id,
        Active {
            key: exec.key,
            started_at_ms: now,
            expires_at_ms,
            stop: stop_tx,
            started: started_rx,
        },
    );
    runtime
        .jobs
        .spawn(async move { Completed::failure(exec, error_codes::NODE_SPAWN_FAILED, false) });
    // Ensure the task is already completed in JoinSet before while_offline polls it.
    tokio::time::sleep(Duration::from_millis(20)).await;

    let (control, _) = watch::channel(Stop::Running);
    let mut polls = 0usize;
    let op = std::future::poll_fn(|_| {
        polls += 1;
        if polls == 1 {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(Err::<Option<()>, Error>(Error::Revoked))
        }
    });
    let outcome = runtime.while_offline(&control, op).await;
    assert!(matches!(outcome, Err(Error::Revoked)));
    assert_eq!(polls, 2);
    // fatal() must still persist the popped pre-start failure from `pending`.
    assert!(matches!(
        runtime.fatal(&control, Error::Revoked, None).await,
        Err(Error::Revoked)
    ));
    assert!(matches!(
        store
            .call(move |conn| storage::lookup(conn, exec.id, exec.key, now_ms()))
            .await?,
        Lookup::Pending(receipt, _)
            if receipt.state == TerminalExecutionState::Failed
                && !receipt.effect_may_have_occurred
                && receipt.error_code.as_deref() == Some(error_codes::NODE_SPAWN_FAILED)
    ));
    store.close().await?;
    drop((state, temp));
    Ok(())
}

#[tokio::test]
async fn pressure_admission_keeps_in_flight_and_expires_queued_fourth_terminal() -> TestResult {
    let Fixture {
        temp,
        state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let mut runtime = Runtime::new(&store, executor, 4);
    let expired_at = now_ms() - storage::UNACKED_TTL_MS - 5_000;
    let mut window = Window::default();
    let mut in_flight_execs = Vec::new();
    for idx in 0..3 {
        let exec = ExecutionIdentity {
            id: ExecutionId::new(),
            key: fixture_key(identity.history_id),
        };
        let mut completed = Completed::failure(exec, error_codes::NODE_BUSY, false);
        completed.metadata.finished_at_ms = expired_at;
        let meta = completed.metadata.clone();
        store.call(move |conn| storage::reject(conn, &meta)).await?;
        window.in_flight.insert(
            exec.id,
            Flight {
                frames: 1,
                metadata: completed.metadata.clone(),
                durable: true,
                sent_at: MonotonicClock::now()?,
            },
        );
        // Leave the first in-flight receipt as Backing::Running so it is NOT in
        // `disk_terminal_ids()`, proving `window.in_flight` protection independently
        // from `fifth`'s `disk_terminal_ids()` protection.
        let backing = if idx == 0 {
            Backing::Running
        } else {
            Backing::Terminal
        };
        assert!(runtime.pending.insert(completed, backing, expired_at));
        in_flight_execs.push(exec);
    }
    // 4th expired disk terminal queued in `pending` while wire window is full.
    let fourth = ExecutionIdentity {
        id: ExecutionId::new(),
        key: fixture_key(identity.history_id),
    };
    let mut fourth_completed = Completed::failure(fourth, error_codes::NODE_BUSY, false);
    fourth_completed.metadata.finished_at_ms = expired_at;
    let fourth_meta = fourth_completed.metadata.clone();
    store
        .call(move |conn| storage::reject(conn, &fourth_meta))
        .await?;
    assert!(
        runtime
            .pending
            .insert(fourth_completed, Backing::Terminal, expired_at)
    );
    // 5th disk terminal whose SQLite row is already expired while its RAM TTL is
    // still future, directly proving `protected_ids` includes `disk_terminal_ids()`.
    let fifth = ExecutionIdentity {
        id: ExecutionId::new(),
        key: fixture_key(identity.history_id),
    };
    let mut fifth_completed = Completed::failure(fifth, error_codes::NODE_BUSY, false);
    fifth_completed.metadata.finished_at_ms = expired_at;
    let fifth_meta = fifth_completed.metadata.clone();
    store
        .call(move |conn| storage::reject(conn, &fifth_meta))
        .await?;
    assert!(runtime.pending.insert(
        fifth_completed,
        Backing::Terminal,
        now_ms().saturating_add(60_000),
    ));
    // Extra disk-only expired row (not in RAM) to prove `has_receipt_capacity`
    // actually triggers `storage::collect` under >= 75% pressure during execute().
    let disk_only = ExecutionIdentity {
        id: ExecutionId::new(),
        key: fixture_key(identity.history_id),
    };
    let mut disk_only_meta = Completed::failure(disk_only, error_codes::NODE_BUSY, false).metadata;
    disk_only_meta.finished_at_ms = expired_at;
    let disk_only_copy = disk_only_meta.clone();
    let history_id = identity.history_id;
    store
        .call(move |conn| {
            storage::reject(conn, &disk_only_copy)?;
            conn.pragma_update(None, "max_page_count", 64u32)?;
            // Fill to >= 75% and < 85% with unexpired rows so pressure GC activates.
            let mut filler_idx = 0usize;
            loop {
                let pages: u64 = conn.pragma_query_value(None, "page_count", |row| row.get(0))?;
                let free: u64 =
                    conn.pragma_query_value(None, "freelist_count", |row| row.get(0))?;
                if pages.saturating_sub(free) * 100 >= 64 * 75 {
                    assert!(pages.saturating_sub(free) * 100 < 64 * 85);
                    break;
                }
                let filler = ExecutionIdentity {
                    id: ExecutionId::new(),
                    key: fixture_key(history_id),
                };
                storage::insert_running(conn, filler.id, filler.key, now_ms(), RUNTIME_MS)?;
                filler_idx += 1;
                assert!(filler_idx < 5000, "failed to reach 75% fill");
            }
            Ok(())
        })
        .await?;

    // Trigger admission via execute() under real >= 75% pressure on a live link.
    let (control, _) = watch::channel(Stop::Running);
    let (link, epoch, socket) = {
        let mut connector = Connector::new(&hub, 4);
        let connect = connector.next(&control);
        let accept = async { enter(&peer, &identity).await };
        let (connected, socket) = tokio::join!(connect, accept);
        let (link, epoch) = connected?.ok_or("missing link")?;
        (link, epoch, socket?)
    };
    let (incoming, _marker) = reservation_request(&temp, &identity)?;
    runtime
        .execute(&link, epoch, incoming, &control, &mut window)
        .await?;
    // 4th expired unprotected receipt must be evicted from both RAM and SQLite.
    assert!(runtime.pending.get(fourth.id).is_none());
    assert_eq!(
        store
            .call(move |conn| storage::lookup(conn, fourth.id, fourth.key, now_ms()))
            .await?,
        Lookup::Missing
    );
    // Unprotected disk-only expired row must have been deleted by pressure GC.
    assert_eq!(
        store
            .call(move |conn| storage::lookup(conn, disk_only.id, disk_only.key, now_ms()))
            .await?,
        Lookup::Missing
    );
    // 5th cached disk terminal must survive pressure GC via `disk_terminal_ids()`.
    assert!(matches!(
        store
            .call(move |conn| storage::lookup(conn, fifth.id, fifth.key, expired_at))
            .await?,
        Lookup::Pending(..)
    ));
    // All 3 in-flight receipts must survive pressure GC so their ACK batch commits cleanly.
    runtime.stage_acks(
        &mut window,
        ReceiptAckPayload {
            execution_ids: in_flight_execs.iter().map(|e| e.id).collect(),
        },
    );
    runtime.persist_acks(&mut window).await?;
    control.send_replace(Stop::Revoked);
    drop((link, socket));
    let _ = runtime.fatal(&control, Error::Revoked, None).await;
    store.close().await?;
    drop((state, temp));
    Ok(())
}

#[tokio::test]
async fn fatal_persists_more_than_channel_capacity_pre_start_failures_and_reservation() -> TestResult
{
    let Fixture {
        temp,
        state,
        identity,
        store,
        executor,
        ..
    } = Fixture::start().await?;
    let mut runtime = Runtime::new(&store, executor, 24);
    let now = now_ms();
    let mut execs = Vec::new();
    for _ in 0..19 {
        let exec = ExecutionIdentity {
            id: ExecutionId::new(),
            key: fixture_key(identity.history_id),
        };
        let expires_at_ms = store
            .call(move |conn| storage::insert_running(conn, exec.id, exec.key, now, RUNTIME_MS))
            .await?;
        let (stop_tx, _stop_rx) = watch::channel(Stop::Running);
        let (_started_tx, started_rx) = oneshot::channel();
        runtime.active.insert(
            exec.id,
            Active {
                key: exec.key,
                started_at_ms: now,
                expires_at_ms,
                stop: stop_tx,
                started: started_rx,
            },
        );
        runtime
            .jobs
            .spawn(async move { Completed::failure(exec, error_codes::NODE_SPAWN_FAILED, false) });
        execs.push(exec);
    }
    // Include an interrupted reservation alongside 19 pre-start failures (20 total > 16 queue cap).
    let reserved = ExecutionIdentity {
        id: ExecutionId::new(),
        key: fixture_key(identity.history_id),
    };
    store
        .call(move |conn| storage::insert_running(conn, reserved.id, reserved.key, now, RUNTIME_MS))
        .await?;
    runtime.reserving = Some(reserved);

    // Hold SQLite locked so fatal() must return immediately via a single batched
    // FIFO enqueue without blocking 5s or overflowing the 16-slot store channel.
    let blocker = rusqlite::Connection::open(state.path().join("node.sqlite3"))?;
    blocker.execute_batch("BEGIN IMMEDIATE")?;
    let (control, _) = watch::channel(Stop::Running);
    let outcome = tokio::time::timeout(
        Duration::from_secs(2),
        runtime.fatal(&control, Error::Revoked, None),
    )
    .await?;
    assert!(matches!(outcome, Err(Error::Revoked)));
    blocker.execute_batch("ROLLBACK")?;
    drop(blocker);
    store.close().await?;

    // Reopen fresh DB: all 20 rows must be Failed/false (zero converted to unknown/node_restarted).
    let (conn, _) = storage::open_existing(&state, storage::DEFAULT_MAX_PAGE_COUNT)?;
    let reopened = Store::start(conn).await?;
    for exec in execs {
        assert!(matches!(
            reopened
                .call(move |conn| storage::lookup(conn, exec.id, exec.key, now_ms()))
                .await?,
            Lookup::Pending(receipt, _)
                if receipt.state == TerminalExecutionState::Failed
                    && !receipt.effect_may_have_occurred
                    && receipt.error_code.as_deref() == Some(error_codes::NODE_SPAWN_FAILED)
        ));
    }
    assert!(matches!(
        reopened
            .call(move |conn| storage::lookup(conn, reserved.id, reserved.key, now_ms()))
            .await?,
        Lookup::Pending(receipt, _)
            if receipt.state == TerminalExecutionState::Failed
                && !receipt.effect_may_have_occurred
                && receipt.error_code.as_deref() == Some(error_codes::NODE_SHUTTING_DOWN)
    ));
    reopened.close().await?;
    drop((state, temp));
    Ok(())
}

#[tokio::test]
async fn finish_connection_drops_expired_unprotected_pending_after_cancelled_expire() -> TestResult
{
    let Fixture {
        temp,
        state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let mut runtime = Runtime::new(&store, executor, 4);
    let expired_at = now_ms() - storage::UNACKED_TTL_MS - 5_000;
    let mut window = Window::default();
    let mut in_flight = Vec::new();
    for _ in 0..3 {
        let exec = ExecutionIdentity {
            id: ExecutionId::new(),
            key: fixture_key(identity.history_id),
        };
        let mut completed = Completed::failure(exec, error_codes::NODE_BUSY, false);
        completed.metadata.finished_at_ms = expired_at;
        let meta = completed.metadata.clone();
        store.call(move |conn| storage::reject(conn, &meta)).await?;
        window.in_flight.insert(
            exec.id,
            Flight {
                frames: 1,
                metadata: completed.metadata.clone(),
                durable: true,
                sent_at: MonotonicClock::now()?,
            },
        );
        assert!(
            runtime
                .pending
                .insert(completed, Backing::Terminal, expired_at)
        );
        in_flight.push(exec);
    }
    // Simulate SIGTERM cancelling `expire_pending` after `expire_completed` already
    // deleted the 4th expired receipt on disk while it remained in `runtime.pending`.
    let fourth = ExecutionIdentity {
        id: ExecutionId::new(),
        key: fixture_key(identity.history_id),
    };
    let mut fourth_completed = Completed::failure(fourth, error_codes::NODE_BUSY, false);
    fourth_completed.metadata.finished_at_ms = expired_at;
    assert!(
        runtime
            .pending
            .insert(fourth_completed, Backing::Terminal, expired_at)
    );

    let (control, _) = watch::channel(Stop::Running);
    let (link, epoch, mut socket) = {
        let mut connector = Connector::new(&hub, 4);
        let connect = connector.next(&control);
        let accept = async { enter(&peer, &identity).await };
        let (connected, socket) = tokio::join!(connect, accept);
        let (link, epoch) = connected?.ok_or("missing link")?;
        (link, epoch, socket?)
    };
    let in_flight_ids: Vec<ExecutionId> = in_flight.iter().map(|e| e.id).collect();
    let peer_task = async {
        send(
            &mut socket,
            BridgeMessage::ReceiptAck(ReceiptAckPayload {
                execution_ids: in_flight_ids,
            }),
        )
        .await?;
        // finish_connection must close cleanly without sending the expired 4th receipt.
        handshake::assert_close(&mut socket, u16::from(CloseCode::Away)).await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    };
    let (finish_res, peer_res) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(runtime.finish_connection(link, epoch, window), peer_task)
    })
    .await?;
    peer_res?;
    finish_res?;
    assert!(runtime.pending.get(fourth.id).is_none());
    for exec in in_flight {
        let acked: i64 = store
            .call(move |conn| {
                Ok(conn.query_row(
                    "SELECT acked_by_hub FROM execution_receipts WHERE execution_id = ?1",
                    [exec.id.to_string()],
                    |row| row.get(0),
                )?)
            })
            .await?;
        assert_eq!(acked, 1, "in-flight receipt must be durably acknowledged");
    }
    store.close().await?;
    drop((state, temp));
    Ok(())
}

#[tokio::test]
async fn fatal_revocation_drains_queued_receipt_ack_before_dropping_link() -> TestResult {
    let Fixture {
        temp,
        state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let cwd = temp.0.join("work/cwd");
    let marker_a = temp.0.join("work/marker-a");
    let marker_b = temp.0.join("work/marker-b");
    let req_a = request(identity.history_id, &cwd, &marker_a, "printf a > {path}")?;
    let req_b = request(identity.history_id, &cwd, &marker_b, "printf b > {path}")?;
    let id_a = req_a.execution_id;
    let id_b = req_b.execution_id;
    let (control, _) = watch::channel(Stop::Running);
    let runtime = Runtime::new(&store, executor, 2);
    let exchange = async {
        let mut socket = enter(&peer, &identity).await?;
        ready(&mut socket).await?;
        send(&mut socket, BridgeMessage::ExecuteReq(req_a)).await?;
        send(&mut socket, BridgeMessage::ExecuteReq(req_b)).await?;
        let mut results = 0;
        while results < 2 {
            match pull(&mut socket).await? {
                BridgeMessage::ExecuteAck(_) => {}
                BridgeMessage::ExecuteRes(_) => results += 1,
                other => return Err(format!("unexpected frame {other:?}").into()),
            }
        }
        // Hold SQLite so persist_acks(A) blocks while ACK(B) + Close(4003) arrive.
        let blocker = rusqlite::Connection::open(state.path().join("node.sqlite3"))?;
        blocker.execute_batch("BEGIN IMMEDIATE")?;
        acknowledge(&mut socket, id_a).await?;
        tokio::time::sleep(Duration::from_millis(40)).await;
        acknowledge(&mut socket, id_b).await?;
        revoke(&mut socket).await?;
        tokio::time::sleep(Duration::from_millis(40)).await;
        blocker.execute_batch("ROLLBACK")?;
        drop(blocker);
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    };
    let (status, peer_res) = tokio::time::timeout(Duration::from_secs(6), async {
        tokio::join!(runtime.run_hub(&hub, control), exchange)
    })
    .await?;
    peer_res?;
    assert!(matches!(status, Err(Error::Revoked)));
    assert!(marker_a.exists() && marker_b.exists());
    store.close().await?;

    // Reopen fresh DB: both A and B must have acked_by_hub = 1 and zero
    // pending recovered receipts (B must not turn into unknown/node_restarted).
    let (conn, _) = storage::open_existing(&state, storage::DEFAULT_MAX_PAGE_COUNT)?;
    let reopened = Store::start(conn).await?;
    for id in [id_a, id_b] {
        let (state_col, acked): (String, i64) = reopened
            .call(move |conn| {
                Ok(conn.query_row(
                    "SELECT state, acked_by_hub FROM execution_receipts WHERE execution_id = ?1",
                    [id.to_string()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?)
            })
            .await?;
        assert_eq!(state_col, "succeeded");
        assert_eq!(acked, 1);
    }
    let pending = reopened
        .call(|conn| storage::recovered_count(conn, now_ms()))
        .await?;
    assert_eq!(pending, 0);
    reopened.close().await?;
    drop((state, temp));
    Ok(())
}

#[tokio::test]
async fn pump_skips_receipt_that_expires_while_waiting_for_window_credit() -> TestResult {
    let Fixture {
        temp,
        state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let mut runtime = Runtime::new(&store, executor, 4);
    let now = now_ms();
    let future_ttl = now.saturating_add(60_000);
    let mut window = Window::default();
    let mut in_flight = Vec::new();
    for _ in 0..3 {
        let exec = ExecutionIdentity {
            id: ExecutionId::new(),
            key: fixture_key(identity.history_id),
        };
        let completed = Completed::failure(exec, error_codes::NODE_BUSY, false);
        let meta = completed.metadata.clone();
        store.call(move |conn| storage::reject(conn, &meta)).await?;
        window.in_flight.insert(
            exec.id,
            Flight {
                frames: 1,
                metadata: completed.metadata.clone(),
                durable: true,
                sent_at: MonotonicClock::now()?,
            },
        );
        assert!(
            runtime
                .pending
                .insert(completed, Backing::Terminal, future_ttl)
        );
        in_flight.push(exec);
    }
    let (control, _) = watch::channel(Stop::Running);
    let (link, epoch, mut socket) = {
        let mut connector = Connector::new(&hub, 4);
        let connect = connector.next(&control);
        let accept = async { enter(&peer, &identity).await };
        let (connected, socket) = tokio::join!(connect, accept);
        let (link, epoch) = connected?.ok_or("missing link")?;
        (link, epoch, socket?)
    };
    // Insert the 4th receipt AFTER the SQLite commits and WS handshake so it is
    // guaranteed unexpired on entry to finish_connection, then expires while
    // waiting for one of the 3 in-flight window slots to be acknowledged.
    let fourth = ExecutionIdentity {
        id: ExecutionId::new(),
        key: fixture_key(identity.history_id),
    };
    let fourth_completed = Completed::failure(fourth, error_codes::NODE_BUSY, false);
    assert!(runtime.pending.insert(
        fourth_completed,
        Backing::Volatile,
        now_ms().saturating_add(120),
    ));
    let in_flight_ids: Vec<ExecutionId> = in_flight.iter().map(|e| e.id).collect();
    let peer_task = async {
        // Wait past the 4th receipt's TTL before releasing the wire window.
        tokio::time::sleep(Duration::from_millis(180)).await;
        send(
            &mut socket,
            BridgeMessage::ReceiptAck(ReceiptAckPayload {
                execution_ids: in_flight_ids,
            }),
        )
        .await?;
        // Node must close cleanly without transmitting the expired 4th receipt.
        handshake::assert_close(&mut socket, u16::from(CloseCode::Away)).await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    };
    let (finish_res, peer_res) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(runtime.finish_connection(link, epoch, window), peer_task)
    })
    .await?;
    peer_res?;
    finish_res?;
    // Confirm the 4th receipt survived finish_connection's upfront sweep and is
    // now expired in RAM, proving both flush() and Ready pump() actively skip it.
    assert!(
        runtime
            .pending
            .get(fourth.id)
            .is_some_and(|receipt| receipt.is_expired(now_ms())),
        "fourth must remain expired in pending so flush() and Ready pump() both exercise the TTL filter"
    );
    // Also verify pump() in Ready (outside Snapshot) skips the expired 4th entry.
    let (link2, epoch2, _socket2) = {
        let mut connector = Connector::new(&hub, 4);
        let connect = connector.next(&control);
        let accept = async { enter(&peer, &identity).await };
        let (connected, socket) = tokio::join!(connect, accept);
        let (link, epoch) = connected?.ok_or("missing link")?;
        (link, epoch, socket?)
    };
    let mut ready_window = Window::default();
    runtime.pump(&link2, epoch2, &mut ready_window).await?;
    assert!(
        ready_window.in_flight.is_empty(),
        "Ready pump() must skip expired pending receipts"
    );
    drop(link2);
    store.close().await?;
    drop((state, temp));
    Ok(())
}

#[tokio::test]
async fn persist_acks_preserves_metadata_when_cancelled_during_queue_reserve() -> TestResult {
    let Fixture {
        temp,
        state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let mut runtime = Runtime::new(&store, executor, 2);
    let exec = ExecutionIdentity {
        id: ExecutionId::new(),
        key: fixture_key(identity.history_id),
    };
    let completed = Completed::new(exec, TerminalExecutionState::Succeeded, true, None);
    let now = now_ms();
    let expires_at_ms = store
        .call(move |conn| storage::insert_running(conn, exec.id, exec.key, now, RUNTIME_MS))
        .await?;
    let mut window = Window::default();
    window
        .acknowledged
        .insert(exec.id, Some(completed.metadata.clone()));
    assert!(
        runtime
            .pending
            .insert(completed, Backing::Running, expires_at_ms,)
    );

    // Park the Store worker and saturate all 16 channel slots so `store.reserve()`
    // genuinely returns Pending while `persist_acks` is cancelled.
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    assert!(store.try_enqueue(move |_| {
        let _ = entered_tx.send(());
        let _ = release_rx.recv();
    }));
    entered_rx.recv_timeout(Duration::from_secs(2))?;
    let mut filler = 0usize;
    while store.try_enqueue(|_| {}) {
        filler += 1;
        assert!(filler <= 32, "expected bounded Store channel");
    }
    assert!(filler >= 16);

    assert!(
        tokio::time::timeout(Duration::from_millis(30), runtime.persist_acks(&mut window))
            .await
            .is_err(),
        "persist_acks must pause on reserve() while Store channel is full"
    );
    // Cancellation before reserve() completes must leave ACK metadata intact.
    assert!(
        window
            .acknowledged
            .get(&exec.id)
            .is_some_and(Option::is_some),
        "cancelled persist_acks must not drop ACK metadata before enqueueing"
    );

    // Release the Store worker and finish via fatal(): the preserved ACK must commit.
    let _ = release_tx.send(());
    store.call(|_| Ok(())).await?;
    let (control, _) = watch::channel(Stop::Running);
    let (link, epoch, _socket) = {
        let mut connector = Connector::new(&hub, 2);
        let connect = connector.next(&control);
        let accept = async { enter(&peer, &identity).await };
        let (connected, socket) = tokio::join!(connect, accept);
        let (link, epoch) = connected?.ok_or("missing link")?;
        (link, epoch, socket?)
    };
    assert!(matches!(
        runtime
            .fatal(&control, Error::Revoked, Some((link, epoch, window)))
            .await,
        Err(Error::Revoked)
    ));
    store.close().await?;

    let (conn, _) = storage::open_existing(&state, storage::DEFAULT_MAX_PAGE_COUNT)?;
    let reopened = Store::start(conn).await?;
    let (state_col, acked): (String, i64) = reopened
        .call(move |conn| {
            Ok(conn.query_row(
                "SELECT state, acked_by_hub FROM execution_receipts WHERE execution_id = ?1",
                [exec.id.to_string()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?)
        })
        .await?;
    assert_eq!(state_col, "succeeded");
    assert_eq!(acked, 1);
    reopened.close().await?;
    drop((state, temp));
    Ok(())
}

#[tokio::test]
async fn shutdown_during_reconnect_persist_acks_preserves_drained_ack() -> TestResult {
    let Fixture {
        temp,
        state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let cwd = temp.0.join("work/cwd");
    let marker_a = temp.0.join("work/marker-a");
    let marker_b = temp.0.join("work/marker-b");
    let req_a = request(identity.history_id, &cwd, &marker_a, "printf a > {path}")?;
    let req_b = request(identity.history_id, &cwd, &marker_b, "printf b > {path}")?;
    let id_a = req_a.execution_id;
    let id_b = req_b.execution_id;
    let (control, _) = watch::channel(Stop::Running);
    let shutdown_control = control.clone();
    let runtime = Runtime::new(&store, executor, 2);
    async fn drive<T>(
        run: &mut std::pin::Pin<&mut impl std::future::Future<Output = Result<(), Error>>>,
        peer_step: impl std::future::Future<Output = TestResult<T>>,
    ) -> TestResult<T> {
        tokio::select! {
            status = run.as_mut() => Err(format!("runtime stopped early: {status:?}").into()),
            out = peer_step => out,
        }
    }
    tokio::time::timeout(Duration::from_secs(6), async {
        let mut run = std::pin::pin!(runtime.run_hub(&hub, control));
        let mut socket = drive(&mut run, async {
            let mut socket = enter(&peer, &identity).await?;
            ready(&mut socket).await?;
            send(&mut socket, BridgeMessage::ExecuteReq(req_a)).await?;
            send(&mut socket, BridgeMessage::ExecuteReq(req_b)).await?;
            let mut results = 0;
            while results < 2 {
                match pull(&mut socket).await? {
                    BridgeMessage::ExecuteAck(_) => {}
                    BridgeMessage::ExecuteRes(_) => results += 1,
                    other => return Err(format!("unexpected frame {other:?}").into()),
                }
            }
            Ok(socket)
        })
        .await?;
        // Deterministically drive Runtime::run() into End::Reconnect's persist_acks
        // (daemon.rs:186-210) parked on store.reserve() with ACK(B) still in
        // window.acknowledged — without sleeps or production test hooks:
        // 1. Park the Store worker in barrier 1, send ACK(A), wait until
        //    acknowledge(A) occupies Store slot 1, then enqueue barrier 2 behind it.
        let (entered1_tx, entered1_rx) = std::sync::mpsc::channel();
        let (release1_tx, release1_rx) = std::sync::mpsc::channel();
        assert!(store.try_enqueue(move |_| {
            let _ = entered1_tx.send(());
            let _ = release1_rx.recv();
        }));
        entered1_rx.recv_timeout(Duration::from_secs(2))?;
        drive(&mut run, async {
            acknowledge(&mut socket, id_a).await?;
            while store.queued_ops() == 0 {
                tokio::task::yield_now().await;
            }
            Ok(())
        })
        .await?;
        let (entered2_tx, entered2_rx) = std::sync::mpsc::channel();
        let (release2_tx, release2_rx) = std::sync::mpsc::channel();
        assert!(store.try_enqueue(move |_| {
            let _ = entered2_tx.send(());
            let _ = release2_rx.recv();
        }));
        // 2. Deliver ACK(B) + Close(1001) and wait for Node's Close reply so ACK(B)
        //    is guaranteed in link.inbound and link.outcome() == Some(End::Reconnect).
        drive(&mut run, async {
            acknowledge(&mut socket, id_b).await?;
            socket
                .send(Message::Close(Some(CloseFrame {
                    code: CloseCode::Away,
                    reason: "".into(),
                })))
                .await?;
            handshake::assert_close(&mut socket, u16::from(CloseCode::Away)).await
        })
        .await?;
        // 3. Synchronously (zero .await): release barrier 1, wait for barrier 2
        //    (confirming acknowledge(A) committed), verify A=acked & B=unacked,
        //    and saturate all 16 Store channel slots.
        let _ = release1_tx.send(());
        entered2_rx.recv_timeout(Duration::from_secs(2))?;
        let ro = rusqlite::Connection::open_with_flags(
            state.path().join("node.sqlite3"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let acked_a: i64 = ro.query_row(
            "SELECT acked_by_hub FROM execution_receipts WHERE execution_id = ?1",
            [id_a.to_string()],
            |row| row.get(0),
        )?;
        let acked_b: i64 = ro.query_row(
            "SELECT acked_by_hub FROM execution_receipts WHERE execution_id = ?1",
            [id_b.to_string()],
            |row| row.get(0),
        )?;
        drop(ro);
        assert_eq!(acked_a, 1, "acknowledge(A) must commit before barrier 2");
        assert_eq!(acked_b, 0, "acknowledge(B) must not be committed yet");
        let mut filler = 0usize;
        while store.try_enqueue(|_| {}) {
            filler += 1;
            assert!(filler <= 32, "expected bounded Store channel");
        }
        assert!(filler >= 16);
        // 4. Poll `run` directly (before Stop::Shutdown): session() finishes
        //    handle(A), exits at `while link.outcome().is_none()`, enters
        //    End::Reconnect, runs drain_acks (staging B), and parks on
        //    store.reserve().await with window.acknowledged[id_b] == Some(meta_b).
        assert!(
            futures_util::poll!(run.as_mut()).is_pending(),
            "run must park on End::Reconnect persist_acks store.reserve()"
        );
        // Trigger Stop::Shutdown and poll `run` again: shutdown(Some(...)) must
        // keep window and park on finish_connection's persist_acks store.reserve()
        // (reverting to shutdown(None) would resolve Ready(Ok(())) immediately).
        shutdown_control.send_replace(Stop::Shutdown);
        assert!(
            futures_util::poll!(run.as_mut()).is_pending(),
            "shutdown(Some(...)) must park on finish_connection persist_acks"
        );
        let _ = release2_tx.send(());
        run.await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await??;
    assert!(marker_a.exists() && marker_b.exists());
    store.close().await?;

    let (conn, _) = storage::open_existing(&state, storage::DEFAULT_MAX_PAGE_COUNT)?;
    let reopened = Store::start(conn).await?;
    for id in [id_a, id_b] {
        let (state_col, acked): (String, i64) = reopened
            .call(move |conn| {
                Ok(conn.query_row(
                    "SELECT state, acked_by_hub FROM execution_receipts WHERE execution_id = ?1",
                    [id.to_string()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?)
            })
            .await?;
        assert_eq!(state_col, "succeeded");
        assert_eq!(acked, 1);
    }
    let pending = reopened
        .call(|conn| storage::recovered_count(conn, now_ms()))
        .await?;
    assert_eq!(pending, 0);
    reopened.close().await?;
    drop((state, temp));
    Ok(())
}

#[tokio::test]
async fn local_close_timeout_still_drains_queued_receipt_ack() -> TestResult {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let temp = Temp::new();
    let state = LockedState::acquire(&temp.0.join("state"), true)?;
    let cwd = temp.0.join("work/cwd");
    fs::create_dir_all(&cwd)?;
    let settings = temp.settings()?;
    // Shrink peer SO_RCVBUF so stopping reads deterministically stalls Link's
    // writer in sink.send() past Link::close()'s 550ms close-drain timeout (outcome == None).
    let raw = tokio::net::TcpSocket::new_v4()?;
    raw.set_recv_buffer_size(4096)?;
    raw.bind("127.0.0.1:0".parse()?)?;
    let peer = raw.listen(8)?;
    let identity = Identity {
        hub_id: HubId::new(),
        history_id: HistoryId::new(),
        node_id: NodeId::new(),
        hub_url: efferian_protocol::parse_hub_base_url(
            &format!("http://{}", peer.local_addr()?),
            false,
        )?,
    };
    storage::create_staged(&state, &identity, settings.max_page_count)?;
    let (conn, _) = storage::open_existing(&state, settings.max_page_count)?;
    let store = Store::start(conn).await?;
    let hub = Hub::new(
        identity.clone(),
        format!("eff_{}.{}", identity.node_id, "a".repeat(64)).as_bytes(),
        false,
        None,
        None,
    )?;
    let executor = Executor::new(settings, state.path())?;

    let marker_a = temp.0.join("work/marker-a");
    let marker_b = temp.0.join("work/marker-b");
    let req_a = request(identity.history_id, &cwd, &marker_a, "sleep 5")?;
    let req_b = request(identity.history_id, &cwd, &marker_b, "printf b > {path}")?;
    let mut big_reqs = Vec::new();
    for idx in 0..5 {
        let marker = temp.0.join(format!("work/marker-big-{idx}"));
        let mut req = request(
            identity.history_id,
            &cwd,
            &marker,
            "dd if=/dev/zero bs=4096 count=128 2>/dev/null; dd if=/dev/zero bs=4096 count=128 >&2 2>/dev/null",
        )?;
        req.max_output_bytes = efferian_protocol::MAX_OUTPUT_BYTES;
        big_reqs.push(req);
    }
    let id_a = req_a.execution_id;
    let id_b = req_b.execution_id;
    let dup_a = req_a.clone();
    let (control, _) = watch::channel(Stop::Running);
    let concurrency = 4;
    let runtime = Runtime::new(&store, executor, concurrency);

    let exchange = async {
        let mut socket = enter(&peer, &identity).await?;
        ready(&mut socket).await?;
        send(&mut socket, BridgeMessage::ExecuteReq(req_a)).await?;
        send(&mut socket, BridgeMessage::ExecuteReq(req_b)).await?;
        let mut acked_a = false;
        let mut got_res_b = false;
        while !(acked_a && got_res_b) {
            match pull(&mut socket).await? {
                BridgeMessage::ExecuteAck(ack) if ack.execution_id == id_a => acked_a = true,
                BridgeMessage::ExecuteAck(_) => {}
                BridgeMessage::ExecuteRes(res) if res.execution_id == id_b => got_res_b = true,
                other => return Err(format!("unexpected frame {other:?}").into()),
            }
        }
        // Stop reading and trigger 5 x 1 MiB (~6.8 MiB base64 JSON > 4 MiB Linux
        // tcp_wmem max) receipts so Link::write deterministically stalls inside
        // sink.send(). At most 9 frames (5*2 - 1 popped by writer) remain queued
        // in Link::outbound (capacity 24).
        let big_count = big_reqs.len();
        for (idx, req) in big_reqs.into_iter().enumerate() {
            let id = req.execution_id;
            send(&mut socket, BridgeMessage::ExecuteReq(req)).await?;
            tokio::time::sleep(Duration::from_millis(70)).await;
            if idx + 1 < big_count {
                acknowledge(&mut socket, id).await?;
            }
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
        // Pre-fill outbound to [14..=23] (< 24), keeping inbound drained.
        let cap = link::capacity(concurrency);
        assert_eq!(cap, 24);
        for _ in 0..14 {
            send(&mut socket, BridgeMessage::ExecuteReq(dup_a.clone())).await?;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        // Feed 11 more duplicate ExecuteReq(A) (total [25..=34] > 24 -> guaranteed
        // link.send() failure exiting session()) followed by ReceiptAck(B) in one
        // flush (12 frames << 24 inbound cap -> zero inbound overflow), so ACK(B)
        // stays unread in link.inbound while Link::close() hits its 550ms close-drain timeout.
        let started_close = Instant::now();
        let dup_frame = encode_bridge_frame(&BridgeEnvelope {
            epoch: 1,
            message: BridgeMessage::ExecuteReq(dup_a),
        })?;
        let ack_frame = encode_bridge_frame(&BridgeEnvelope {
            epoch: 1,
            message: BridgeMessage::ReceiptAck(ReceiptAckPayload {
                execution_ids: vec![id_b],
            }),
        })?;
        let dup_text = std::str::from_utf8(&dup_frame)?.to_owned();
        for _ in 0..11 {
            socket.feed(Message::text(dup_text.clone())).await?;
        }
        socket
            .feed(Message::text(std::str::from_utf8(&ack_frame)?.to_owned()))
            .await?;
        socket.flush().await?;

        // Accept Node's reconnect after the 550ms close-drain timeout, keep the old
        // stalled socket alive until reconnect succeeds, then revoke.
        let mut second = enter(&peer, &identity).await?;
        assert!(
            started_close.elapsed() >= Duration::from_millis(250),
            "expected local Link::close() timeout before reconnect"
        );
        drop(socket);
        let BridgeMessage::RosterSync(_) = pull(&mut second).await? else {
            return Err("expected RosterSync on reconnect".into());
        };
        revoke(&mut second).await
    };

    let (status, peer_res) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(runtime.run_hub(&hub, control), exchange)
    })
    .await?;
    peer_res?;
    assert!(matches!(status, Err(Error::Revoked)));
    assert!(marker_b.exists());
    store.close().await?;

    // Reopen fresh DB: B must have been drained and persisted as acked_by_hub = 1
    // despite Link::close() timing out with outcome == None.
    let (conn, _) = storage::open_existing(&state, storage::DEFAULT_MAX_PAGE_COUNT)?;
    let reopened = Store::start(conn).await?;
    let (state_col, acked): (String, i64) = reopened
        .call(move |conn| {
            Ok(conn.query_row(
                "SELECT state, acked_by_hub FROM execution_receipts WHERE execution_id = ?1",
                [id_b.to_string()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?)
        })
        .await?;
    assert_eq!(state_col, "succeeded");
    assert_eq!(acked, 1);
    reopened.close().await?;
    drop((state, temp));
    Ok(())
}

#[tokio::test]
async fn duplicate_execute_req_does_not_replay_expired_in_flight_receipt() -> TestResult {
    let Fixture {
        temp,
        state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let cwd = temp.0.join("work/cwd");
    let marker = temp.0.join("work/marker");
    let req = request(identity.history_id, &cwd, &marker, "printf dup > {path}")?;
    let exec = ExecutionIdentity::from(&req);
    let expired_at = now_ms() - RESERVED_TTL_MS - 5_000;
    let mut completed = Completed::new(exec, TerminalExecutionState::Succeeded, true, None);
    completed.metadata.finished_at_ms = now_ms();
    store
        .call(move |conn| storage::insert_running(conn, exec.id, exec.key, expired_at, RUNTIME_MS))
        .await?;

    let mut runtime = Runtime::new(&store, executor, 2);
    let mut window = Window::default();
    // Occupy only 1 of 3 window slots so window credit is available for replay.
    window.in_flight.insert(
        exec.id,
        Flight {
            frames: 1,
            metadata: completed.metadata.clone(),
            durable: true,
            sent_at: MonotonicClock::now()?,
        },
    );
    assert!(
        runtime
            .pending
            .insert(completed, Backing::Running, expired_at)
    );

    let (control, _) = watch::channel(Stop::Running);
    let (link, epoch, mut socket) = {
        let mut connector = Connector::new(&hub, 2);
        let connect = connector.next(&control);
        let accept = async { enter(&peer, &identity).await };
        let (connected, socket) = tokio::join!(connect, accept);
        let (link, epoch) = connected?.ok_or("missing link")?;
        (link, epoch, socket?)
    };

    // Exact duplicate ExecuteReq after TTL must NOT replay the expired receipt
    // or consume extra window frames, while keeping the in-flight entry intact.
    runtime
        .execute(&link, epoch, req, &control, &mut window)
        .await?;
    assert_eq!(window.in_flight.len(), 1);
    assert_eq!(window.in_flight[&exec.id].frames, 1);

    let peer_task = async {
        acknowledge(&mut socket, exec.id).await?;
        // Node must close without sending any replayed ExecuteRes.
        handshake::assert_close(&mut socket, u16::from(CloseCode::Away)).await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    };
    let (finish_res, peer_res) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(runtime.finish_connection(link, epoch, window), peer_task)
    })
    .await?;
    peer_res?;
    finish_res?;

    let acked: i64 = store
        .call(move |conn| {
            Ok(conn.query_row(
                "SELECT acked_by_hub FROM execution_receipts WHERE execution_id = ?1",
                [exec.id.to_string()],
                |row| row.get(0),
            )?)
        })
        .await?;
    assert_eq!(acked, 1);
    assert!(!marker.exists());
    store.close().await?;
    drop((state, temp));
    Ok(())
}
