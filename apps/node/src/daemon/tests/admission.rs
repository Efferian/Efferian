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
        args: vec![],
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
    store
        .call(move |conn| storage::insert_running(conn, exec.id, exec.key, started))
        .await?;
    let completed = Completed::new(exec, TerminalExecutionState::Succeeded, true, None);
    let metadata = completed.metadata.clone();
    let expires = started.saturating_add(storage::UNACKED_TTL_MS);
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
    let (req_a, marker_a) = reservation_request(&temp, &identity)?;
    let (req_b, marker_b) = reservation_request(&temp, &identity)?;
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
