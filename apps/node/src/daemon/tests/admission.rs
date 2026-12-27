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
    let marker = temp.0.join("work/forbidden");
    let request = request(
        identity.history_id,
        &temp.0.join("work/cwd"),
        &marker,
        "touch {path}",
    )?;
    let id = request.execution_id;
    let key = request.request_key;
    let check = async {
        let mut first = enter(&peer, &identity).await?;
        ready(&mut first).await?;
        let blocker = rusqlite::Connection::open(state.path().join("node.sqlite3"))?;
        blocker.execute_batch("BEGIN IMMEDIATE")?;
        send(&mut first, BridgeMessage::ExecuteReq(request)).await?;
        // A read can still finish. Wait until the writer has actually queued
        // the reservation and is waiting to acquire the SQLite write lock.
        loop {
            let probe =
                tokio::time::timeout(Duration::from_millis(50), store.call(|_| Ok(()))).await;
            let Ok(outcome) = probe else { break };
            outcome?;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        first.send(close(BRIDGE_CLOSE_SUPERSEDED)).await?;
        handshake::assert_close(&mut first, BRIDGE_CLOSE_SUPERSEDED).await?;
        blocker.execute_batch("ROLLBACK")?;
        let mut second = enter(&peer, &identity).await?;
        assert!(
            matches!(pull(&mut second).await?, BridgeMessage::RosterSync(roster) if
            roster.pending_receipt_count == 1 && roster.active_execution_ids.is_empty())
        );
        let BridgeMessage::ExecuteRes(receipt) = pull(&mut second).await? else {
            return Err("missing refusal for a cancelled reservation".into());
        };
        assert_eq!(receipt.execution_id, id);
        assert_eq!(receipt.request_key, key);
        assert_eq!(receipt.state, TerminalExecutionState::Failed);
        assert_eq!(
            receipt.error_code.as_deref(),
            Some(error_codes::NODE_WS_BACKPRESSURE)
        );
        assert!(!receipt.effect_may_have_occurred);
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
