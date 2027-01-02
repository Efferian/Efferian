use super::*;

#[tokio::test]
async fn local_stop_checks_memory_even_without_any_rows_on_disk() -> TestResult {
    use efferian_protocol::local::Reason;
    let fixture = Fixture::start().await?;
    let mut runtime = Runtime::new(&fixture.store, fixture.executor, 4);
    let mut window = Window::default();
    let execution = ExecutionIdentity {
        id: ExecutionId::new(),
        key: fixture_key(fixture.identity.history_id),
    };
    let completed = move || Completed::failure(execution, error_codes::NODE_BUSY, false);
    runtime.reserving = Some(execution);
    assert_eq!(runtime.idle(&window), Err(Reason::Busy));
    runtime.reserving = None;
    let task = runtime.jobs.spawn(async move { completed() });
    while !task.is_finished() {
        tokio::task::yield_now().await;
    }
    assert_eq!(runtime.idle(&window), Err(Reason::Busy));
    runtime
        .jobs
        .join_next()
        .await
        .ok_or("lost completed job")??;
    for backing in [
        Backing::Volatile,
        Backing::Terminal,
        Backing::Settled,
        Backing::Running,
    ] {
        assert!(runtime.pending.insert(completed(), backing, 0));
        assert_eq!(runtime.idle(&window), Err(Reason::ReceiptsPending));
        runtime.pending.remove(execution.id);
    }
    window.snapshot = Some(Snapshot {
        memory: Default::default(),
        now: now_ms(),
        recovered_cursor: i64::MIN,
        recovered: 0,
        skip_ids: Default::default(),
    });
    assert_eq!(runtime.idle(&window), Err(Reason::ReceiptsPending));
    window.snapshot = None;
    window.in_flight.insert(
        execution.id,
        Flight {
            frames: 1,
            durable: true,
            metadata: completed().metadata,
            sent_at: MonotonicClock::now()?,
        },
    );
    assert_eq!(runtime.idle(&window), Err(Reason::ReceiptsPending));
    window.in_flight.clear();
    window.acknowledged.insert(execution.id, None);
    assert_eq!(runtime.idle(&window), Err(Reason::ReceiptsPending));
    window.acknowledged.clear();
    assert_eq!(runtime.idle(&window), Ok(()));
    drop(runtime);
    fixture.store.close().await?;
    Ok(())
}

#[tokio::test]
async fn timeout_after_a_full_day_and_cleanup_can_still_replay_and_commit() -> TestResult {
    let Fixture {
        temp,
        state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let mut runtime = Runtime::new(&store, executor, 1);
    let now = now_ms();
    let started = now - 86_400_000 - 5_000;
    let id = ExecutionId::new();
    let key = fixture_key(identity.history_id);
    let expires_at_ms = store
        .call(move |conn| storage::insert_running(conn, id, key, started, 86_400_000))
        .await?;
    let (stop, _) = watch::channel(Stop::Running);
    let (_, started_rx) = oneshot::channel();
    runtime.active.insert(
        id,
        Active {
            key,
            started_at_ms: started,
            expires_at_ms,
            stop,
            started: started_rx,
        },
    );
    let result = Completed::new(
        ExecutionIdentity { id, key },
        TerminalExecutionState::TimedOut,
        true,
        Some(error_codes::DEADLINE_EXCEEDED),
    );
    assert!(runtime.take_completed(Ok(result)).is_none());
    assert_eq!(expires_at_ms, now + 25_000 + 86_400_000);
    assert!(runtime.pending.expired(expires_at_ms - 1).is_empty());
    for instant in [expires_at_ms, expires_at_ms + 1] {
        assert_eq!(runtime.pending.expired(instant), [(id, true)]);
    }

    let task = tokio::spawn(async move {
        let mut socket = enter(&peer, &identity).await?;
        assert!(matches!(
            pull(&mut socket).await?,
            BridgeMessage::RosterSync(roster) if roster.pending_receipt_count == 1
        ));
        let BridgeMessage::ExecuteRes(receipt) = pull(&mut socket).await? else {
            return Err("missing delayed receipt".into());
        };
        assert_eq!(receipt.execution_id, id);
        assert_eq!(receipt.request_key, key);
        assert_eq!(receipt.state, TerminalExecutionState::TimedOut);
        assert_eq!(
            receipt.error_code.as_deref(),
            Some(error_codes::DEADLINE_EXCEEDED)
        );
        acknowledge(&mut socket, id).await?;
        assert!(matches!(
            pull(&mut socket).await?,
            BridgeMessage::SyncComplete(_)
        ));
        revoke(&mut socket).await
    });
    let (control, _) = watch::channel(Stop::Running);
    let status =
        tokio::time::timeout(Duration::from_secs(5), runtime.run_hub(&hub, control)).await?;
    task.await??;
    assert!(matches!(status, Err(Error::Revoked)));
    let confirmed = store
        .call(move |conn| {
            Ok(conn.query_row(
                "SELECT state='timed_out' AND acked_by_hub=1 AND expires_at_ms<?2
             FROM execution_receipts WHERE execution_id=?1",
                rusqlite::params![id.to_string(), expires_at_ms],
                |row| row.get::<_, bool>(0),
            )?)
        })
        .await?;
    assert!(confirmed);
    store.close().await?;
    drop((state, temp));
    Ok(())
}

#[tokio::test]
async fn the_encoder_uses_one_frame_while_the_hub_can_hold_three_receipts() -> TestResult {
    let Fixture {
        temp,
        state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let mut runtime = Runtime::new(&store, executor, 1);
    let (control, _) = watch::channel(Stop::Running);
    let mut connector = Connector::new(&hub, 1);
    let (connection, socket) = tokio::join!(connector.next(&control), enter(&peer, &identity));
    let (old, _) = connection?.ok_or("missing link")?;
    // Keep an old writer's slot across reconnection. There is only one output
    // cache, so the new epoch must wait for that final buffer to be released.
    let held = old.receipt_slot.clone().try_acquire_owned()?;
    drop((old, socket?));
    let (connection, socket) =
        tokio::join!(connector.next(&control), enter_at(&peer, &identity, 2));
    let (link, epoch) = connection?.ok_or("missing reconnect")?;
    let mut socket = socket?;
    let mut window = Window::default();
    let mut ids = Vec::new();
    for _ in 0..=RECEIPT_WINDOW {
        let id = ExecutionId::new();
        let key = fixture_key(identity.history_id);
        let result = Completed::with_fixture_stdout(id, key, 1024 * 1024);
        assert!(runtime.pending.insert(result, Backing::Running, i64::MAX));
        ids.push(id);
    }
    assert!(runtime.pump(&link, epoch, &mut window).await?);
    assert!(window.in_flight.is_empty());
    drop(held);

    for (index, id) in ids.into_iter().take(RECEIPT_WINDOW).enumerate() {
        // This current-thread runtime cannot drain the first frame until
        // pull() is polled. A second pump must not queue another frame.
        runtime.pump(&link, epoch, &mut window).await?;
        assert_eq!(link.receipt_slot.available_permits(), 0);
        runtime.pump(&link, epoch, &mut window).await?;
        assert_eq!(window.in_flight.len(), index + 1);
        let BridgeMessage::ExecuteRes(receipt) = pull_at(&mut socket, epoch).await? else {
            return Err("missing full-size receipt".into());
        };
        assert_eq!(receipt.execution_id, id);
        let output = receipt.decode_and_validate_output(1024 * 1024)?;
        assert_eq!(output.stdout.len(), 1024 * 1024);
        assert!(output.stdout.iter().all(|&b| b == b'x'));
        drop(tokio::time::timeout(Duration::from_secs(2), link.receipt_slot.acquire()).await??);
    }
    assert!(!window.has_credit());
    assert_eq!(link.receipt_slot.available_permits(), 1);
    drop((socket, link));
    store.close().await?;
    drop((state, temp));
    Ok(())
}
