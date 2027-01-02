use efferian_protocol::local::LocalId;

use super::*;

#[tokio::test]
async fn local_freeze_drains_receipts_and_changes_owner_without_reopening() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let (storage, runtime) = f.start()?;
    let request = RequestId::new();
    let accepted = storage.invoke(f.request(request)).await?;
    let first = LocalId::new();
    let second = LocalId::new();
    storage.freeze_admission(first)?;
    assert!(!storage.verified_freeze(first));
    assert!(!storage.admission_open());
    assert!(!storage.verify_quiescent(first).await?);
    assert!(!storage.verified_freeze(first));
    assert!(matches!(
        storage.invoke(f.request(RequestId::new())).await,
        Err(WriteError::Storage(StorageError::AdmissionClosed))
    ));
    let ack = efferian_protocol::ExecuteAckPayload {
        execution_id: accepted.execution_id,
        started_at_ms: 0,
    };
    assert!(storage.apply_execute_ack(f.node, 1, ack).await?);
    assert!(!storage.verify_quiescent(first).await?);
    let receipt = f.receipt(
        accepted.execution_id,
        request,
        TerminalExecutionState::Failed,
    );
    storage.apply_receipt(receipt).await?;
    assert!(storage.verify_quiescent(first).await?);
    assert!(storage.verified_freeze(first));
    assert!(storage.resume_admission(second).is_err());
    assert!(storage.freeze_admission(second).is_err());
    let (release, blocker) = pause_writer(&storage).await?;
    let mut stale = Box::pin(storage.verify_quiescent(first));
    assert!(poll!(stale.as_mut()).is_pending());
    storage.refreeze_admission(first, second)?;
    assert!(!storage.verified_freeze(first));
    assert!(!storage.verified_freeze(second));
    assert!(storage.verify_quiescent(first).await.is_err());
    assert!(storage.resume_admission(first).is_err());
    assert!(!storage.admission_open());
    let mut current = Box::pin(storage.verify_quiescent(second));
    assert!(poll!(current.as_mut()).is_pending());
    release.send(()).map_err(|()| "writer stopped")?;
    blocker.await?;
    assert!(stale.await.is_err());
    assert!(current.await?);
    assert!(storage.verified_freeze(second));
    storage.resume_admission(second)?;
    assert!(!storage.verified_freeze(second));
    assert!(storage.admission_open());
    storage.invoke(f.request(RequestId::new())).await?;
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn local_barrier_waits_for_the_committed_non_delivery_result() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let (storage, runtime) = f.start()?;
    let id = storage
        .invoke(f.request(RequestId::new()))
        .await?
        .execution_id;
    let (release, blocker) = pause_writer(&storage).await?;
    let (sent, dispatching) = oneshot::channel();
    let (finish, wait) = oneshot::channel();
    let mut dispatch = Box::pin(storage.execute_work(0, move |tx| {
        tx.stage_dispatch(id, move |_, _| {
            let _ = sent.send(());
            let _ = wait.blocking_recv();
            Ok(Some(efferian_protocol::error_codes::NODE_WS_BACKPRESSURE))
        });
        Ok::<_, WriteTxError<Infallible>>(())
    }));
    assert!(poll!(dispatch.as_mut()).is_pending());
    let attempt = LocalId::new();
    storage.freeze_admission(attempt)?;
    let mut barrier = Box::pin(storage.verify_quiescent(attempt));
    assert!(poll!(barrier.as_mut()).is_pending());
    release.send(()).map_err(|()| "writer stopped")?;
    blocker.await?;
    tokio::time::timeout(TIMEOUT, dispatching).await??;
    assert!(poll!(barrier.as_mut()).is_pending());
    finish
        .send(())
        .map_err(|()| "writer stopped before dispatch")?;
    assert!(tokio::time::timeout(TIMEOUT, barrier).await??);
    dispatch.await?;
    let state: String = storage
        .read_snapshot(move |conn| {
            conn.query_row(
                "SELECT state FROM executions WHERE execution_id = ?1",
                [id.to_string()],
                |row| row.get(0),
            )
            .map_err(StorageError::from)
        })
        .await?;
    assert_eq!(state, "failed");
    assert!(!storage.has_active_executions());
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn local_barrier_can_be_withdrawn_while_work_capacity_is_exhausted() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let (storage, runtime) = f.start()?;
    let (release, blocker) = pause_writer(&storage).await?;
    let mut queued = Vec::new();
    for _ in 0..256 {
        let mut work = Box::pin(storage.execute_work(0, |_| Ok::<_, WriteTxError<Infallible>>(())));
        assert!(poll!(work.as_mut()).is_pending());
        queued.push(work);
    }
    let attempt = LocalId::new();
    storage.freeze_admission(attempt)?;
    let mut barrier = Box::pin(storage.verify_quiescent(attempt));
    assert!(poll!(barrier.as_mut()).is_pending());
    storage.resume_admission(attempt)?;
    release.send(()).map_err(|()| "writer stopped")?;
    blocker.await?;
    for work in queued {
        work.await?;
    }
    assert!(tokio::time::timeout(TIMEOUT, barrier).await?.is_err());
    assert!(storage.admission_open());
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn local_barrier_requires_successful_publication_and_dispatch_even_after_commit() -> TestResult
{
    for hook_failure in [false, true] {
        let f = Fixture::create(StorageConfig::default())?;
        let (storage, runtime) = f.start()?;
        let (release, blocker) = pause_writer(&storage).await?;
        let (committed, dispatching) = oneshot::channel();
        let (finish, wait) = oneshot::channel();
        let mut neighbor = Box::pin(storage.execute_work(0, move |tx| {
            tx.conn()
                .execute("UPDATE hub_meta SET updated_at_ms = 13", [])?;
            if hook_failure {
                tx.on_commit(|| assert_eq!(1, 0, "simulated publication failure"));
            }
            tx.stage_dispatch(ExecutionId::new(), move |_, _| {
                let _ = committed.send(());
                let _ = wait.blocking_recv();
                if hook_failure {
                    Ok(None)
                } else {
                    Err(StorageError::ActorStopped)
                }
            });
            Ok::<_, WriteTxError<Infallible>>(())
        }));
        assert!(poll!(neighbor.as_mut()).is_pending());
        let attempt = LocalId::new();
        storage.freeze_admission(attempt)?;
        let mut barrier = Box::pin(storage.verify_quiescent(attempt));
        assert!(poll!(barrier.as_mut()).is_pending());
        release.send(()).map_err(|()| "writer stopped")?;
        blocker.await?;
        tokio::time::timeout(TIMEOUT, dispatching).await??;
        let time = storage
            .read_snapshot(|conn| {
                conn.query_row("SELECT updated_at_ms FROM hub_meta", [], |row| {
                    row.get::<_, i64>(0)
                })
                .map_err(StorageError::from)
            })
            .await?;
        assert_eq!(time, 13);
        assert!(poll!(barrier.as_mut()).is_pending());
        finish
            .send(())
            .map_err(|()| "writer stopped before dispatch")?;
        neighbor.await?; // Regular clients still see the committed result.
        assert!(tokio::time::timeout(TIMEOUT, barrier).await?.is_err());
        tokio::time::timeout(TIMEOUT, runtime.wait_stopped()).await?;
        assert!(!storage.admission_open());
        assert!(matches!(
            runtime.shutdown().await,
            ShutdownReport::Failed(StorageError::ActorStopped)
        ));
    }
    Ok(())
}

#[tokio::test]
async fn local_shutdown_observes_the_checkpoint_under_the_sidecar_and_propagates_marker_errors()
-> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let (storage, runtime) = f.start()?;
    let dir = f.dir.clone();
    let report = runtime
        .shutdown_with(move |report| {
            assert!(matches!(report, ShutdownReport::Complete));
            assert!(matches!(
                acquire_state_lock(&dir),
                Err(StorageError::Platform(PlatformError::LockContended { .. }))
            ));
            Err(StorageError::QuiescenceUnknown)
        })
        .await;
    assert!(matches!(
        report,
        ShutdownReport::Failed(StorageError::QuiescenceUnknown)
    ));
    assert!(!storage.admission_open());
    drop(acquire_state_lock(&f.dir)?);
    Ok(())
}

#[tokio::test]
async fn local_shutdown_completes_the_marker_after_its_awaiter_disappears() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let (storage, runtime) = f.start()?;
    let (release, blocker) = pause_writer(&storage).await?;
    let (record, recorded) = oneshot::channel();
    let mut shutdown = Box::pin(runtime.shutdown_with(move |report| {
        let _ = record.send(matches!(report, ShutdownReport::Complete));
        Ok(())
    }));
    assert!(poll!(shutdown.as_mut()).is_pending());
    drop(shutdown);
    release.send(()).map_err(|()| "writer stopped")?;
    blocker.await?;
    assert!(tokio::time::timeout(TIMEOUT, recorded).await??);
    Ok(())
}

#[tokio::test]
async fn local_barrier_does_not_retry_an_earlier_unknown_commit() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let (storage, runtime) = f.start()?;
    let principal = f.principal;
    let (ready, entered) = oneshot::channel();
    let (release, blocked) = oneshot::channel();
    let mut bad = Box::pin(storage.execute_work(0, move |tx| {
        tx.conn().execute_batch("PRAGMA defer_foreign_keys = ON")?;
        seed_token(
            tx.conn(),
            TokenId::new_user_or_agent(),
            PrincipalId::new_user(),
            principal,
        )?;
        let _ = ready.send(());
        let _ = blocked.blocking_recv();
        Ok::<_, WriteTxError<Infallible>>(())
    }));
    assert!(poll!(bad.as_mut()).is_pending());
    tokio::time::timeout(TIMEOUT, entered).await??;
    let attempt = LocalId::new();
    storage.freeze_admission(attempt)?;
    let mut barrier = Box::pin(storage.verify_quiescent(attempt));
    assert!(poll!(barrier.as_mut()).is_pending());
    release.send(()).map_err(|()| "writer stopped")?;
    assert!(matches!(bad.await, Err(WriteError::CommitOutcomeUnknown)));
    assert!(tokio::time::timeout(TIMEOUT, barrier).await?.is_err());
    assert!(!storage.verified_freeze(attempt));
    assert!(storage.verify_quiescent(attempt).await.is_err());
    storage.resume_admission(attempt)?;
    let next = LocalId::new();
    storage.freeze_admission(next)?;
    assert!(storage.verify_quiescent(next).await?);
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn local_barrier_distinguishes_savepoint_rejection_from_rollback_of_its_batch() -> TestResult
{
    let f = Fixture::create(StorageConfig::default())?;
    let (storage, runtime) = f.start()?;
    for rollback in [false, true] {
        let (release, blocker) = pause_writer(&storage).await?;
        let mut bad = Box::pin(storage.execute_work(0, move |tx| {
            if rollback {
                tx.conn()
                    .execute_batch("INSERT INTO missing_table VALUES(1)")?;
            }
            Err::<(), _>(WriteTxError::Domain("rejected"))
        }));
        assert!(poll!(bad.as_mut()).is_pending());
        let attempt = LocalId::new();
        storage.freeze_admission(attempt)?;
        let mut barrier = Box::pin(storage.verify_quiescent(attempt));
        assert!(poll!(barrier.as_mut()).is_pending());
        release.send(()).map_err(|()| "writer stopped")?;
        blocker.await?;
        if rollback {
            assert!(matches!(bad.await, Err(WriteError::PreCommitAborted)));
            assert!(barrier.await.is_err());
        } else {
            assert!(matches!(bad.await, Err(WriteError::Domain("rejected"))));
            assert!(barrier.await?);
        }
        storage.resume_admission(attempt)?;
    }
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}
