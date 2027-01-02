use efferian_client::{HubClient, NodeToken};
use efferian_protocol::local::LocalId;
use tokio::sync::oneshot;

use super::*;
use crate::storage::StorageClock;

const LIMIT: Duration = Duration::from_secs(3);

impl Fixture {
    // Keep the real writer side of the session alive, but pause delivery at
    // the consumer of the same bounded queue used by the commit path.
    fn hold_outbox(&self, node: NodeId) -> (mpsc::Sender<Outgoing>, mpsc::Receiver<Outgoing>) {
        let (sender, receiver) = mpsc::channel(1);
        let mut registry = self.live.shared.registry();
        let socket = &mut registry.nodes.get_mut(&node).unwrap().socket;
        (std::mem::replace(&mut socket.outgoing, sender), receiver)
    }

    async fn wait_for_sockets(&self, count: usize) -> TestResult {
        tokio::time::timeout(LIMIT, async {
            while self.live.shared.registry().sockets.len() != count {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        Ok(())
    }
}

#[tokio::test]
async fn terminal_sql_cannot_hide_a_queued_or_sending_frame() -> TestResult {
    let f = Fixture::start().await?;
    let (node, token) = f.enrollment("held-frame").await?;
    let tool = f.tool(node).await?;
    let (_socket, epoch) = f.ready_socket(node, &token).await?;
    let expected = Some((node, epoch));
    let (_writer, mut outbox) = f.hold_outbox(node);
    let job = f.dispatch(&tool, epoch).await?;
    assert_eq!(
        f.live.try_send_execute(tool.frame(epoch, job)?),
        Err(NodeSendError::Full)
    );
    f.hub.clock.set(f.hub.clock.wall_now_ms() + 60_000);
    let storage = &f.hub.state.storage;
    storage
        .execute_work(0, |tx| {
            assert_eq!(tx.expire_deadlines(1)?, 1);
            Ok::<_, WriteTxError<Infallible>>(())
        })
        .await?;
    assert_eq!(f.state(job).await?.state, "unknown");
    let attempt = LocalId::new();
    storage.freeze_admission(attempt)?;
    assert!(storage.verify_quiescent(attempt).await?);
    assert_eq!(f.live.freeze(expected), Err(Reason::DispatchPending));
    let frame = outbox.try_recv()?;
    assert!(outbox.is_empty());
    assert_eq!(f.live.freeze(expected), Err(Reason::DispatchPending));
    drop(frame);
    assert_eq!(f.live.freeze(expected), Ok(Some(1)));
    assert_eq!(
        f.live.try_send_execute(tool.frame(epoch, job)?),
        Err(NodeSendError::Closed)
    );
    // Control traffic can still pass, but cannot bypass dispatch accounting.
    let execute = decode_bridge_frame(tool.frame(epoch, job)?.bytes(), BridgeReceiver::Node)?;
    {
        let registry = f.live.shared.registry();
        let socket = &registry.nodes[&node].socket;
        assert_eq!(
            socket.enqueue(epoch, execute.message, None),
            Err(NodeSendError::Closed)
        );
    }
    assert!(outbox.is_empty());
    f.live.resume();
    storage.resume_admission(attempt)?;
    let next = f.dispatch(&tool, epoch).await?;
    drop(outbox.try_recv()?);
    assert_eq!(f.live.freeze(expected), Ok(Some(2)));
    f.live.resume();
    f.live
        .shared
        .registry()
        .nodes
        .get_mut(&node)
        .unwrap()
        .enqueued = u64::MAX;
    assert_eq!(
        f.live.try_send_execute(tool.frame(epoch, next)?),
        Err(NodeSendError::Full)
    );
    assert!(outbox.is_empty());
    assert_eq!(f.live.freeze(expected), Err(Reason::VerificationFailed));
    Ok(())
}

#[tokio::test]
async fn receipt_guard_lasts_until_the_ack_is_sent_and_freeze_preserves_ack_delivery() -> TestResult
{
    let f = Fixture::start().await?;
    let (node, token) = f.enrollment("held-ack").await?;
    let tool = f.tool(node).await?;
    let (mut socket, epoch) = f.ready_socket(node, &token).await?;
    let expected = Some((node, epoch));
    let job = f.dispatch(&tool, epoch).await?;
    job.dispatched(&mut socket, epoch).await?;
    let (writer, mut outbox) = f.hold_outbox(node);
    send(&mut socket, epoch, job.terminal()).await?;
    let ack = tokio::time::timeout(LIMIT, outbox.recv())
        .await?
        .ok_or("missing ACK")?;
    assert_eq!(f.state(job).await?.state, "succeeded");
    assert_eq!(f.live.freeze(expected), Err(Reason::ReceiptsPending));
    drop(ack);
    f.live
        .shared
        .registry()
        .nodes
        .get_mut(&node)
        .unwrap()
        .socket
        .outgoing = writer;
    assert_eq!(f.live.freeze(expected), Ok(Some(1)));
    send(&mut socket, epoch, job.terminal()).await?;
    job.acknowledged(&mut socket, epoch).await?;

    // Drop before persisting the ACK. The same credential can replay that
    // receipt during the new sync, with a fresh per-session dispatch count.
    drop(socket);
    f.wait_for_sockets(0).await?;
    assert!(matches!(
        f.upgrade(&token).await?,
        Err(StatusCode::SERVICE_UNAVAILABLE)
    ));
    f.live.resume();
    let mut socket = f.connect(&token).await?;
    let fresh = hello(&mut socket).await?.session_epoch;
    assert_eq!(fresh, epoch + 1);
    roster_with_cap(&mut socket, fresh, vec![], 4, 1).await?;
    send(&mut socket, fresh, job.terminal()).await?;
    job.acknowledged(&mut socket, fresh).await?;
    complete(&mut socket, fresh).await?;
    f.ready(node, fresh).await?;
    assert_eq!(f.state(job).await?.finished, 1);
    assert_eq!(f.live.freeze(Some((node, fresh))), Ok(Some(0)));
    f.live.resume();
    let next = f.dispatch(&tool, fresh).await?;
    next.dispatched(&mut socket, fresh).await?;
    Ok(())
}

#[tokio::test]
async fn frozen_registration_rejects_reconnect_and_reopens_only_the_owned_node() -> TestResult {
    let f = Fixture::start().await?;
    let (node, token) = f.enrollment("managed").await?;
    let (other_node, other) = f.enrollment("another").await?;
    let tool = f.tool(node).await?;
    assert!(!f.live.idle());
    assert_eq!(f.live.freeze(Some((node, 1))), Err(Reason::NodeUnavailable));
    assert_eq!(f.live.freeze(None), Ok(None));
    assert!(f.live.idle());
    assert!(matches!(
        f.upgrade("invalid").await?,
        Err(StatusCode::UNAUTHORIZED)
    ));
    let endpoint = f
        .url
        .strip_suffix("/v1/bridge/connect")
        .ok_or("missing route")?;
    let client = HubClient::builder(endpoint.replacen("ws://", "http://", 1))
        .hub_id(*f.hub.state.storage.hub_id())
        .history_id(*f.hub.state.storage.history_id())
        .build()?;
    let Err(error) = client.bridge_connect(&NodeToken::new(&token)?).await else {
        return Err("frozen bridge accepted an upgrade".into());
    };
    assert_eq!(error.status(), Some(StatusCode::SERVICE_UNAVAILABLE));
    let problem = error.problem().ok_or("missing overload problem")?;
    assert_eq!(problem.code, efferian_protocol::error_codes::OVERLOADED);
    assert!(problem.retryable);
    assert_eq!(f.epoch(node).await?, 0);
    assert!(f.live.shared.registry().reconnect.is_empty());
    f.live.reopening(Some(node));
    assert!(matches!(
        f.upgrade(&other).await?,
        Err(StatusCode::SERVICE_UNAVAILABLE)
    ));
    let mut socket = f.connect(&token).await?;
    let epoch = hello(&mut socket).await?.session_epoch;
    let expected = Some((node, epoch));
    roster(&mut socket, epoch, vec![]).await?;
    assert_eq!(f.live.freeze(expected), Err(Reason::NodeUnavailable));
    complete(&mut socket, epoch).await?;
    f.ready(node, epoch).await?;
    let unadmitted = Job {
        id: ExecutionId::new(),
        key: f.key(),
    };
    assert_eq!(
        f.live.try_send_execute(tool.frame(epoch, unadmitted)?),
        Err(NodeSendError::Closed)
    );
    assert_eq!(f.live.freeze(None), Err(Reason::NodeUnavailable));
    assert_eq!(
        f.live.freeze(Some((other_node, epoch))),
        Err(Reason::NodeUnavailable)
    );
    assert_eq!(
        f.live.freeze(Some((node, epoch + 1))),
        Err(Reason::NodeUnavailable)
    );
    assert_eq!(f.live.freeze(expected), Ok(Some(0)));
    assert!(f.live.unchanged(expected));
    let mut lost = std::pin::pin!(f.live.session_lost(node, epoch));
    assert!(poll!(lost.as_mut()).is_pending());
    drop(socket);
    tokio::time::timeout(LIMIT, lost).await?;
    assert!(!f.live.unchanged(expected));
    assert!(matches!(
        f.upgrade(&token).await?,
        Err(StatusCode::SERVICE_UNAVAILABLE)
    ));
    f.wait_for_sockets(0).await?;
    f.live.resume();
    let (mut socket, fresh) = f.ready_socket(node, &token).await?;
    assert_eq!(fresh, epoch + 1);
    let (another, _) = f.ready_socket(other_node, &other).await?;
    assert_eq!(
        f.live.freeze(Some((node, fresh))),
        Err(Reason::NodeUnavailable)
    );
    drop(another);
    f.wait_for_sockets(1).await?;
    assert_eq!(f.live.freeze(Some((node, fresh))), Ok(Some(0)));
    let (status, _) = f
        .hub
        .request_admin(Method::POST, &format!("/v1/nodes/{node}/revoke"), None)
        .await?;
    assert_eq!(status, StatusCode::NO_CONTENT);
    tokio::time::timeout(LIMIT, f.live.session_lost(node, fresh)).await?;
    assert_eq!(close_code(&mut socket).await?, BRIDGE_CLOSE_NODE_REVOKED);
    assert!(matches!(
        f.upgrade(&token).await?,
        Err(StatusCode::UNAUTHORIZED)
    ));
    Ok(())
}

#[tokio::test]
async fn post_upgrade_temporary_refusal_is_retryable_and_does_not_change_epoch() -> TestResult {
    let f = Fixture::start().await?;
    let (node, token) = f.enrollment("after-upgrade").await?;
    let storage = &f.hub.state.storage;
    let (release, writer) = pause_writer(storage).await?;
    let mut peer = f.connect(&token).await?;
    wait_for_queue(storage, 1).await?;
    assert_eq!(f.live.freeze(None), Err(Reason::NodeUnavailable));
    // Exercise the guard inside registration, past the 101 response.
    f.live.reopening(None);
    release.send(()).map_err(|_| "writer stopped")?;
    writer.await?;
    assert_eq!(close_code(&mut peer).await?, CLOSE_OVERLOAD);
    assert_eq!(f.epoch(node).await?, 0);
    f.live.resume();
    let (_socket, epoch) = f.ready_socket(node, &token).await?;
    assert_eq!(epoch, 1);
    Ok(())
}

// Append a sibling hook to the queued work, then release the preceding
// writer turn. Even a dropped caller cannot cancel the hook once enqueued.
async fn hold_batch_after_commit(
    storage: &StorageHandle,
    (release, writer): (oneshot::Sender<()>, JoinHandle<()>),
) -> TestResult<oneshot::Sender<()>> {
    let (entered, paused) = oneshot::channel();
    let (finish, release_hook) = oneshot::channel();
    let mut sibling = std::pin::pin!(storage.execute_work(0, move |tx| {
        tx.on_commit(move || {
            let _ = entered.send(());
            let _ = release_hook.blocking_recv();
        });
        Ok::<_, WriteTxError<Infallible>>(())
    }));
    assert!(poll!(sibling.as_mut()).is_pending());
    release.send(()).map_err(|_| "writer stopped")?;
    writer.await?;
    tokio::time::timeout(LIMIT, paused).await??;
    Ok(finish)
}

#[tokio::test]
async fn disconnected_handshake_remains_visible_until_the_writer_settles() -> TestResult {
    let f = Fixture::start().await?;
    let (node, token) = f.enrollment("detached").await?;
    let storage = &f.hub.state.storage;
    // Before the write, the detached command still owns its permit. The
    // writer observes the abort and preserves the previous epoch.
    let (release, writer) = pause_writer(storage).await?;
    let peer = f.connect(&token).await?;
    wait_for_queue(storage, 1).await?;
    drop(peer);
    f.wait_for_sockets(0).await?;
    assert_eq!(f.live.freeze(None), Err(Reason::NodeUnavailable));
    release.send(()).map_err(|_| "writer stopped")?;
    writer.await?;
    storage.work_barrier().await?;
    assert_eq!(f.epoch(node).await?, 0);

    let prior = pause_writer(storage).await?;
    let peer = f.connect(&token).await?;
    wait_for_queue(storage, 1).await?;
    let finish = hold_batch_after_commit(storage, prior).await?;
    assert_eq!(f.epoch(node).await?, 1);
    // The registration hook has installed its epoch, but a sibling hook is
    // still running. Disconnecting removes the registry entry immediately while
    // the writer still retains the handshake permit and the socket task waits
    // to record disconnection.
    drop(peer);
    tokio::time::timeout(LIMIT, async {
        while f.live.live_status(node) != NodeLiveStatus::Offline {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    assert_eq!(f.live.live_status(node), NodeLiveStatus::Offline);
    assert!(f.live.shared.handshakes.available_permits() < HANDSHAKE_SLOTS);
    assert_eq!(f.live.freeze(None), Err(Reason::NodeUnavailable));
    finish.send(()).map_err(|_| "lost hook")?;
    f.wait_for_sockets(0).await?;
    storage.work_barrier().await?;
    assert_eq!(
        f.live.shared.handshakes.available_permits(),
        HANDSHAKE_SLOTS
    );
    assert_eq!(f.live.freeze(None), Ok(None));
    Ok(())
}

#[tokio::test]
async fn aborted_handshake_keeps_permit_until_deferred_disconnect_finishes() -> TestResult {
    let f = Fixture::start().await?;
    let (node, token) = f.enrollment("aborted-disconnect").await?;
    let storage = &f.hub.state.storage;

    // Pause the writer, queue a blocking on_commit hook ahead of the handshake
    // AND a second blocking on_commit hook behind it in the same batch so
    // hub-sqlite stays inside batch 1 while work FIFO is held at 256/256.
    let (release, writer) = pause_writer(storage).await?;
    let (entered, committed) = oneshot::channel();
    let (resume, wait) = oneshot::channel();
    let mut hook = std::pin::pin!(storage.execute_work(0, move |tx| {
        tx.on_commit(move || {
            let _ = entered.send(());
            let _ = wait.blocking_recv();
        });
        Ok::<_, WriteTxError<Infallible>>(())
    }));
    assert!(poll!(hook.as_mut()).is_pending());
    let mut peer = f.connect(&token).await?;
    wait_for_queue(storage, 2).await?;
    let (entered_after, paused_after) = oneshot::channel();
    let (resume_after, wait_after) = oneshot::channel();
    let mut hook_after = std::pin::pin!(storage.execute_work(0, move |tx| {
        tx.on_commit(move || {
            let _ = entered_after.send(());
            let _ = wait_after.blocking_recv();
        });
        Ok::<_, WriteTxError<Infallible>>(())
    }));
    assert!(poll!(hook_after.as_mut()).is_pending());
    wait_for_queue(storage, 3).await?;
    release.send(()).map_err(|_| "writer stopped")?;
    writer.await?;
    tokio::time::timeout(LIMIT, committed).await??;

    // Abort the handshake before its on_commit runs so on_commit takes the
    // aborted `else` branch and spawns deferred `disconnect()`.
    peer.send(Message::Text("{\"v\":2}".into())).await?;
    assert_eq!(close_code(&mut peer).await?, 1002);
    f.wait_for_sockets(0).await?;

    // Fill all 256 slots of the work FIFO while hub-sqlite is paused in `hook`:
    // slot 1 is `blocker` (which pauses hub-sqlite inside batch 2 AFTER batch 1
    // has finished and dropped `Operation.result`'s `Arc<HandshakeSlot>`),
    // followed by 255 fillers = 256 total.
    let (entered_batch2, paused_batch2) = oneshot::channel();
    let (resume_batch2, wait_batch2) = oneshot::channel();
    let mut blocker = std::pin::pin!(storage.execute_work(0, move |tx| {
        tx.on_commit(move || {
            let _ = entered_batch2.send(());
            let _ = wait_batch2.blocking_recv();
        });
        Ok::<_, WriteTxError<Infallible>>(())
    }));
    assert!(poll!(blocker.as_mut()).is_pending());
    wait_for_queue(storage, 1).await?;

    let mut fillers = tokio::task::JoinSet::new();
    for _ in 0..255 {
        let storage = storage.clone();
        fillers.spawn(async move {
            storage
                .execute_work(0, |_| Ok::<_, WriteTxError<Infallible>>(()))
                .await
        });
    }
    wait_for_queue(storage, 256).await?;
    assert!(matches!(
        storage
            .execute_work(0, |_| Ok::<_, WriteTxError<Infallible>>(()))
            .await,
        Err(crate::storage::WriteError::Storage(
            crate::storage::StorageError::Overloaded
        ))
    ));

    // Releasing `hook` lets the handshake's on_commit spawn `disconnect()`,
    // then immediately blocks hub-sqlite inside `hook_after` in the SAME batch
    // so all 256 work FIFO slots remain full throughout the retry window.
    resume.send(()).map_err(|_| "hook skipped")?;
    tokio::time::timeout(LIMIT, paused_after).await??;

    // `disconnect()` is now polling against a 256/256 full FIFO and must hit
    // `StorageError::Overloaded` and retry without dropping `HandshakeSlot`.
    tokio::time::sleep(Duration::from_millis(35)).await;
    assert!(f.live.shared.handshakes.available_permits() < HANDSHAKE_SLOTS);
    assert_eq!(f.live.freeze(None), Err(Reason::NodeUnavailable));

    // Release batch 1 so `DbActor` replies to all batch-1 commands and drops
    // `Operation.result`'s clone of `Arc<HandshakeSlot>`, then immediately
    // pauses inside batch 2's `blocker` BEFORE `disconnect()` can commit.
    // The ONLY remaining `Arc<HandshakeSlot>` is `writer_slot` held by the
    // deferred `disconnect()` task.
    resume_after.send(()).map_err(|_| "hook_after skipped")?;
    hook.await?;
    hook_after.await?;
    tokio::time::timeout(LIMIT, paused_batch2).await??;
    assert!(f.live.shared.handshakes.available_permits() < HANDSHAKE_SLOTS);
    assert_eq!(f.live.freeze(None), Err(Reason::NodeUnavailable));
    let disconnected_before: i64 = storage
        .read_snapshot(move |conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM events WHERE aggregate_id = ?1 AND kind = 'node.disconnected'",
                rusqlite::params![node.to_string()],
                |row| row.get(0),
            )
            .map_err(crate::storage::StorageError::from)
        })
        .await?;
    assert_eq!(disconnected_before, 0);

    resume_batch2.send(()).map_err(|_| "blocker skipped")?;
    blocker.await?;
    while let Some(res) = fillers.join_next().await {
        let _ = res?;
    }
    storage.work_barrier().await?;
    tokio::time::timeout(LIMIT, async {
        while f.live.shared.handshakes.available_permits() != HANDSHAKE_SLOTS {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    assert_eq!(f.live.freeze(None), Ok(None));

    let disconnected: i64 = storage
        .read_snapshot(move |conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM events WHERE aggregate_id = ?1 AND kind = 'node.disconnected'",
                rusqlite::params![node.to_string()],
                |row| row.get(0),
            )
            .map_err(crate::storage::StorageError::from)
        })
        .await?;
    assert_eq!(disconnected, 1);
    Ok(())
}

#[tokio::test]
async fn freeze_between_commit_and_dispatch_preserves_delivery_and_replay() -> TestResult {
    let f = Fixture::start().await?;
    let (node, token) = f.enrollment("accepted-before-freeze").await?;
    let tool = f.tool(node).await?;
    let (mut socket, epoch) = f.ready_socket(node, &token).await?;
    let storage = &f.hub.state.storage;
    let prior = pause_writer(storage).await?;
    let accepted = f.key();
    let request = f.post(&tool, accepted);
    wait_for_queue(storage, 1).await?;
    let finish = hold_batch_after_commit(storage, prior).await?;
    let job = f.recorded(accepted).await?.ok_or("lost admitted work")?;
    assert_eq!(f.live.shared.registry().nodes[&node].enqueued, 0);
    request.abort();
    assert!(matches!(request.await, Err(error) if error.is_cancelled()));

    // A replay can still observe the committed row while the writer is
    // stopped before the send. A fresh key must never enter its work FIFO.
    let attempt = LocalId::new();
    storage.freeze_admission(attempt)?;
    let mut barrier = std::pin::pin!(storage.verify_quiescent(attempt));
    assert!(poll!(barrier.as_mut()).is_pending());
    let denied = f.key();
    let (status, problem) = tokio::time::timeout(LIMIT, f.post(&tool, denied)).await???;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        problem["code"],
        efferian_protocol::error_codes::ADMISSION_CLOSED
    );
    let (status, replay) = tokio::time::timeout(LIMIT, f.post(&tool, accepted)).await???;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(replay["execution_id"], json!(job.id));
    assert!(poll!(barrier.as_mut()).is_pending());
    finish.send(()).map_err(|_| "lost hook")?;
    assert!(!barrier.await?);
    assert!(f.recorded(denied).await?.is_none());
    job.dispatched(&mut socket, epoch).await?;
    send(&mut socket, epoch, job.terminal()).await?;
    job.acknowledged(&mut socket, epoch).await?;
    assert_eq!(f.state(job).await?.state, "succeeded");
    storage.resume_admission(attempt)?;
    let (status, _) = f.post(&tool, denied).await??;
    assert_eq!(status, StatusCode::ACCEPTED);
    let next = f.recorded(denied).await?.ok_or("admission not restored")?;
    next.dispatched(&mut socket, epoch).await?;
    assert_eq!(f.live.shared.registry().nodes[&node].enqueued, 2);
    Ok(())
}

#[tokio::test]
async fn ready_disconnect_respects_retry_budget_when_overloaded() -> TestResult {
    let f = Fixture::start().await?;
    let (node1, token1) = f.enrollment("bounded-disconnect-1").await?;
    let (node2, token2) = f.enrollment("bounded-disconnect-2").await?;
    let (mut socket1, _epoch1) = f.ready_socket(node1, &token1).await?;
    let (mut socket2, _epoch2) = f.ready_socket(node2, &token2).await?;
    let storage = &f.hub.state.storage;

    // 1) Leave exactly 1 permit in `disconnect_slots` while work FIFO is full
    //    (256/256): socket1 must acquire that last permit and keep retrying,
    //    socket2 must see an exhausted budget and exit promptly, and once the
    //    writer unblocks, socket1 must commit `node.disconnected` and return
    //    its permit.
    let held_budget = f
        .live
        .shared
        .disconnect_slots
        .acquire_many((HANDSHAKE_SLOTS - 1) as u32)
        .await?;
    let (release, writer) = pause_writer(storage).await?;
    let mut fillers = tokio::task::JoinSet::new();
    for _ in 0..256 {
        let storage = storage.clone();
        fillers.spawn(async move {
            storage
                .execute_work(0, |_| Ok::<_, WriteTxError<Infallible>>(()))
                .await
        });
    }
    wait_for_queue(storage, 256).await?;

    let _ = socket1.close(None).await;
    drop(socket1);
    tokio::time::timeout(LIMIT, async {
        while f.live.shared.disconnect_slots.available_permits() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    assert_eq!(f.live.shared.registry().sockets.len(), 2);

    // Second Ready disconnect hits the empty budget (0/128) and exits promptly.
    let _ = socket2.close(None).await;
    drop(socket2);
    f.wait_for_sockets(1).await?;
    assert_eq!(f.live.shared.disconnect_slots.available_permits(), 0);

    // Unblocking writer lets socket1's retrying disconnect commit and finish.
    release.send(()).map_err(|_| "writer stopped")?;
    writer.await?;
    while let Some(res) = fillers.join_next().await {
        let _ = res?;
    }
    f.wait_for_sockets(0).await?;
    assert_eq!(f.live.shared.disconnect_slots.available_permits(), 1);
    assert_eq!(f.live.freeze(None), Ok(None));
    let disconnected1: i64 = storage
        .read_snapshot(move |conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM events WHERE aggregate_id = ?1 AND kind = 'node.disconnected'",
                rusqlite::params![node1.to_string()],
                |row| row.get(0),
            )
            .map_err(crate::storage::StorageError::from)
        })
        .await?;
    assert_eq!(disconnected1, 1);

    // 2) Superseded epoch: while socket1's retry holds the last disconnect_slots
    //    permit under a full 256/256 FIFO, registering a newer session epoch in
    //    registry.nodes must cause the stale disconnect() to exit promptly and
    //    release both SocketGuard and disconnect_slots without unblocking FIFO.
    f.live.resume();
    let (mut socket3, epoch3) = f.ready_socket(node1, &token1).await?;
    let (release2, writer2) = pause_writer(storage).await?;
    let mut fillers2 = tokio::task::JoinSet::new();
    for _ in 0..256 {
        let storage = storage.clone();
        fillers2.spawn(async move {
            storage
                .execute_work(0, |_| Ok::<_, WriteTxError<Infallible>>(()))
                .await
        });
    }
    wait_for_queue(storage, 256).await?;

    let _ = socket3.close(None).await;
    drop(socket3);
    tokio::time::timeout(LIMIT, async {
        while f.live.shared.disconnect_slots.available_permits() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    assert_eq!(f.live.shared.registry().sockets.len(), 1);

    {
        let (outgoing, _rx) = tokio::sync::mpsc::channel(1);
        let (close, _stop) = tokio::sync::watch::channel(None);
        f.live.shared.registry().nodes.insert(
            node1,
            crate::node_bridge::live::Session {
                epoch: epoch3 + 1,
                enqueued: 0,
                socket: crate::node_bridge::live::SessionIo {
                    outgoing,
                    close,
                    data_budget: std::sync::Arc::new(tokio::sync::Semaphore::new(0)),
                    data_slots: std::sync::Arc::new(tokio::sync::Semaphore::new(0)),
                },
                ready: None,
            },
        );
    }
    f.wait_for_sockets(0).await?;
    assert_eq!(f.live.shared.disconnect_slots.available_permits(), 1);
    f.live.shared.registry().nodes.remove(&node1);

    drop(held_budget);
    release2.send(()).map_err(|_| "writer2 stopped")?;
    writer2.await?;
    while let Some(res) = fillers2.join_next().await {
        let _ = res?;
    }
    Ok(())
}

#[tokio::test]
async fn window_b_aborted_handshake_keeps_permit_through_overloaded_disconnect() -> TestResult {
    let f = Fixture::start().await?;
    let (node, token) = f.enrollment("window-b-disconnect").await?;
    let storage = &f.hub.state.storage;

    // Pause writer so `register` and a trailing `hook_after` land in batch 1.
    // `register`'s on_commit registers the session (`registered_epoch = 1`)
    // BEFORE `hook_after` pauses batch 1 prior to `command.reply()`.
    let (release, writer) = pause_writer(storage).await?;
    let mut peer = f.connect(&token).await?;
    wait_for_queue(storage, 1).await?;
    let (entered_after, paused_after) = oneshot::channel();
    let (resume_after, wait_after) = oneshot::channel();
    let mut hook_after = std::pin::pin!(storage.execute_work(0, move |tx| {
        tx.on_commit(move || {
            let _ = entered_after.send(());
            let _ = wait_after.blocking_recv();
        });
        Ok::<_, WriteTxError<Infallible>>(())
    }));
    assert!(poll!(hook_after.as_mut()).is_pending());
    wait_for_queue(storage, 2).await?;

    // Release pause_writer so batch 1 commits `register`, runs `register`'s
    // on_commit (setting `registered_epoch`), and pauses inside `hook_after`.
    release.send(()).map_err(|_| "writer stopped")?;
    writer.await?;
    tokio::time::timeout(LIMIT, paused_after).await??;

    // Fill all 256 work FIFO slots with batch-2 `blocker` + 255 fillers AND
    // exhaust `disconnect_slots` to prove Window B keeps `HandshakeSlot`
    // (NOT relying on `disconnect_slots`) across its Overloaded retry.
    let held_budget = f
        .live
        .shared
        .disconnect_slots
        .acquire_many(HANDSHAKE_SLOTS as u32)
        .await?;
    let (entered_batch2, paused_batch2) = oneshot::channel();
    let (resume_batch2, wait_batch2) = oneshot::channel();
    let mut blocker = std::pin::pin!(storage.execute_work(0, move |tx| {
        tx.on_commit(move || {
            let _ = entered_batch2.send(());
            let _ = wait_batch2.blocking_recv();
        });
        Ok::<_, WriteTxError<Infallible>>(())
    }));
    assert!(poll!(blocker.as_mut()).is_pending());
    wait_for_queue(storage, 1).await?;

    let mut fillers = tokio::task::JoinSet::new();
    for _ in 0..255 {
        let storage = storage.clone();
        fillers.spawn(async move {
            storage
                .execute_work(0, |_| Ok::<_, WriteTxError<Infallible>>(()))
                .await
        });
    }
    wait_for_queue(storage, 256).await?;

    // Trigger Window B: send premature frame BEFORE `command.reply()` returns
    // to `register()`, so `before_hello` wins `select!` and `handshake.abort()`
    // removes the committed session and enters `disconnect(..., None).await`.
    peer.send(Message::Text("{\"v\":2}".into())).await?;
    assert_eq!(close_code(&mut peer).await?, 1002);

    // Let batch 1 finish and drop `Operation.result`'s clone of `HandshakeSlot`,
    // then pause inside batch 2's `blocker` BEFORE `disconnect()` can commit.
    // The ONLY live `HandshakeSlot` is inside `run_socket`'s `handshake` guard.
    resume_after.send(()).map_err(|_| "hook_after skipped")?;
    hook_after.await?;
    tokio::time::timeout(LIMIT, paused_batch2).await??;
    assert!(f.live.shared.handshakes.available_permits() < HANDSHAKE_SLOTS);
    assert_eq!(f.live.freeze(None), Err(Reason::NodeUnavailable));
    let disconnected_before: i64 = storage
        .read_snapshot(move |conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM events WHERE aggregate_id = ?1 AND kind = 'node.disconnected'",
                rusqlite::params![node.to_string()],
                |row| row.get(0),
            )
            .map_err(crate::storage::StorageError::from)
        })
        .await?;
    assert_eq!(disconnected_before, 0);

    // Release batch 2: Window-B `disconnect()` must commit `node.disconnected`
    // and then drop `handshake`, restoring `HANDSHAKE_SLOTS` and `freeze(None)`.
    resume_batch2.send(()).map_err(|_| "blocker skipped")?;
    blocker.await?;
    while let Some(res) = fillers.join_next().await {
        let _ = res?;
    }
    f.wait_for_sockets(0).await?;
    storage.work_barrier().await?;
    tokio::time::timeout(LIMIT, async {
        while f.live.shared.handshakes.available_permits() != HANDSHAKE_SLOTS {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    assert_eq!(f.live.freeze(None), Ok(None));
    let disconnected: i64 = storage
        .read_snapshot(move |conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM events WHERE aggregate_id = ?1 AND kind = 'node.disconnected'",
                rusqlite::params![node.to_string()],
                |row| row.get(0),
            )
            .map_err(crate::storage::StorageError::from)
        })
        .await?;
    assert_eq!(disconnected, 1);
    drop(held_budget);
    Ok(())
}
