use efferian_platform::{FileLock, LocalDir, PrivateFs};
use efferian_protocol::{
    LocalId,
    local::{
        Control, ControlReply, ControlRequest, HubPins, Installation, LocalNode, Phase, Reason,
        Registration, Service, SessionProof,
    },
};
use tokio::{net::UnixStream, time::timeout};

use super::*;

struct ManagedGuards {
    _node_state: LockedState,
    hub_lock: Option<FileLock>,
    hub_lock_inode: (u64, u64),
    hub_socket_inode: (u64, u64),
    hub_sock: Option<std::os::unix::net::UnixListener>,
}

impl ManagedGuards {
    fn managed_hub(&self, state: &Installation) -> crate::hub::ManagedHub {
        crate::hub::ManagedHub {
            launch_id: state.hub_launch_id,
            lock_inode: self.hub_lock_inode,
            socket_inode: self.hub_socket_inode,
        }
    }
}

fn managed(
    temp: &Temp,
    identity: &Identity,
) -> TestResult<(LocalDir, ManagedGuards, Server, Installation)> {
    let root = PrivateFs::ensure_private_dir(&temp.0.join("cfg/local"))?;
    let hub_dir = PrivateFs::ensure_private_dir(&root.join("hub"))?;
    let node = PrivateFs::ensure_private_dir(&root.join("node"))?;
    for path in [
        root.join("state.lock"),
        root.join("local.lock"),
        hub_dir.join("hub.lock"),
        node.join("node.lock"),
    ] {
        drop(FileLock::acquire_exclusive(&path)?);
    }
    let launch = LocalId::new();
    let state = Installation {
        version: 2,
        root: root.clone(),
        endpoint: identity.hub_url.as_str().trim_end_matches('/').to_owned(),
        installation_id: LocalId::new(),
        hub_launch_id: LocalId::new(),
        hub: Some(HubPins {
            hub_id: identity.hub_id,
            history_id: identity.history_id,
        }),
        node: Some(LocalNode {
            launch_id: launch,
            work_root: temp.0.join("work"),
            registration: Registration::Enrolled {
                node_id: identity.node_id,
            },
        }),
        phase: Phase::Open,
        last_failure: None,
    };
    for dir in [&hub_dir, &node] {
        PrivateFs::write_private_file_atomic(
            dir,
            "managed",
            state.installation_id.to_string().as_bytes(),
        )?;
    }
    PrivateFs::write_private_file_atomic(&root, "local.json", &state.encode()?)?;
    let dir = LocalDir::open(&root)?;
    let hub_lock = FileLock::acquire_existing(&hub_dir.join("hub.lock"))?;
    let hub_lock_inode = hub_lock.inode()?;
    let (hub_sock, _) = dir.bind_socket("hub.sock")?;
    let (_, hub_socket_inode) = dir.verify_socket_with_inode("hub.sock")?;
    let (owner, locked) = Owner::acquire((root, launch))?;
    let server = Server::bind(owner, identity.node_id)?;
    let guards = ManagedGuards {
        _node_state: locked,
        hub_lock: Some(hub_lock),
        hub_lock_inode,
        hub_socket_inode,
        hub_sock: Some(hub_sock),
    };
    Ok((dir, guards, server, state))
}

#[derive(Clone, Copy)]
enum Race {
    Resume,
    Disconnect,
    Terminate,
    ReplaceHub,
    ReplaceNode,
}

async fn race(where_stopped: Race) -> TestResult {
    let Fixture {
        temp,
        state: _state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let (dir, guards, mut server, mut state) = managed(&temp, &identity)?;
    let (control, _) = watch::channel(Stop::Running);
    let mut connector = Connector::new(&hub, 4);
    let (session, socket) = tokio::join!(connector.next(&control), enter(&peer, &identity));
    let (mut link, epoch) = session?.ok_or("missing link")?;
    let mut socket = socket?;
    link.managed_hub = Some(guards.managed_hub(&state));
    let window = Window {
        started: true,
        ..Window::default()
    };
    let mut runtime = Runtime::new(&store, executor, 4);
    runtime.local = Some(&mut server);

    state.phase = Phase::Frozen {
        attempt_id: LocalId::new(),
        expires_ns: MonotonicClock::now()?
            .checked_add(Duration::from_secs(30))
            .ok_or("expiry")?
            .as_nanos(),
        session: Some(SessionProof { epoch, enqueued: 0 }),
    };
    dir.lock()?.write(&state.encode()?)?;
    let mut client = UnixStream::connect(dir.verify_socket("node.sock")?).await?;
    let mut bytes = serde_json::to_vec(&ControlRequest {
        identity: state.identity(Service::Node)?,
        command: Control::StopIfIdle {
            expected: state.phase,
        },
    })?;
    bytes.push(b'\n');
    client.write_all(&bytes).await?;
    client.shutdown().await?;
    let command = Server::next(&mut runtime.local).await;

    // Let the first checks pass and pause the actual idle query behind a
    // Store operation. No state or session guard may be held at this point.
    let (entered, waiting) = oneshot::channel();
    let (release, blocker) = std::sync::mpsc::channel();
    assert!(store.try_enqueue(move |_| {
        let _ = entered.send(());
        let _ = blocker.recv_timeout(Duration::from_secs(5));
    }));
    waiting.await?;
    let reason = {
        let mut check =
            std::pin::pin!(runtime.local_command(command, &link, epoch, &window, &control));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while store.queued_ops() == 0 {
            assert!(futures_util::poll!(&mut check).is_pending());
            assert!(
                tokio::time::Instant::now() < deadline,
                "local_command never reached store.call"
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(store.queued_ops(), 1);
        let reason = match where_stopped {
            Race::Resume => {
                state.phase = Phase::Open;
                dir.lock()?.write(&state.encode()?)?;
                Reason::IdentityConflict
            }
            Race::ReplaceHub => {
                state.hub_launch_id = LocalId::new();
                dir.lock()?.write(&state.encode()?)?;
                Reason::IdentityConflict
            }
            Race::ReplaceNode => {
                if let Some(node) = &mut state.node {
                    node.launch_id = LocalId::new();
                }
                dir.lock()?.write(&state.encode()?)?;
                Reason::IdentityConflict
            }
            Race::Disconnect => {
                socket.send(close(1013)).await?;
                Link::ended(&mut link.end_signal()).await;
                Reason::NodeUnavailable
            }
            Race::Terminate => {
                control.send_replace(Stop::Shutdown);
                Reason::NodeUnavailable
            }
        };
        release.send(())?;
        assert!(!check.await);
        reason
    };
    bytes.clear();
    client.read_to_end(&mut bytes).await?;
    let response = ControlReply::decode(&bytes)?;
    assert_eq!(response.error, Some(reason));
    let expected_phase = if matches!(where_stopped, Race::ReplaceNode) {
        Phase::Initializing
    } else {
        state.phase
    };
    assert_eq!(response.phase, expected_phase);
    assert_eq!(response.ready, matches!(where_stopped, Race::Resume));
    assert_eq!(Installation::decode(&dir.read()?, dir.root())?, state);
    drop(runtime);
    assert!(!server.stopping());
    store.close().await?;
    Ok(())
}

#[tokio::test]
async fn the_idle_query_does_not_authorize_a_stop_after_the_proof_is_lost() -> TestResult {
    for cause in [
        Race::Resume,
        Race::ReplaceHub,
        Race::ReplaceNode,
        Race::Disconnect,
        Race::Terminate,
    ] {
        timeout(Duration::from_secs(4), race(cause)).await??;
    }
    Ok(())
}

#[tokio::test]
async fn uncertain_publication_rechecks_the_exact_decision_under_the_lock() -> TestResult {
    let Fixture {
        temp,
        state: _state,
        identity,
        store,
        ..
    } = Fixture::start().await?;
    let (dir, _locked, mut server, mut state) = managed(&temp, &identity)?;
    let (control, _) = watch::channel(Stop::Running);
    let attempt_id = LocalId::new();
    state.phase = Phase::StoppingNode { attempt_id };
    assert!(!server.confirm_publication(state.clone(), &control).await);
    assert!(!server.stopping());
    dir.lock()?.write(&state.encode()?)?;
    let mut other = state.clone();
    other.phase = Phase::StoppingNode {
        attempt_id: LocalId::new(),
    };
    assert!(
        timeout(
            Duration::from_millis(50),
            server.confirm_publication(other, &control)
        )
        .await
        .is_err()
    );
    assert!(!server.stopping());
    let (stopped, _) = watch::channel(Stop::Shutdown);
    assert!(!server.confirm_publication(state.clone(), &stopped).await);
    assert!(!server.stopping());
    assert!(server.confirm_publication(state, &control).await);
    assert!(server.stopping());
    store.close().await?;
    server.finish()?;
    assert_eq!(
        Installation::decode(&dir.read()?, dir.root())?.phase,
        Phase::NodeStopped { attempt_id }
    );
    Ok(())
}

#[tokio::test]
async fn unacked_disk_receipt_refuses_stop_with_empty_runtime_and_passes_after_ack() -> TestResult {
    let Fixture {
        temp,
        state: _state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let (dir, guards, mut server, mut state) = managed(&temp, &identity)?;
    let (control, _) = watch::channel(Stop::Running);
    let mut connector = Connector::new(&hub, 4);
    let (session, _socket) = tokio::join!(connector.next(&control), enter(&peer, &identity));
    let (mut link, epoch) = session?.ok_or("missing link")?;
    link.managed_hub = Some(guards.managed_hub(&state));
    let window = Window {
        started: true,
        ..Window::default()
    };

    // Persist one unacknowledged receipt directly in SQLite while Runtime's
    // in-memory collections remain completely empty.
    let execution_id = ExecutionId::new();
    let request_key = efferian_protocol::RequestKey {
        origin_history_id: identity.history_id,
        caller_principal_id: efferian_protocol::PrincipalId::new_user(),
        request_id: efferian_protocol::RequestId::new(),
    };
    let started_at_ms = 1_700_000_000_000_i64;
    store
        .call(move |conn| {
            storage::insert_running(conn, execution_id, request_key, started_at_ms, 30_000)?;
            Ok(())
        })
        .await?;
    let mut runtime = Runtime::new(&store, executor, 4);
    runtime.local = Some(&mut server);

    let attempt_id = LocalId::new();
    state.phase = Phase::Frozen {
        attempt_id,
        expires_ns: MonotonicClock::now()?
            .checked_add(Duration::from_secs(30))
            .ok_or("expiry")?
            .as_nanos(),
        session: Some(SessionProof { epoch, enqueued: 0 }),
    };
    dir.lock()?.write(&state.encode()?)?;

    let send_stop =
        async |socket_path: PathBuf, request: ControlRequest| -> TestResult<ControlReply> {
            let mut client = UnixStream::connect(socket_path).await?;
            let mut bytes = serde_json::to_vec(&request)?;
            bytes.push(b'\n');
            client.write_all(&bytes).await?;
            client.shutdown().await?;
            bytes.clear();
            client.read_to_end(&mut bytes).await?;
            Ok(ControlReply::decode(&bytes)?)
        };
    let socket_path = dir.verify_socket("node.sock")?;
    let request = ControlRequest {
        identity: state.identity(Service::Node)?,
        command: Control::StopIfIdle {
            expected: state.phase,
        },
    };
    let reply_task = tokio::spawn(send_stop(socket_path.clone(), request));
    let command = Server::next(&mut runtime.local).await;
    assert!(
        !runtime
            .local_command(command, &link, epoch, &window, &control)
            .await
    );
    let reply = reply_task.await??;
    assert_eq!(reply.error, Some(Reason::ReceiptsPending));
    assert!(store.call(storage::has_unacknowledged).await?);

    // After the ACK persists, StopIfIdle succeeds.
    let receipt = efferian_protocol::ExecuteResPayload {
        execution_id,
        request_key,
        state: efferian_protocol::TerminalExecutionState::Succeeded,
        exit_code: Some(0),
        http_status: None,
        stdout_b64: Some(String::new()),
        stderr_b64: Some(String::new()),
        truncated: false,
        stdout_truncated: false,
        stderr_truncated: false,
        body_truncation_reason: None,
        loss_reason: None,
        effect_may_have_occurred: true,
        error_code: None,
        error_message: None,
        finished_at_ms: started_at_ms + 10,
    };
    store
        .call(move |conn| storage::acknowledge(conn, &[receipt]))
        .await?;
    assert!(!store.call(storage::has_unacknowledged).await?);
    let reply_task = tokio::spawn(send_stop(socket_path, request));
    let command = Server::next(&mut runtime.local).await;
    assert!(
        runtime
            .local_command(command, &link, epoch, &window, &control)
            .await
    );
    let reply = reply_task.await??;
    assert_eq!(reply.error, None);
    assert_eq!(reply.phase, Phase::StoppingNode { attempt_id });
    drop(runtime);
    assert!(server.stopping());
    store.close().await?;
    Ok(())
}

#[tokio::test]
async fn saturated_node_control_drops_overflow_connections_without_blocking() -> TestResult {
    let Fixture {
        temp,
        state: _state,
        identity,
        store,
        ..
    } = Fixture::start().await?;
    let (dir, _locked, mut server, state) = managed(&temp, &identity)?;
    let socket_path = dir.verify_socket("node.sock")?;

    // Hold all 4 read slots with stalled clients (never sending a newline).
    let mut stalled = Vec::new();
    for _ in 0..4 {
        stalled.push(UnixStream::connect(&socket_path).await?);
    }
    // Additional connections must be accepted and dropped immediately rather
    // than queuing in the kernel backlog beyond the 2s I/O budget.
    let mut overflow = Vec::new();
    for _ in 0..8 {
        overflow.push(UnixStream::connect(&socket_path).await?);
    }
    let inspect_req = ControlRequest {
        identity: state.identity(Service::Node)?,
        command: Control::Inspect,
    };
    let mut local = Some(&mut server);
    {
        let mut next_fut = std::pin::pin!(Server::next(&mut local));
        for stream in &mut overflow {
            let mut buf = [0u8; 8];
            let read = timeout(Duration::from_secs(1), async {
                tokio::select! {
                    _ = &mut next_fut => Err::<usize, std::io::Error>(std::io::Error::other("unexpected command")),
                    res = stream.read(&mut buf) => res,
                }
            })
            .await??;
            assert_eq!(read, 0, "overflow connection must be dropped immediately");
        }
    }
    // Release stalled clients, drain all closed read tasks deterministically,
    // and verify a valid Inspect is served promptly.
    drop(stalled);
    timeout(Duration::from_secs(1), server.drain_handlers()).await?;
    let mut local = Some(&mut server);
    let mut client = UnixStream::connect(&socket_path).await?;
    let mut bytes = serde_json::to_vec(&inspect_req)?;
    bytes.push(b'\n');
    client.write_all(&bytes).await?;
    client.shutdown().await?;
    let command = timeout(Duration::from_secs(1), Server::next(&mut local)).await?;
    Server::offline(&mut local, command).await;
    bytes.clear();
    timeout(Duration::from_secs(1), client.read_to_end(&mut bytes)).await??;
    let reply = ControlReply::decode(&bytes)?;
    assert_eq!(reply.identity, inspect_req.identity);
    assert_eq!(reply.error, None);
    store.close().await?;
    Ok(())
}

#[tokio::test]
async fn shutdown_signal_during_stop_if_idle_write_preserves_decision_for_finish() -> TestResult {
    let Fixture {
        temp,
        state: _state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let (dir, guards, mut server, mut state) = managed(&temp, &identity)?;
    let (control, _) = watch::channel(Stop::Running);
    let mut connector = Connector::new(&hub, 4);
    let (session, _socket) = tokio::join!(connector.next(&control), enter(&peer, &identity));
    let (mut link, epoch) = session?.ok_or("missing link")?;
    link.managed_hub = Some(guards.managed_hub(&state));
    let window = Window {
        started: true,
        ..Window::default()
    };
    let mut runtime = Runtime::new(&store, executor, 4);
    runtime.local = Some(&mut server);

    let attempt_id = LocalId::new();
    state.phase = Phase::Frozen {
        attempt_id,
        expires_ns: MonotonicClock::now()?
            .checked_add(Duration::from_secs(30))
            .ok_or("expiry")?
            .as_nanos(),
        session: Some(SessionProof { epoch, enqueued: 0 }),
    };
    dir.lock()?.write(&state.encode()?)?;

    let mut client = UnixStream::connect(dir.verify_socket("node.sock")?).await?;
    let mut bytes = serde_json::to_vec(&ControlRequest {
        identity: state.identity(Service::Node)?,
        command: Control::StopIfIdle {
            expected: state.phase,
        },
    })?;
    bytes.push(b'\n');
    client.write_all(&bytes).await?;
    client.shutdown().await?;
    let command = Server::next(&mut runtime.local).await;

    // Pause publication until the Store has answered. Poll once more to
    // submit the blocking CAS, then never poll the handler again. Its
    // cancellation must not lose the durable decision needed by finish.
    {
        let held = dir.lock()?;
        let mut handler =
            std::pin::pin!(runtime.local_command(command, &link, epoch, &window, &control));
        assert!(futures_util::poll!(&mut handler).is_pending());
        store.call(|_| Ok(())).await?;
        assert!(futures_util::poll!(&mut handler).is_pending());
        drop(held);

        timeout(Duration::from_secs(5), async {
            loop {
                let current = Installation::decode(&dir.read()?, dir.root())?;
                if current.phase == (Phase::StoppingNode { attempt_id }) {
                    return TestResult::Ok(());
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await??;
        control.send_replace(Stop::Shutdown);
    }
    drop(runtime);
    assert!(
        server.stopping(),
        "durable StoppingNode decision must survive cancellation by Stop::Shutdown"
    );
    store.close().await?;
    server.finish()?;
    assert_eq!(
        Installation::decode(&dir.read()?, dir.root())?.phase,
        Phase::NodeStopped { attempt_id }
    );
    Ok(())
}

#[tokio::test]
async fn local_inspect_is_not_starved_under_saturated_inbound_traffic() -> TestResult {
    struct StopFlood(watch::Sender<bool>);
    impl Drop for StopFlood {
        fn drop(&mut self) {
            self.0.send_replace(false);
        }
    }

    let Fixture {
        temp,
        state: _state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let (dir, guards, mut server, state) = managed(&temp, &identity)?;
    let (control, _) = watch::channel(Stop::Running);
    let mut connector = Connector::new(&hub, 1);
    let (session, socket) = tokio::join!(connector.next(&control), enter(&peer, &identity));
    let (mut link, epoch) = session?.ok_or("missing link")?;
    let mut socket = socket?;
    link.managed_hub = Some(guards.managed_hub(&state));
    let mut window = Window::default();
    let mut runtime = Runtime::new(&store, executor, 1);
    runtime.local = Some(&mut server);

    let cwd = temp.0.join("work/cwd");
    let marker = temp.0.join("work/cwd/running");
    // `exec sleep 10` self-terminates even if the test process aborts and exits
    // immediately on SIGTERM during cleanup.
    let job = request(
        identity.history_id,
        &cwd,
        &marker,
        "touch {path}; exec sleep 10",
    )?;
    let job_id = job.execution_id;

    let socket_path = dir.verify_socket("node.sock")?;
    let inspect_req = ControlRequest {
        identity: state.identity(Service::Node)?,
        command: Control::Inspect,
    };
    let (flood_tx, flood_rx) = watch::channel(true);
    let (job_ready_tx, job_ready_rx) = oneshot::channel();
    let (store_paused_tx, store_paused_rx) = oneshot::channel();
    let (burst_sent_tx, burst_sent_rx) = oneshot::channel();
    let rejected_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let flood_rejected = std::sync::Arc::clone(&rejected_count);
    let history_id = identity.history_id;
    let cwd_for_flooder = cwd.clone();
    let marker_for_flooder = marker.clone();
    // 1 frame blocked inside `Runtime::handle` (`store.call`) + 15 frames
    // already queued in `link.inbound` (capacity = 24) before `select!` runs.
    // Under a biased `link.inbound`, Runtime would have to persist all BURST
    // rejections before Inspect #1 could ever be selected.
    const BURST: usize = 16;
    let flooder = tokio::spawn(async move {
        // Consume the initial RosterSync + SyncComplete so Node enters Ready.
        if !matches!(
            pull_at(&mut socket, epoch).await?,
            BridgeMessage::RosterSync(_)
        ) {
            return Err("expected RosterSync".into());
        }
        if !matches!(
            pull_at(&mut socket, epoch).await?,
            BridgeMessage::SyncComplete(_)
        ) {
            return Err("expected SyncComplete".into());
        }
        // Fill concurrency=1 with one active execution so every subsequent
        // ExecuteReq hits SQLite lookup + NODE_BUSY rejection.
        send_at(&mut socket, epoch, BridgeMessage::ExecuteReq(job)).await?;
        if !matches!(
            pull_at(&mut socket, epoch).await?,
            BridgeMessage::ExecuteAck(ack) if ack.execution_id == job_id
        ) {
            return Err("expected ExecuteAck for active job".into());
        }
        timeout(Duration::from_secs(3), async {
            while !marker_for_flooder.is_file() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .map_err(|_| "active job marker timed out")?;
        let _ = job_ready_tx.send(());
        store_paused_rx.await?;

        let make_busy = || request(history_id, &cwd_for_flooder, &marker_for_flooder, "true");
        for _ in 0..BURST {
            send_at(&mut socket, epoch, BridgeMessage::ExecuteReq(make_busy()?)).await?;
        }
        let _ = burst_sent_tx.send(());

        while *flood_rx.borrow() {
            let BridgeMessage::ExecuteRes(res) = pull_at(&mut socket, epoch).await? else {
                return Err("expected NODE_BUSY ExecuteRes".into());
            };
            if res.error_code.as_deref() != Some(efferian_protocol::error_codes::NODE_BUSY) {
                return Err(format!("unexpected error code: {:?}", res.error_code).into());
            }
            flood_rejected.fetch_add(1, std::sync::atomic::Ordering::Release);
            send_at(
                &mut socket,
                epoch,
                BridgeMessage::ReceiptAck(ReceiptAckPayload {
                    execution_ids: vec![res.execution_id],
                }),
            )
            .await?;
            if *flood_rx.borrow() {
                send_at(&mut socket, epoch, BridgeMessage::ExecuteReq(make_busy()?)).await?;
            }
        }
        let _ = send_at(
            &mut socket,
            epoch,
            BridgeMessage::CancelReq(efferian_protocol::CancelReqPayload {
                execution_id: job_id,
            }),
        )
        .await;
        let _ = socket.send(close(1000)).await;
        TestResult::Ok(())
    });

    let inbound_enqueued = std::sync::Arc::clone(&link.inbound_enqueued);
    let inspect_client = async {
        // Always stop the flooder even if a check or read fails; never panic
        // inside join! so runtime.shutdown(None) always cleans up the child.
        let _stop = StopFlood(flood_tx);
        job_ready_rx.await?;

        // Pause `node-storage` so Frame #1 blocks inside `Runtime::handle`
        // while the remaining 15 frames actually arrive in `link.inbound`
        // (verified deterministically via `inbound_enqueued` + `queued_ops()`).
        // Dropping `resume_tx` on early error automatically unblocks `store`.
        let (paused_tx, paused_rx) = oneshot::channel();
        let (resume_tx, resume_rx) = oneshot::channel();
        if !store.try_enqueue(move |_| {
            let _ = paused_tx.send(());
            let _ = resume_rx.blocking_recv();
        }) {
            return Err("failed to enqueue node-storage pause".into());
        }
        timeout(Duration::from_secs(2), paused_rx)
            .await
            .map_err(|_| "store pause timed out")??;
        let burst_base = inbound_enqueued.load(std::sync::atomic::Ordering::Acquire);
        let _ = store_paused_tx.send(());
        burst_sent_rx.await?;
        timeout(Duration::from_secs(2), async {
            while store.queued_ops() == 0
                || inbound_enqueued.load(std::sync::atomic::Ordering::Acquire) < burst_base + BURST
            {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .map_err(|_| "waiting for inbound burst enqueue + Frame #1 store block timed out")?;

        // Queue Inspect #1 on the Unix socket while Frame #1 is blocked in
        // `store` and all remaining 15 burst frames are already in `link.inbound`,
        // then unblock `node-storage`.
        let mut first = UnixStream::connect(&socket_path).await?;
        let mut bytes = serde_json::to_vec(&inspect_req)?;
        bytes.push(b'\n');
        first.write_all(&bytes).await?;
        first.shutdown().await?;
        let _ = resume_tx.send(());

        bytes.clear();
        timeout(Duration::from_secs(2), first.read_to_end(&mut bytes))
            .await
            .map_err(|_| "Inspect #1 read timed out")??;
        let reply = ControlReply::decode(&bytes)?;
        if reply.error.is_some() || !reply.ready || reply.epoch != Some(epoch) {
            return Err(format!("unexpected Inspect #1 reply: {reply:?}").into());
        }

        // Send two more Inspect calls under ongoing continuous inbound flood.
        for idx in 2..=3 {
            let mut client = UnixStream::connect(&socket_path).await?;
            let mut bytes = serde_json::to_vec(&inspect_req)?;
            bytes.push(b'\n');
            client.write_all(&bytes).await?;
            client.shutdown().await?;
            bytes.clear();
            timeout(Duration::from_secs(2), client.read_to_end(&mut bytes))
                .await
                .map_err(|_| format!("Inspect #{idx} read timed out"))??;
            let reply = ControlReply::decode(&bytes)?;
            if reply.error.is_some() || !reply.ready || reply.epoch != Some(epoch) {
                return Err(format!("unexpected Inspect #{idx} reply: {reply:?}").into());
            }
        }
        // Confirm inbound flood kept draining past the initial 3-frame ACK
        // window and made progress after all three Inspect calls completed.
        let target = rejected_count
            .load(std::sync::atomic::Ordering::Acquire)
            .max(4)
            + 2;
        timeout(Duration::from_secs(10), async {
            while rejected_count.load(std::sync::atomic::Ordering::Acquire) < target {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .map_err(|_| "post-Inspect inbound flood progress timed out")?;
        TestResult::Ok(())
    };

    let joined = timeout(Duration::from_secs(15), async {
        tokio::join!(
            runtime.session(&mut link, &control, epoch, &mut window),
            inspect_client,
        )
    })
    .await;
    // Always terminate the active child and shut down runtime cleanly before
    // propagating any test error or timeout.
    control.send_replace(Stop::Shutdown);
    let shutdown_res = runtime.shutdown(None).await;
    let store_res = store.close().await;
    let (session_res, client_res) =
        joined.map_err(|_| "session + inspect_client join timed out")?;
    client_res?;
    // Peer-initiated close(1000) while Node has queued ExecuteRes frames may
    // surface as normal reconnectable Error::HubConnection from `pump()`.
    assert!(
        matches!(session_res, Ok(()) | Err(Error::HubConnection)),
        "unexpected session exit: {session_res:?}"
    );
    flooder.await??;
    // On single-threaded `#[tokio::test]`, `Event::Local` observing
    // `!link.inbound.is_empty()` is atomic with `tokio::select!`: a biased
    // `link.inbound` branch can never execute `Event::Local` with a non-empty
    // inbound queue (`local_while_inbound_ready` would be strictly 0).
    assert!(
        window.local_while_inbound_ready >= 1,
        "expected at least one Inspect selected while link.inbound was non-empty"
    );
    assert!(rejected_count.load(std::sync::atomic::Ordering::Acquire) >= 6);
    shutdown_res?;
    store_res?;
    Ok(())
}

#[tokio::test]
async fn stop_if_idle_and_finish_reject_node_ownership_conflicts() -> TestResult {
    use std::os::unix::{fs::PermissionsExt, net::UnixListener as StdUnixListener};

    let send_control =
        async |socket_path: &Path, request: ControlRequest| -> TestResult<ControlReply> {
            let mut client = UnixStream::connect(socket_path).await?;
            let mut bytes = serde_json::to_vec(&request)?;
            bytes.push(b'\n');
            client.write_all(&bytes).await?;
            client.shutdown().await?;
            bytes.clear();
            client.read_to_end(&mut bytes).await?;
            Ok(ControlReply::decode(&bytes)?)
        };

    // 1) Stray .n.sock and tampered node.sock permissions introduced while
    //    stop_if_idle is awaiting Store must reject with IdentityConflict
    //    under state.lock without committing StoppingNode.
    {
        let Fixture {
            temp,
            state: _state,
            identity,
            peer,
            store,
            hub,
            executor,
        } = Fixture::start().await?;
        let (dir, mut guards, mut server, mut state) = managed(&temp, &identity)?;
        let (control, _) = watch::channel(Stop::Running);
        let mut connector = Connector::new(&hub, 4);
        let (session, _socket) = tokio::join!(connector.next(&control), enter(&peer, &identity));
        let (mut link, epoch) = session?.ok_or("missing link")?;
        link.managed_hub = Some(guards.managed_hub(&state));
        let window = Window {
            started: true,
            ..Window::default()
        };
        let mut runtime = Runtime::new(&store, executor, 4);
        runtime.local = Some(&mut server);

        state.phase = Phase::Frozen {
            attempt_id: LocalId::new(),
            expires_ns: MonotonicClock::now()?
                .checked_add(Duration::from_secs(30))
                .ok_or("expiry")?
                .as_nanos(),
            session: Some(SessionProof { epoch, enqueued: 0 }),
        };
        dir.lock()?.write(&state.encode()?)?;
        let socket_path = dir.verify_socket("node.sock")?;
        let stop_req = ControlRequest {
            identity: state.identity(Service::Node)?,
            command: Control::StopIfIdle {
                expected: state.phase,
            },
        };

        // (a) Stray .n.sock created during Store wait -> IdentityConflict.
        let (entered, waiting) = oneshot::channel();
        let (release, blocker) = std::sync::mpsc::channel();
        assert!(store.try_enqueue(move |_| {
            let _ = entered.send(());
            let _ = blocker.recv_timeout(Duration::from_secs(5));
        }));
        waiting.await?;
        let reply_task = tokio::spawn({
            let path = socket_path.clone();
            async move { send_control(&path, stop_req).await }
        });
        let command = Server::next(&mut runtime.local).await;
        let stage_path = dir.root().join(".n.sock");
        let stage_bound = {
            let mut check =
                std::pin::pin!(runtime.local_command(command, &link, epoch, &window, &control));
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while store.queued_ops() == 0 {
                assert!(futures_util::poll!(&mut check).is_pending());
                assert!(tokio::time::Instant::now() < deadline);
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            let bound = StdUnixListener::bind(&stage_path)?;
            std::fs::set_permissions(&stage_path, std::fs::Permissions::from_mode(0o600))?;
            release.send(())?;
            assert!(!check.await);
            bound
        };
        let reply = reply_task.await??;
        assert_eq!(reply.error, Some(Reason::IdentityConflict));
        assert!(!reply.ready);
        assert_eq!(reply.phase, Phase::Initializing);
        assert_eq!(Installation::decode(&dir.read()?, dir.root())?, state);
        // Inspect under stray .n.sock also returns conflict_reply (!ready).
        let inspect_req = ControlRequest {
            identity: state.identity(Service::Node)?,
            command: Control::Inspect,
        };
        let inspect_task = tokio::spawn({
            let path = socket_path.clone();
            async move { send_control(&path, inspect_req).await }
        });
        let inspect_reply = timeout(Duration::from_secs(2), async {
            let mut local = runtime.local.as_deref_mut();
            let next_fut = Server::next(&mut local);
            tokio::select! {
                _ = next_fut => Err("Inspect unexpectedly passed auth under stray .n.sock".into()),
                res = inspect_task => res?,
            }
        })
        .await??;
        assert_eq!(inspect_reply.error, Some(Reason::IdentityConflict));
        assert!(!inspect_reply.ready);
        assert_eq!(inspect_reply.phase, Phase::Initializing);
        drop(stage_bound);
        std::fs::remove_file(&stage_path)?;

        // (b) node.sock mode tampered to 0640 during Store wait -> conflict_reply.
        let (entered, waiting) = oneshot::channel();
        let (release, blocker) = std::sync::mpsc::channel();
        assert!(store.try_enqueue(move |_| {
            let _ = entered.send(());
            let _ = blocker.recv_timeout(Duration::from_secs(5));
        }));
        waiting.await?;
        let reply_task = tokio::spawn({
            let path = socket_path.clone();
            async move { send_control(&path, stop_req).await }
        });
        let command = Server::next(&mut runtime.local).await;
        {
            let mut check =
                std::pin::pin!(runtime.local_command(command, &link, epoch, &window, &control));
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while store.queued_ops() == 0 {
                assert!(futures_util::poll!(&mut check).is_pending());
                assert!(tokio::time::Instant::now() < deadline);
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o640))?;
            release.send(())?;
            assert!(!check.await);
        }
        let reply = reply_task.await??;
        assert_eq!(reply.error, Some(Reason::IdentityConflict));
        assert!(!reply.ready);
        assert_eq!(reply.phase, Phase::Initializing);
        assert_eq!(Installation::decode(&dir.read()?, dir.root())?, state);
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;

        // (b2) Replacing node.sock with a different active 0600 UDS inode
        //      during Store wait is caught under state.lock before StoppingNode.
        let (entered, waiting) = oneshot::channel();
        let (release, blocker) = std::sync::mpsc::channel();
        assert!(store.try_enqueue(move |_| {
            let _ = entered.send(());
            let _ = blocker.recv_timeout(Duration::from_secs(5));
        }));
        waiting.await?;
        let reply_task = tokio::spawn({
            let path = socket_path.clone();
            async move { send_control(&path, stop_req).await }
        });
        let command = Server::next(&mut runtime.local).await;
        let retained_node_sock = dir.root().join("node.sock.old");
        let replacement_node_sock = {
            let mut check =
                std::pin::pin!(runtime.local_command(command, &link, epoch, &window, &control));
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while store.queued_ops() == 0 {
                assert!(futures_util::poll!(&mut check).is_pending());
                assert!(tokio::time::Instant::now() < deadline);
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            std::fs::rename(&socket_path, &retained_node_sock)?;
            let bound = StdUnixListener::bind(&socket_path)?;
            std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;
            release.send(())?;
            assert!(!check.await);
            bound
        };
        let reply = reply_task.await??;
        assert_eq!(reply.error, Some(Reason::IdentityConflict));
        assert!(!reply.ready);
        assert_eq!(reply.phase, Phase::Initializing);
        assert_eq!(Installation::decode(&dir.read()?, dir.root())?, state);
        drop(replacement_node_sock);
        std::fs::rename(&retained_node_sock, &socket_path)?;

        // (c) Stray .h.sock bound during Store wait prevents Node from
        //     stopping when Hub ownership is already conflicted.
        let (entered, waiting) = oneshot::channel();
        let (release, blocker) = std::sync::mpsc::channel();
        assert!(store.try_enqueue(move |_| {
            let _ = entered.send(());
            let _ = blocker.recv_timeout(Duration::from_secs(5));
        }));
        waiting.await?;
        let reply_task = tokio::spawn({
            let path = socket_path.clone();
            async move { send_control(&path, stop_req).await }
        });
        let command = Server::next(&mut runtime.local).await;
        let hub_stage = dir.root().join(".h.sock");
        let hub_stage_bound = {
            let mut check =
                std::pin::pin!(runtime.local_command(command, &link, epoch, &window, &control));
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while store.queued_ops() == 0 {
                assert!(futures_util::poll!(&mut check).is_pending());
                assert!(tokio::time::Instant::now() < deadline);
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            let bound = StdUnixListener::bind(&hub_stage)?;
            std::fs::set_permissions(&hub_stage, std::fs::Permissions::from_mode(0o600))?;
            release.send(())?;
            assert!(!check.await);
            bound
        };
        let reply = reply_task.await??;
        assert_eq!(reply.error, Some(Reason::IdentityConflict));
        assert_eq!(Installation::decode(&dir.read()?, dir.root())?, state);
        drop(hub_stage_bound);
        std::fs::remove_file(&hub_stage)?;

        // (c2) Replacing hub/hub.lock with a foreign LOCK_EX inode during Store
        //      wait rejects StopIfIdle with IdentityConflict.
        let (entered, waiting) = oneshot::channel();
        let (release, blocker) = std::sync::mpsc::channel();
        assert!(store.try_enqueue(move |_| {
            let _ = entered.send(());
            let _ = blocker.recv_timeout(Duration::from_secs(5));
        }));
        waiting.await?;
        let reply_task = tokio::spawn({
            let path = socket_path.clone();
            async move { send_control(&path, stop_req).await }
        });
        let command = Server::next(&mut runtime.local).await;
        let hub_lock_path = dir.root().join("hub/hub.lock");
        let hub_lock_backup = dir.root().join("hub/.hub.lock.bak");
        let foreign_hub_lock = {
            let mut check =
                std::pin::pin!(runtime.local_command(command, &link, epoch, &window, &control));
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while store.queued_ops() == 0 {
                assert!(futures_util::poll!(&mut check).is_pending());
                assert!(tokio::time::Instant::now() < deadline);
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            std::fs::rename(&hub_lock_path, &hub_lock_backup)?;
            let foreign = FileLock::acquire_exclusive(&hub_lock_path)?;
            release.send(())?;
            assert!(!check.await);
            foreign
        };
        let reply = reply_task.await??;
        assert_eq!(reply.error, Some(Reason::IdentityConflict));
        assert_eq!(Installation::decode(&dir.read()?, dir.root())?, state);
        drop(foreign_hub_lock);
        std::fs::remove_file(&hub_lock_path)?;
        std::fs::rename(&hub_lock_backup, &hub_lock_path)?;

        // (c3) Pre-rename lock.write failure (local.json chmod 0644 right before
        //      lock.write, after authenticate_owner) returns immediately without
        //      hanging in confirm_publication.
        let local_json = dir.root().join("local.json");
        let local_json_for_hook = local_json.clone();
        if let Some(server_ref) = runtime.local.as_deref() {
            server_ref.set_before_stop_write(move || {
                let _ = std::fs::set_permissions(
                    &local_json_for_hook,
                    std::fs::Permissions::from_mode(0o644),
                );
            });
        }
        let reply_task = tokio::spawn({
            let path = socket_path.clone();
            async move { send_control(&path, stop_req).await }
        });
        let command = Server::next(&mut runtime.local).await;
        let committed = timeout(
            Duration::from_millis(500),
            runtime.local_command(command, &link, epoch, &window, &control),
        )
        .await?;
        assert!(!committed);
        let reply = reply_task.await??;
        assert_eq!(reply.error, Some(Reason::IdentityConflict));
        assert!(!reply.ready);
        assert_eq!(reply.phase, Phase::Initializing);
        std::fs::set_permissions(&local_json, std::fs::Permissions::from_mode(0o600))?;
        assert_eq!(Installation::decode(&dir.read()?, dir.root())?, state);

        // (c4) Cleanly releasing the original hub/hub.lock inode (Hub exit)
        //      during Store wait reports Unavailable (not IdentityConflict).
        let (entered, waiting) = oneshot::channel();
        let (release, blocker) = std::sync::mpsc::channel();
        assert!(store.try_enqueue(move |_| {
            let _ = entered.send(());
            let _ = blocker.recv_timeout(Duration::from_secs(5));
        }));
        waiting.await?;
        let reply_task = tokio::spawn({
            let path = socket_path.clone();
            async move { send_control(&path, stop_req).await }
        });
        let command = Server::next(&mut runtime.local).await;
        {
            let mut check =
                std::pin::pin!(runtime.local_command(command, &link, epoch, &window, &control));
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while store.queued_ops() == 0 {
                assert!(futures_util::poll!(&mut check).is_pending());
                assert!(tokio::time::Instant::now() < deadline);
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            drop(guards.hub_lock.take());
            release.send(())?;
            assert!(!check.await);
        }
        // Released hub.lock WITH a still-live hub.sock listener must report
        // IdentityConflict rather than Unavailable.
        let reply = reply_task.await??;
        assert_eq!(reply.error, Some(Reason::IdentityConflict));
        assert_eq!(Installation::decode(&dir.read()?, dir.root())?, state);

        // Once hub.sock is closed (stale ECONNREFUSED socket on disk, matching
        // a cleanly stopped Hub), released hub.lock reports Unavailable.
        drop(guards.hub_sock.take());
        let reply_task = tokio::spawn({
            let path = socket_path.clone();
            async move { send_control(&path, stop_req).await }
        });
        let command = Server::next(&mut runtime.local).await;
        assert!(
            !runtime
                .local_command(command, &link, epoch, &window, &control)
                .await
        );
        let reply = reply_task.await??;
        assert_eq!(reply.error, Some(Reason::Unavailable));
        assert_eq!(Installation::decode(&dir.read()?, dir.root())?, state);

        // (c5) Cleanly released original hub.lock WITH simultaneous stray .h.sock
        //      still reports IdentityConflict (never masks .h.sock as Unavailable).
        let hub_stage = dir.root().join(".h.sock");
        let stage_bound = StdUnixListener::bind(&hub_stage)?;
        std::fs::set_permissions(&hub_stage, std::fs::Permissions::from_mode(0o600))?;
        let reply_task = tokio::spawn({
            let path = socket_path.clone();
            async move { send_control(&path, stop_req).await }
        });
        let command = Server::next(&mut runtime.local).await;
        assert!(
            !runtime
                .local_command(command, &link, epoch, &window, &control)
                .await
        );
        let reply = reply_task.await??;
        assert_eq!(reply.error, Some(Reason::IdentityConflict));
        assert_eq!(Installation::decode(&dir.read()?, dir.root())?, state);
        drop(stage_bound);
        std::fs::remove_file(&hub_stage)?;
        guards.hub_lock = Some(FileLock::acquire_existing(&hub_lock_path)?);

        // (d) Replacing node/node.lock with a foreign-locked 0600 inode during
        //     Store wait rejects StopIfIdle and subsequent Inspect.
        let (entered, waiting) = oneshot::channel();
        let (release, blocker) = std::sync::mpsc::channel();
        assert!(store.try_enqueue(move |_| {
            let _ = entered.send(());
            let _ = blocker.recv_timeout(Duration::from_secs(5));
        }));
        waiting.await?;
        let reply_task = tokio::spawn({
            let path = socket_path.clone();
            async move { send_control(&path, stop_req).await }
        });
        let command = Server::next(&mut runtime.local).await;
        let node_lock_path = dir.root().join("node/node.lock");
        let foreign_lock = {
            let mut check =
                std::pin::pin!(runtime.local_command(command, &link, epoch, &window, &control));
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while store.queued_ops() == 0 {
                assert!(futures_util::poll!(&mut check).is_pending());
                assert!(tokio::time::Instant::now() < deadline);
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            std::fs::remove_file(&node_lock_path)?;
            let foreign = FileLock::acquire_exclusive(&node_lock_path)?;
            release.send(())?;
            assert!(!check.await);
            foreign
        };
        let reply = reply_task.await??;
        assert_eq!(reply.error, Some(Reason::IdentityConflict));
        assert_eq!(Installation::decode(&dir.read()?, dir.root())?, state);

        // Subsequent Inspect also returns IdentityConflict (never ready=true).
        let inspect_req = ControlRequest {
            identity: state.identity(Service::Node)?,
            command: Control::Inspect,
        };
        let inspect_task = tokio::spawn({
            let path = socket_path.clone();
            async move { send_control(&path, inspect_req).await }
        });
        let reply = timeout(Duration::from_secs(2), async {
            let mut local = runtime.local.as_deref_mut();
            let next_fut = Server::next(&mut local);
            tokio::select! {
                _ = next_fut => Err("Inspect unexpectedly passed auth under foreign node.lock".into()),
                res = inspect_task => res?,
            }
        })
        .await??;
        assert_eq!(reply.error, Some(Reason::IdentityConflict));
        assert!(!reply.ready);
        assert_eq!(reply.phase, Phase::Initializing);

        drop(foreign_lock);
        drop(runtime);
        assert!(!server.stopping());
        store.close().await?;
    }

    // 2) Replacing node/node.lock after StoppingNode prevents confirm_publication
    //    from committing StoppingNode (yet exits promptly on Stop::Shutdown even
    //    while state.lock is held) and prevents Server::finish() from publishing
    //    NodeStopped.
    {
        let Fixture {
            temp,
            state: _state,
            identity,
            store,
            ..
        } = Fixture::start().await?;
        let (dir, _locked, mut server, mut state) = managed(&temp, &identity)?;
        let (control, _) = watch::channel(Stop::Running);
        let attempt_id = LocalId::new();
        state.phase = Phase::StoppingNode { attempt_id };
        dir.lock()?.write(&state.encode()?)?;

        // First verify confirm_publication refuses to confirm while node.lock
        // is replaced, and exits immediately on Stop::Shutdown even with
        // state.lock held.
        let node_lock_path = dir.root().join("node/node.lock");
        let saved_backup = dir.root().join("node/.node.lock.bak");
        std::fs::rename(&node_lock_path, &saved_backup)?;
        let foreign_lock = FileLock::acquire_exclusive(&node_lock_path)?;
        assert!(
            timeout(
                Duration::from_millis(80),
                server.confirm_publication(state.clone(), &control)
            )
            .await
            .is_err()
        );
        assert!(!server.stopping());
        let held_state_lock = dir.lock()?;
        let (stopped, _) = watch::channel(Stop::Shutdown);
        assert!(
            !timeout(
                Duration::from_millis(200),
                server.confirm_publication(state.clone(), &stopped)
            )
            .await?
        );
        assert!(!server.stopping());
        drop(held_state_lock);
        drop(foreign_lock);
        std::fs::remove_file(&node_lock_path)?;
        std::fs::rename(&saved_backup, &node_lock_path)?;

        // With original node.lock restored, confirm_publication commits decision,
        // and replacing node.lock before finish() blocks NodeStopped.
        assert!(server.confirm_publication(state.clone(), &control).await);
        assert!(server.stopping());

        std::fs::remove_file(&node_lock_path)?;
        let foreign_lock = FileLock::acquire_exclusive(&node_lock_path)?;
        store.close().await?;
        assert!(server.finish().is_err());
        assert_eq!(
            Installation::decode(&dir.read()?, dir.root())?.phase,
            Phase::StoppingNode { attempt_id }
        );
        drop(foreign_lock);
    }

    // 3) Node Command::read classifies transient OS I/O errors from
    //    authenticate_owner as VerificationFailed rather than IdentityConflict,
    //    while permanent conflicts still return IdentityConflict.
    {
        let Fixture {
            temp,
            state: _state,
            identity,
            store,
            ..
        } = Fixture::start().await?;
        let (dir, _guards, server, state) = managed(&temp, &identity)?;
        let owner_for_test = server.owner_clone();
        let req = ControlRequest {
            identity: state.identity(Service::Node)?,
            command: Control::Inspect,
        };
        let mut req_bytes = serde_json::to_vec(&req)?;
        req_bytes.push(b'\n');

        // (a) Transient OS I/O on Inspect and post-Freeze StopIfIdle ->
        //     VerificationFailed (not IdentityConflict).
        let frozen_stop_req = ControlRequest {
            identity: state.identity(Service::Node)?,
            command: Control::StopIfIdle {
                expected: Phase::Frozen {
                    attempt_id: LocalId::new(),
                    expires_ns: u64::MAX,
                    session: Some(SessionProof {
                        epoch: 1,
                        enqueued: 0,
                    }),
                },
            },
        };
        let mut frozen_stop_bytes = serde_json::to_vec(&frozen_stop_req)?;
        frozen_stop_bytes.push(b'\n');
        for wire in [&req_bytes, &frozen_stop_bytes] {
            let (mut client, server_side) = UnixStream::pair()?;
            client.write_all(wire).await?;
            client.shutdown().await?;
            let cmd = super::control::Command::read_with(
                server_side,
                owner_for_test.clone(),
                identity.node_id,
                |_, _, _| {
                    Err(Error::Platform(efferian_platform::PlatformError::Io {
                        operation: "open_lock",
                        path: Some(PathBuf::from("/tmp/node.lock")),
                        source: std::io::Error::from(std::io::ErrorKind::Interrupted),
                    }))
                },
            )
            .await;
            assert!(cmd.is_none());
            let mut reply_bytes = Vec::new();
            client.read_to_end(&mut reply_bytes).await?;
            let reply = ControlReply::decode(&reply_bytes)?;
            assert_eq!(reply.error, Some(Reason::VerificationFailed));
            assert!(!reply.ready);
            assert_eq!(reply.phase, Phase::Initializing);
        }

        // (b) Permanent ownership conflict -> IdentityConflict.
        let (mut client, server_side) = UnixStream::pair()?;
        client.write_all(&req_bytes).await?;
        client.shutdown().await?;
        let cmd = super::control::Command::read_with(
            server_side,
            owner_for_test,
            identity.node_id,
            |_, _, _| Err(crate::local::CONFLICT),
        )
        .await;
        assert!(cmd.is_none());
        let mut reply_bytes = Vec::new();
        client.read_to_end(&mut reply_bytes).await?;
        let reply = ControlReply::decode(&reply_bytes)?;
        assert_eq!(reply.error, Some(Reason::IdentityConflict));
        assert!(!reply.ready);
        assert_eq!(reply.phase, Phase::Initializing);

        // (c) classify_auth_error and combine_post_error_reason separate
        //     transient OS I/O from permanent conflicts without downgrading
        //     an already-proved IdentityConflict from stop_if_idle.
        let transient_err = Error::Platform(efferian_platform::PlatformError::Io {
            operation: "read_file",
            path: Some(dir.root().join("local.json")),
            source: std::io::Error::from(std::io::ErrorKind::WouldBlock),
        });
        let changed_err = Error::Platform(efferian_platform::PlatformError::LockFileChanged {
            path: dir.root().join("node/node.lock"),
        });
        assert_eq!(
            super::control::classify_auth_error(&transient_err),
            Reason::VerificationFailed
        );
        assert_eq!(
            super::control::classify_auth_error(&changed_err),
            Reason::IdentityConflict
        );
        assert_eq!(
            super::control::combine_post_error_reason(Reason::VerificationFailed, &transient_err),
            Reason::VerificationFailed
        );
        assert_eq!(
            super::control::combine_post_error_reason(Reason::Busy, &transient_err),
            Reason::VerificationFailed
        );
        assert_eq!(
            super::control::combine_post_error_reason(Reason::IdentityConflict, &transient_err),
            Reason::IdentityConflict
        );
        assert_eq!(
            super::control::combine_post_error_reason(Reason::VerificationFailed, &changed_err),
            Reason::IdentityConflict
        );
        store.close().await?;
    }

    Ok(())
}
