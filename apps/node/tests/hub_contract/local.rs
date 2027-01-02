use std::process::Stdio;

use efferian_platform::{FileLock, LocalDir, MonotonicClock, PlatformError};
use efferian_protocol::{
    BridgeEnvelope, BridgeMessage, BridgeReceiver, ExecuteReqPayload, HelloAckPayload, LocalId,
    ProcessInput, ReceiptAckPayload, RequestKey, ResolvedAction, TerminalExecutionState,
    decode_bridge_frame, encode_bridge_frame,
    local::{
        Admission, Control, ControlReply, ControlRequest, HubPins, Installation, LocalNode, Phase,
        Reason, Registration, Service, SessionProof,
    },
};
use futures_util::{SinkExt, StreamExt};
use tokio::net::{UnixListener, UnixStream};
use tokio_tungstenite::{
    WebSocketStream, accept_async,
    tungstenite::{Message, protocol::CloseFrame},
};

use super::*;

struct Managed {
    peer: Peer,
    dir: LocalDir,
    hub: UnixListener,
    _hub_lock: FileLock,
    launch: LocalId,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Live,
    Stale,
    Recovery,
}

impl Managed {
    async fn new() -> TestResult<Self> {
        let mut peer = Peer::new().await?;
        peer.identity.hub_url.set_path("/");
        let root = PrivateFs::ensure_private_dir(&peer.dir.join("cfg/local"))?;
        let work_root = PrivateFs::ensure_private_dir(&peer.dir.join("work"))?;
        for name in ["local.lock", "state.lock"] {
            drop(FileLock::acquire_exclusive(&root.join(name))?);
        }
        let installation_id = LocalId::new();
        for service in ["hub", "node"] {
            let path = PrivateFs::ensure_private_dir(&root.join(service))?;
            drop(FileLock::acquire_exclusive(
                &path.join(format!("{service}.lock")),
            )?);
            PrivateFs::write_private_file_atomic(
                &path,
                "managed",
                installation_id.to_string().as_bytes(),
            )?;
        }
        let launch = LocalId::new();
        let state = Installation {
            version: 2,
            installation_id,
            endpoint: format!("http://{}", peer.listener.local_addr()?),
            hub: Some(HubPins {
                hub_id: peer.identity.hub_id,
                history_id: peer.identity.history_id,
            }),
            hub_launch_id: LocalId::new(),
            root: root.clone(),
            node: Some(LocalNode {
                launch_id: launch,
                work_root,
                registration: Registration::Enrolling,
            }),
            phase: Phase::Open,
            last_failure: None,
        };
        PrivateFs::write_private_file_atomic(&root, "local.json", &state.encode()?)?;
        let dir = LocalDir::open(&root)?;
        let hub_lock = FileLock::acquire_existing(&root.join("hub/hub.lock"))?;
        let hub = UnixListener::from_std(dir.bind_socket("hub.sock")?.0)?;
        Ok(Self {
            peer,
            dir,
            hub,
            _hub_lock: hub_lock,
            launch,
        })
    }

    fn state(&self) -> TestResult<Installation> {
        Ok(Installation::decode(&self.dir.read()?, self.dir.root())?)
    }

    fn change(&self, mutate: impl FnOnce(&mut Installation)) -> TestResult {
        let lock = self.dir.lock()?;
        let mut state = self.state()?;
        mutate(&mut state);
        lock.write(&state.encode()?)?;
        Ok(())
    }

    fn command(&self, action: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_efferian-node"));
        command
            .env_clear()
            .env("TOKIO_WORKER_THREADS", "1")
            .kill_on_drop(true)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .arg(action)
            .arg("--state-dir")
            .arg(self.dir.root().join("node"))
            .arg("--local-root")
            .arg(self.dir.root())
            .arg("--launch-id")
            .arg(self.launch.to_string());
        command
    }

    async fn inspect(&self, mode: Mode) -> TestResult {
        let record = self.state()?;
        let mut identity = record.identity(Service::Hub)?;
        let mut stream = self.hub.accept().await?.0;
        self.peer
            .check_request(&mut stream, Inspect(identity))
            .await?;
        if mode == Mode::Stale {
            identity.launch_id = LocalId::new();
        }
        let body = ControlReply {
            identity,
            endpoint: record.endpoint,
            phase: record.phase,
            admission: if mode == Mode::Recovery || matches!(record.phase, Phase::Frozen { .. }) {
                Admission::Closed
            } else {
                Admission::Open
            },
            reopen_required: false,
            ready: mode != Mode::Recovery,
            epoch: None,
            error: None,
        };
        stream
            .write_all(response(200, json!(body)).as_bytes())
            .await?;
        Ok(())
    }

    async fn info(&self) -> TestResult {
        let mut stream = self.hub.accept().await?.0;
        self.peer.check_request(&mut stream, Info).await?;
        stream
            .write_all(response(200, self.peer.info()).as_bytes())
            .await?;
        Ok(())
    }

    async fn enroll(&self, answer: Option<String>) -> TestResult<Output> {
        let mut child = self
            .command("enroll")
            .stdin(Stdio::piped())
            .arg("--token-stdin")
            .arg("--hub")
            .arg(self.state()?.endpoint)
            .arg("--hub-id")
            .arg(self.peer.identity.hub_id.to_string())
            .arg("--history-id")
            .arg(self.peer.identity.history_id.to_string())
            .spawn()?;
        child
            .stdin
            .take()
            .ok_or("stdin")?
            .write_all(self.peer.ticket.as_bytes())
            .await?;
        let exchange = async {
            self.inspect(if answer.is_some() {
                Mode::Live
            } else {
                Mode::Stale
            })
            .await?;
            if let Some(answer) = answer {
                self.info().await?;
                let mut stream = self.hub.accept().await?.0;
                self.peer.check_request(&mut stream, New).await?;
                assert_eq!(
                    self.state()?
                        .node
                        .ok_or("lost enrollment intent")?
                        .registration,
                    Registration::Exchanging
                );
                stream.write_all(answer.as_bytes()).await?;
            }
            tokio::select! {
                result = child.wait_with_output() => Ok::<_, Box<dyn std::error::Error>>(result?),
                _ = self.hub.accept() => Err("unexpected enrollment retry".into()),
            }
        };
        tokio::select! {
            result = timeout(Duration::from_secs(5), exchange) => result?,
            _ = self.peer.listener.accept() => Err("the Node contacted the TCP listener".into()),
        }
    }

    async fn initialize(&self) -> TestResult {
        let output = self
            .enroll(Some(response(200, self.peer.exchanged())))
            .await?;
        assert!(output.status.success(), "{output:?}");
        assert!(output.stdout.is_empty());
        assert_eq!(self.state()?.node_id(), Some(self.peer.identity.node_id));
        Ok(())
    }

    async fn control(&self, command: Control) -> TestResult<ControlReply> {
        let identity = self.state()?.identity(Service::Node)?;
        let mut bytes = serde_json::to_vec(&ControlRequest { identity, command })?;
        bytes.push(b'\n');
        let mut stream = UnixStream::connect(self.dir.verify_socket("node.sock")?).await?;
        stream.write_all(&bytes).await?;
        stream.shutdown().await?;
        bytes.clear();
        stream.read_to_end(&mut bytes).await?;
        let reply = ControlReply::decode(&bytes)?;
        assert_eq!(reply.identity, identity);
        assert_eq!(reply.endpoint, self.state()?.endpoint);
        assert_eq!(reply.admission, Admission::Unknown);
        Ok(reply)
    }

    fn freeze(&self, epoch: u64, enqueued: u64) -> TestResult<Phase> {
        let phase = Phase::Frozen {
            attempt_id: LocalId::new(),
            expires_ns: MonotonicClock::now()?
                .checked_add(Duration::from_secs(30))
                .ok_or("expiry")?
                .as_nanos(),
            session: Some(SessionProof { epoch, enqueued }),
        };
        self.change(|state| state.phase = phase)?;
        Ok(phase)
    }

    async fn refused(&self, expected: Phase, reason: Reason) -> TestResult {
        let before = self.state()?;
        let reply = self.control(Control::StopIfIdle { expected }).await?;
        assert_eq!(reply.error, Some(reason));
        assert_eq!(self.state()?, before);
        Ok(())
    }

    async fn malformed(&self, expected: Phase) -> TestResult {
        let current = self.state()?;
        let mut stop = ControlRequest {
            identity: current.identity(Service::Node)?,
            command: Control::StopIfIdle { expected },
        };
        let line = serde_json::to_string(&stop)?;
        stop.identity.launch_id = LocalId::new();
        let stale = serde_json::to_string(&stop)?;
        let oversized = format!("{line:16385}\n");
        for bytes in [format!("{line}\n{line}\n"), oversized, line] {
            let mut socket = UnixStream::connect(self.dir.verify_socket("node.sock")?).await?;
            socket.write_all(bytes.as_bytes()).await?;
            socket.shutdown().await?;
            let mut reply = Vec::new();
            socket.read_to_end(&mut reply).await?;
            assert!(reply.is_empty());
            assert_eq!(self.state()?, current);
        }
        let mut socket = UnixStream::connect(self.dir.verify_socket("node.sock")?).await?;
        socket.write_all(format!("{stale}\n").as_bytes()).await?;
        socket.shutdown().await?;
        let mut reply = Vec::new();
        socket.read_to_end(&mut reply).await?;
        assert_eq!(reply.pop(), Some(b'\n'));
        let parsed = ControlReply::decode(&reply)?;
        assert_eq!(parsed.error, Some(Reason::IdentityConflict));
        assert_eq!(parsed.phase, Phase::Initializing);
        assert!(!parsed.ready);
        assert_eq!(self.state()?, current);
        Ok(())
    }
}

#[tokio::test]
async fn only_a_proven_refusal_discards_the_exchange_intent() -> TestResult {
    for (response, expected) in [
        (None, Some(Registration::Enrolling)),
        (
            Some(problem(503, "storage_pressure", true)),
            Some(Registration::Enrolling),
        ),
        (
            Some(problem(409, "node_name_in_use", false)),
            Some(Registration::Enrolling),
        ),
        (
            Some(problem(503, "overloaded", true)),
            Some(Registration::Exchanging),
        ),
        (Some(String::new()), Some(Registration::Exchanging)),
        (
            Some(response(200, json!({}))),
            Some(Registration::Exchanging),
        ),
    ] {
        let local = Managed::new().await?;
        let output = local.enroll(response).await?;
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("eff_"));
        assert_eq!(local.state()?.node.map(|n| n.registration), expected);
        for file in ["node.sqlite3", "node.token"] {
            assert!(!local.dir.root().join("node").join(file).exists());
        }
    }
    Ok(())
}

#[tokio::test]
async fn managed_state_refuses_unfenced_launches_and_runtime_overrides() -> TestResult {
    let local = Managed::new().await?;
    local.initialize().await?;
    let node = local.dir.root().join("node");
    let before = local.state()?;
    let mut manual = Command::new(env!("CARGO_BIN_EXE_efferian-node"));
    manual
        .env_clear()
        .kill_on_drop(true)
        .arg("serve")
        .arg("--state-dir")
        .arg(&node);
    let mut override_root = local.command("serve");
    override_root.arg("--allowed-cwd-root").arg("/");
    let mut overridden_env = local.command("serve");
    overridden_env.env("EFFERIAN_NODE_ALLOWED_SSH_ROOTS", "/");
    for mut command in [manual, override_root, overridden_env] {
        let output = timeout(Duration::from_secs(3), command.output()).await??;
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_eq!(local.state()?, before);
    }
    local.change(|state| {
        if let Some(node) = &mut state.node {
            node.launch_id = LocalId::new();
        }
    })?;
    let late = timeout(Duration::from_secs(3), local.command("serve").output()).await??;
    assert_eq!(late.status.code(), Some(1));
    assert!(!local.dir.root().join("node.sock").exists());
    assert!(!node.join("ephemeral").exists());
    Ok(())
}

type Bridge = WebSocketStream<UnixStream>;

async fn send(socket: &mut Bridge, epoch: u64, message: BridgeMessage) -> TestResult {
    let bytes = encode_bridge_frame(&BridgeEnvelope { epoch, message })?;
    socket
        .send(Message::text(std::str::from_utf8(&bytes)?.to_owned()))
        .await?;
    Ok(())
}

async fn recv(socket: &mut Bridge, epoch: u64) -> TestResult<BridgeMessage> {
    let frame = socket.next().await.ok_or("session ended")??;
    let envelope = decode_bridge_frame(&frame.into_data(), BridgeReceiver::Hub)?;
    assert_eq!(envelope.epoch, epoch);
    Ok(envelope.message)
}

impl Managed {
    async fn handshake(&self, epoch: u64, pending: Option<ExecutionId>) -> TestResult<Bridge> {
        let prior = self.state()?.node_id();
        self.inspect(Mode::Live).await?;
        self.info().await?;
        let mut socket = accept_async(self.hub.accept().await?.0).await?;
        let identity = &self.peer.identity;
        assert_eq!(self.state()?.node_id(), prior);
        send(
            &mut socket,
            epoch,
            BridgeMessage::HelloAck(HelloAckPayload {
                hub_id: identity.hub_id,
                history_id: identity.history_id,
                node_id: identity.node_id,
                session_epoch: epoch,
            }),
        )
        .await?;
        let BridgeMessage::RosterSync(roster) = recv(&mut socket, epoch).await? else {
            return Err("missing roster".into());
        };
        assert_eq!(self.state()?.node_id(), Some(identity.node_id));
        assert_eq!(
            roster.allowed_cwd_roots,
            [self.peer.dir.join("work").display().to_string()]
        );
        assert_eq!(roster.pending_receipt_count, u32::from(pending.is_some()));
        if let Some(id) = pending {
            assert!(
                matches!(recv(&mut socket, epoch).await?, BridgeMessage::ExecuteRes(result)
                if result.execution_id == id && result.state == TerminalExecutionState::Succeeded)
            );
            // SyncComplete is gated by a durable ACK of every replay.
            assert!(!self.control(Control::Inspect).await?.ready);
            self.acknowledge(&mut socket, epoch, id).await?;
        }
        assert!(matches!(
            recv(&mut socket, epoch).await?,
            BridgeMessage::SyncComplete(_)
        ));
        let reply = self.control(Control::Inspect).await?;
        assert!(reply.ready);
        assert_eq!(reply.epoch, Some(epoch));
        Ok(socket)
    }

    fn action(&self) -> ExecuteReqPayload {
        ExecuteReqPayload {
            execution_id: ExecutionId::new(),
            request_key: RequestKey {
                origin_history_id: self.peer.identity.history_id,
                caller_principal_id: PrincipalId::new_user(),
                request_id: RequestId::new(),
            },
            action: ResolvedAction::Command {
                program: "/bin/sh".into(),
                io: ProcessInput::Text { args: vec!["-c".into(),
                    "printf x >> runs; n=0; while [ ! -e release ] && [ $n -lt 250 ]; do n=$((n+1)); /bin/sleep 0.02; done".into()] },
                cwd: self.peer.dir.join("work").display().to_string(),
                env: Default::default(),
            },
            env_secrets: Default::default(),
            http_auth_headers: vec![],
            ssh_key_pem: None,
            runtime_ms: 60_000,
            max_output_bytes: 1024,
        }
    }

    async fn execute(&self, socket: &mut Bridge) -> TestResult<ExecutionId> {
        let request = self.action();
        let id = request.execution_id;
        send(socket, 1, BridgeMessage::ExecuteReq(request)).await?;
        assert!(
            matches!(recv(socket, 1).await?, BridgeMessage::ExecuteAck(ack)
            if ack.execution_id == id)
        );
        Ok(id)
    }

    async fn receipt(&self, socket: &mut Bridge, id: ExecutionId) -> TestResult {
        assert!(
            matches!(recv(socket, 1).await?, BridgeMessage::ExecuteRes(result)
            if result.execution_id == id && result.state == TerminalExecutionState::Succeeded)
        );
        Ok(())
    }

    async fn acknowledge(&self, socket: &mut Bridge, epoch: u64, id: ExecutionId) -> TestResult {
        send(
            socket,
            epoch,
            BridgeMessage::ReceiptAck(ReceiptAckPayload {
                execution_ids: vec![id],
            }),
        )
        .await?;
        let db = rusqlite::Connection::open_with_flags(
            self.dir.root().join("node/node.sqlite3"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        loop {
            let committed: bool = db.query_row(
                "SELECT acked_by_hub FROM execution_receipts WHERE execution_id=?1",
                [id.to_string()],
                |row| row.get(0),
            )?;
            if committed {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

#[tokio::test]
async fn managed_recovery_and_stop_are_bound_to_one_live_epoch_and_every_ack() -> TestResult {
    let local = Managed::new().await?;
    local.initialize().await?;
    // The enrollment helper died after publishing both files, before its
    // final marker. Only a pinned HelloAck can recover the registration.
    local.change(|state| {
        if let Some(node) = &mut state.node {
            node.registration = Registration::Exchanging;
        }
    })?;
    let child = local.command("serve").spawn()?;
    let check = async {
        let mut bridge = local.handshake(1, None).await?;
        assert!(matches!(
            FileLock::acquire_existing(&local.dir.root().join("node/node.lock")),
            Err(PlatformError::LockContended { .. })
        ));
        let id = local.execute(&mut bridge).await?;
        let busy = local.freeze(1, 1)?;
        local.refused(busy, Reason::Busy).await?;
        local.change(|state| state.phase = Phase::Open)?;
        fs::write(local.peer.dir.join("work/release"), b"")?;
        local.receipt(&mut bridge, id).await?;
        let pending = local.freeze(1, 1)?;
        local.refused(pending, Reason::ReceiptsPending).await?;
        local.acknowledge(&mut bridge, 1, id).await?;
        let in_transit = local.freeze(1, 2)?;
        local.refused(in_transit, Reason::DispatchPending).await?;
        let expired = Phase::Frozen {
            attempt_id: LocalId::new(),
            expires_ns: 1,
            session: Some(SessionProof {
                epoch: 1,
                enqueued: 1,
            }),
        };
        local.change(|state| state.phase = expired)?;
        local.refused(expired, Reason::Timeout).await?;

        // Retiring one attempt must invalidate late checks even before the
        // next session starts. A reconnect always starts its count at zero.
        let old = local.freeze(1, 1)?;
        local.change(|state| state.phase = Phase::Open)?;
        local.refused(old, Reason::IdentityConflict).await?;
        bridge.close(None).await?;
        let mut bridge = local.handshake(2, None).await?;
        let wrong_epoch = local.freeze(1, 0)?;
        local.refused(wrong_epoch, Reason::NodeUnavailable).await?;
        let wrong_count = local.freeze(2, 1)?;
        local.refused(wrong_count, Reason::DispatchPending).await?;
        let expected = local.freeze(2, 0)?;
        local.malformed(expected).await?;
        let attempt_id = expected.attempt().ok_or("missing stop attempt")?;
        let reply = local.control(Control::StopIfIdle { expected }).await?;
        assert_eq!(reply.error, None);
        assert_eq!(reply.phase, Phase::StoppingNode { attempt_id });
        assert!(matches!(bridge.next().await, Some(Ok(Message::Close(_)))));
        let output = child.wait_with_output().await?;
        assert!(output.status.success(), "{output:?}");
        assert_eq!(local.state()?.phase, Phase::NodeStopped { attempt_id });
        assert_eq!(fs::read(local.peer.dir.join("work/runs"))?, b"x");
        drop(FileLock::acquire_existing(
            &local.dir.root().join("node/node.lock"),
        )?);
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    tokio::select! {
        result = timeout(Duration::from_secs(12), check) => result?,
        _ = local.peer.listener.accept() => Err("unexpected TCP connection during reconnect".into()),
    }
}

#[tokio::test]
async fn frozen_reconnects_keep_the_receipt_but_recovery_is_a_terminal_refusal() -> TestResult {
    let local = Managed::new().await?;
    local.initialize().await?;
    let child = local.command("serve").spawn()?;
    let check = async {
        let mut bridge = local.handshake(1, None).await?;
        fs::write(local.peer.dir.join("work/release"), b"")?;
        let id = local.execute(&mut bridge).await?;
        local.receipt(&mut bridge, id).await?;
        let frozen = local.freeze(1, 1)?;
        bridge.close(None).await?;

        // The registration gate may win before or after Upgrade. Both
        // refusals are transient, and offline control cannot authorize exit.
        local.inspect(Mode::Live).await?;
        local.refused(frozen, Reason::NodeUnavailable).await?;
        local.info().await?;
        let mut request = local.hub.accept().await?.0;
        local.peer.check_request(&mut request, Upgrade).await?;
        request
            .write_all(problem(503, "overloaded", true).as_bytes())
            .await?;
        drop(request);
        local.inspect(Mode::Live).await?;
        local.info().await?;
        let mut gated = accept_async(local.hub.accept().await?.0).await?;
        gated
            .close(Some(CloseFrame {
                code: 1013.into(),
                reason: "".into(),
            }))
            .await?;
        local.change(|state| state.phase = Phase::Open)?;
        let mut bridge = local.handshake(2, Some(id)).await?;
        assert_eq!(fs::read(local.peer.dir.join("work/runs"))?, b"x");
        bridge.close(None).await?;

        local.inspect(Mode::Recovery).await?;
        local.info().await?;
        let mut request = local.hub.accept().await?.0;
        local.peer.check_request(&mut request, Upgrade).await?;
        request
            .write_all(problem(503, "admission_closed", false).as_bytes())
            .await?;
        drop(request);
        tokio::select! {
            output = child.wait_with_output() => {
                let output = output?;
                assert_eq!(output.status.code(), Some(1), "{output:?}");
                assert!(!String::from_utf8_lossy(&output.stderr).contains("eff_"));
            }
            _ = local.hub.accept() => return Err("recovery rejection was retried".into()),
        }
        assert_eq!(local.state()?.phase, Phase::Open);
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    tokio::select! {
        result = timeout(Duration::from_secs(12), check) => result?,
        _ = local.peer.listener.accept() => Err("unexpected TCP connection during reconnect".into()),
    }
}

#[tokio::test]
async fn blocked_checkpoint_does_not_report_a_clean_stop_or_reconnect() -> TestResult {
    let local = Managed::new().await?;
    local.initialize().await?;
    let child = local.command("serve").spawn()?;
    timeout(Duration::from_secs(12), async {
        let mut bridge = local.handshake(1, None).await?;
        // Keep a WAL snapshot from before the receipt. The Store can commit
        // the ACK and confirm idle but cannot complete its final checkpoint.
        let reader = rusqlite::Connection::open_with_flags(
            local.dir.root().join("node/node.sqlite3"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        reader.execute_batch("BEGIN; SELECT count(*) FROM execution_receipts")?;
        fs::write(local.peer.dir.join("work/release"), b"")?;
        let id = local.execute(&mut bridge).await?;
        local.receipt(&mut bridge, id).await?;
        local.acknowledge(&mut bridge, 1, id).await?;
        let expected = local.freeze(1, 1)?;
        let attempt_id = expected.attempt().ok_or("missing stop attempt")?;
        let decision = Phase::StoppingNode { attempt_id };
        let reply = local.control(Control::StopIfIdle { expected }).await?;
        assert_eq!(reply.error, None);
        assert_eq!(reply.phase, decision);
        assert!(matches!(bridge.next().await, Some(Ok(Message::Close(_)))));
        tokio::select! {
            output = child.wait_with_output() => {
                let output = output?;
                assert_eq!(output.status.code(), Some(1), "{output:?}");
            }
            _ = local.hub.accept() => return Err("reconnected after stop decision".into()),
        }
        assert_eq!(local.state()?.phase, decision);
        drop(reader);
        drop(FileLock::acquire_existing(
            &local.dir.root().join("node/node.lock"),
        )?);
        Ok::<_, Box<dyn std::error::Error>>(())
    })
    .await?
}

#[tokio::test]
async fn first_handshake_survives_preliminary_checking_phase_and_rollback() -> TestResult {
    let local = Managed::new().await?;
    local.initialize().await?;
    let attempt_id = LocalId::new();
    local.change(|state| state.phase = Phase::Checking { attempt_id })?;
    let mut child = local.command("serve").spawn()?;
    let check = async {
        // First login succeeds while Hub is in Checking without killing the
        // starting Node process; rolling Checking back to Open keeps epoch 1.
        let mut bridge = local.handshake(1, None).await?;
        let reply = local.control(Control::Inspect).await?;
        assert!(reply.ready);
        assert_eq!(reply.epoch, Some(1));
        assert_eq!(reply.phase, Phase::Checking { attempt_id });
        local.change(|state| state.phase = Phase::Open)?;
        let reply = local.control(Control::Inspect).await?;
        assert!(reply.ready);
        assert_eq!(reply.epoch, Some(1));
        assert_eq!(reply.phase, Phase::Open);
        assert!(child.try_wait()?.is_none());

        let expected = local.freeze(1, 0)?;
        let reply = local.control(Control::StopIfIdle { expected }).await?;
        assert_eq!(reply.error, None);
        assert!(matches!(bridge.next().await, Some(Ok(Message::Close(_)))));
        let output = child.wait_with_output().await?;
        assert!(output.status.success(), "{output:?}");
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    timeout(Duration::from_secs(12), check).await??;

    // Negative check: Checking + Exchanging is rejected both by
    // Installation::encode/validate and by managed serve on raw state.
    let mut invalid = local.state()?;
    invalid.phase = Phase::Checking { attempt_id };
    if let Some(node) = invalid.node.as_mut() {
        node.registration = Registration::Exchanging;
    }
    assert!(invalid.encode().is_err());
    local.dir.lock()?.write(&serde_json::to_vec(&invalid)?)?;
    let refused = local.command("serve").output().await?;
    assert!(!refused.status.success());
    Ok(())
}

#[tokio::test]
async fn managed_enroll_rejects_preexisting_staging_without_removing_it() -> TestResult {
    let local = Managed::new().await?;
    let staging = local.dir.root().join("node/.node-sqlite-stage");
    fs::create_dir(&staging)?;
    fs::set_permissions(&staging, fs::Permissions::from_mode(0o700))?;
    let keep = staging.join("keep");
    fs::write(&keep, b"preserve")?;

    let mut child = local
        .command("enroll")
        .stdin(Stdio::piped())
        .arg("--token-stdin")
        .arg("--hub")
        .arg(local.state()?.endpoint)
        .arg("--hub-id")
        .arg(local.peer.identity.hub_id.to_string())
        .arg("--history-id")
        .arg(local.peer.identity.history_id.to_string())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(local.peer.ticket.as_bytes()).await;
    }
    let output = timeout(Duration::from_secs(5), async {
        tokio::select! {
            result = child.wait_with_output() => Ok::<_, Box<dyn std::error::Error>>(result?),
            _ = local.hub.accept() => Err("enroll must fail before contacting Hub".into()),
        }
    })
    .await??;
    assert!(!output.status.success(), "{output:?}");
    assert_eq!(fs::read(&keep)?, b"preserve");
    Ok(())
}

#[tokio::test]
async fn exchanging_serve_refuses_when_hub_is_not_running() -> TestResult {
    let local = Managed::new().await?;
    local.initialize().await?;
    local.change(|state| {
        if let Some(node) = state.node.as_mut() {
            node.registration = Registration::Exchanging;
        }
    })?;
    // Release hub.lock and drop the Hub socket so the Hub is no longer running.
    let Managed {
        peer: _peer,
        dir,
        hub,
        _hub_lock,
        launch,
    } = local;
    drop(hub);
    drop(_hub_lock);

    let output = timeout(
        Duration::from_secs(5),
        Command::new(env!("CARGO_BIN_EXE_efferian-node"))
            .env_clear()
            .kill_on_drop(true)
            .arg("serve")
            .arg("--state-dir")
            .arg(dir.root().join("node"))
            .arg("--local-root")
            .arg(dir.root())
            .arg("--launch-id")
            .arg(launch.to_string())
            .output(),
    )
    .await??;
    assert!(!output.status.success(), "{output:?}");
    let state = Installation::decode(&dir.read()?, dir.root())?;
    assert_eq!(
        state.node.as_ref().map(|n| n.registration),
        Some(Registration::Exchanging)
    );
    Ok(())
}

#[tokio::test]
async fn reconnect_discards_upgrade_when_hub_launch_changes_during_handshake() -> TestResult {
    let local = Managed::new().await?;
    local.initialize().await?;
    let child = local.command("serve").spawn()?;
    let check = async {
        // Establish epoch 1 first so the next attempt exercises the reconnect
        // path where confirm_login no longer runs and Hub::connect is the sole
        // launch fence.
        let mut first = local.handshake(1, None).await?;
        first.close(None).await?;
        drop(first);

        // Reconnect passes Inspect and /v1/info under launch L1, then Hub
        // rotates hub_launch_id to L2 before 101 Switching Protocols returns.
        local.inspect(Mode::Live).await?;
        local.info().await?;
        let stream = local.hub.accept().await?.0;
        local.change(|state| state.hub_launch_id = LocalId::new())?;
        let mut stale = accept_async(stream).await?;
        let identity = &local.peer.identity;
        let _ = send(
            &mut stale,
            2,
            BridgeMessage::HelloAck(HelloAckPayload {
                hub_id: identity.hub_id,
                history_id: identity.history_id,
                node_id: identity.node_id,
                session_epoch: 2,
            }),
        )
        .await;
        let frame = timeout(Duration::from_secs(2), stale.next()).await?;
        assert!(
            matches!(frame, None | Some(Err(_))),
            "stale upgrade must be dropped immediately without RosterSync or Close: {frame:?}"
        );
        drop(stale);

        // Node must reconnect under the new launch ID and become ready.
        let mut bridge = local.handshake(3, None).await?;
        let expected = local.freeze(3, 0)?;
        let reply = local.control(Control::StopIfIdle { expected }).await?;
        assert_eq!(reply.error, None);
        assert!(matches!(bridge.next().await, Some(Ok(Message::Close(_)))));
        let output = child.wait_with_output().await?;
        assert!(output.status.success(), "{output:?}");
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    timeout(Duration::from_secs(12), check).await?
}

#[tokio::test]
async fn enroll_socket_substitution_and_closed_listener_do_not_strand_exchanging() -> TestResult {
    use std::os::unix::{fs::PermissionsExt, net::UnixListener as StdUnixListener};

    let spawn_enroll = |local: &Managed| -> TestResult<tokio::process::Child> {
        let child = local
            .command("enroll")
            .stdin(Stdio::piped())
            .arg("--token-stdin")
            .arg("--hub")
            .arg(local.state()?.endpoint)
            .arg("--hub-id")
            .arg(local.peer.identity.hub_id.to_string())
            .arg("--history-id")
            .arg(local.peer.identity.history_id.to_string())
            .spawn()?;
        Ok(child)
    };

    // 1) Closing the Hub UnixListener right after `/v1/info` (while keeping
    //    `hub.lock` held and the `hub.sock` path intact) fails `connect()`
    //    before any POST bytes leave the Node and cleanly rolls back
    //    `Exchanging -> None` instead of stranding `enrollment_uncertain`.
    {
        let local = Managed::new().await?;
        let mut child = spawn_enroll(&local)?;
        child
            .stdin
            .take()
            .ok_or("stdin")?
            .write_all(local.peer.ticket.as_bytes())
            .await?;
        timeout(Duration::from_secs(5), async {
            local.inspect(Mode::Live).await?;
            let mut stream = local.hub.accept().await?.0;
            local.peer.check_request(&mut stream, Info).await?;
            // Close the listening socket BEFORE sending the `/v1/info` response
            // WITHOUT `Connection: close` (matching real Hub's HTTP/1.1 keep-alive)
            // so `pool_max_idle_per_host(0)` ensures the subsequent POST dials a
            // fresh Unix socket, hits `is_connect()`, and rolls back Exchanging -> Enrolling.
            let Managed {
                peer,
                dir,
                hub,
                _hub_lock,
                ..
            } = local;
            drop(hub);
            let info_body = peer.info().to_string();
            let keep_alive_reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                info_body.len(),
                info_body
            );
            stream.write_all(keep_alive_reply.as_bytes()).await?;
            // Keep `stream` open until `child` finishes so any accidental
            // keep-alive reuse would write into this dead-Hub connection instead
            // of hitting `connect()` ECONNREFUSED on `hub.sock`.
            let output = child.wait_with_output().await?;
            drop(stream);
            assert!(!output.status.success(), "{output:?}");
            let state = Installation::decode(&dir.read()?, dir.root())?;
            assert_eq!(
                state.node.as_ref().map(|n| n.registration),
                Some(Registration::Enrolling),
                "connect() failure before POST must roll back Exchanging -> Enrolling, got: {:?}",
                state.node
            );
            drop(_hub_lock);
            TestResult::Ok(())
        })
        .await??;
    }

    // 2) Replacing `hub.sock` with a different 0600 UDS inode during `/v1/info`
    //    while keeping `hub.lock` intact is caught before `Exchanging` is written.
    {
        let local = Managed::new().await?;
        let mut child = spawn_enroll(&local)?;
        child
            .stdin
            .take()
            .ok_or("stdin")?
            .write_all(local.peer.ticket.as_bytes())
            .await?;
        timeout(Duration::from_secs(5), async {
            local.inspect(Mode::Live).await?;
            let mut stream = local.hub.accept().await?.0;
            local.peer.check_request(&mut stream, Info).await?;
            let sock_path = local.dir.root().join("hub.sock");
            std::fs::remove_file(&sock_path)?;
            let _replacement = StdUnixListener::bind(&sock_path)?;
            std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))?;
            stream
                .write_all(response(200, local.peer.info()).as_bytes())
                .await?;
            drop(stream);
            let output = child.wait_with_output().await?;
            assert!(!output.status.success(), "{output:?}");
            assert_eq!(
                local.state()?.node.ok_or("node")?.registration,
                Registration::Enrolling,
                "substituted hub.sock must fail before writing Exchanging"
            );
            TestResult::Ok(())
        })
        .await??;
    }

    // 3) Dropping the connection AFTER accepting `POST /enrollment/exchange`
    //    without a response MUST preserve `Registration::Exchanging` so the
    //    ticket is never silently retried.
    {
        let local = Managed::new().await?;
        let mut child = spawn_enroll(&local)?;
        child
            .stdin
            .take()
            .ok_or("stdin")?
            .write_all(local.peer.ticket.as_bytes())
            .await?;
        timeout(Duration::from_secs(5), async {
            local.inspect(Mode::Live).await?;
            local.info().await?;
            let mut stream = local.hub.accept().await?.0;
            local.peer.check_request(&mut stream, New).await?;
            // Close without replying after the POST request was received.
            drop(stream);
            let output = child.wait_with_output().await?;
            assert!(!output.status.success(), "{output:?}");
            assert_eq!(
                local.state()?.node.ok_or("node")?.registration,
                Registration::Exchanging,
                "EOF after sending POST must preserve Exchanging (EnrollmentUncertain)"
            );
            TestResult::Ok(())
        })
        .await??;
    }

    Ok(())
}

#[tokio::test]
async fn hub_socket_rotation_during_initial_inspect_retries_without_revoking_node() -> TestResult {
    let local = Managed::new().await?;
    local.initialize().await?;
    let child = local.command("serve").spawn()?;
    let check = async {
        // Establish epoch 1 first so the reconnect path exercises a live Node
        // surviving a Hub restart rather than initial startup.
        let mut first = local.handshake(1, None).await?;
        // Publish the new hub_launch_id BEFORE closing epoch 1 so the child
        // cannot reconnect and send Inspect with the old launch ID even when
        // reconnect backoff jitter is 0 ms.
        local.change(|state| state.hub_launch_id = LocalId::new())?;
        first.close(None).await?;
        drop(first);

        // Accept the Node's initial POST /_local/inspect after its pre-inspect
        // check_hub() already recorded the old hub.sock inode under the new
        // hub_launch_id.
        let record = local.state()?;
        let identity = record.identity(Service::Hub)?;
        let (mut stream, _) = local.hub.accept().await?;
        local
            .peer
            .check_request(&mut stream, Inspect(identity))
            .await?;

        // Simulate the replacement Hub finishing bind_socket("hub.sock") right
        // before the initial Inspect reply completes: keep hub_launch_id and
        // hub.lock intact while atomically replacing hub.sock with a new 0600
        // listener inode (keep the old inode allocated to prevent reuse).
        let sock_path = local.dir.root().join("hub.sock");
        let retained = local.dir.root().join("hub.sock.old");
        let Managed {
            peer,
            dir,
            hub: old_hub,
            _hub_lock,
            launch,
        } = local;
        drop(old_hub);
        std::fs::rename(&sock_path, &retained)?;
        let new_hub = UnixListener::from_std(dir.bind_socket("hub.sock")?.0)?;
        let local = Managed {
            peer,
            dir,
            hub: new_hub,
            _hub_lock,
            launch,
        };

        let body = ControlReply {
            identity,
            endpoint: record.endpoint,
            phase: record.phase,
            admission: Admission::Open,
            reopen_required: false,
            ready: true,
            epoch: None,
            error: None,
        };
        stream
            .write_all(response(200, json!(body)).as_bytes())
            .await?;
        drop(stream);

        // Node must treat the pre-inspect -> post-inspect socket_inode rotation
        // as retryable HubConnection (NOT fatal CONFLICT / Stop::Revoked), stay
        // alive, complete epoch 2 on the new hub.sock, and stop cleanly.
        let mut bridge = local.handshake(2, None).await?;
        let expected = local.freeze(2, 0)?;
        let reply = local.control(Control::StopIfIdle { expected }).await?;
        assert_eq!(reply.error, None);
        assert!(matches!(bridge.next().await, Some(Ok(Message::Close(_)))));
        let output = child.wait_with_output().await?;
        assert!(output.status.success(), "{output:?}");
        let _ = std::fs::remove_file(&retained);
        TestResult::Ok(())
    };
    timeout(Duration::from_secs(12), check).await?
}

async fn assert_ownership_conflict_exit(
    child: &mut tokio::process::Child,
    label: &str,
) -> TestResult {
    let mut stderr = child.stderr.take().ok_or("stderr")?;
    let status = timeout(Duration::from_secs(5), child.wait()).await??;
    let mut text = String::new();
    stderr.read_to_string(&mut text).await?;
    assert_eq!(
        status.code(),
        Some(1),
        "{label}: expected exit code 1, got {status:?}, stderr={text:?}"
    );
    assert!(
        text.contains("managed Node ownership conflict"),
        "{label}: expected ownership conflict diagnostic in stderr, got {text:?}"
    );
    Ok(())
}

#[tokio::test]
async fn hub_inspect_conflict_with_unlocked_foreign_hub_lock_stops_node() -> TestResult {
    let local = Managed::new().await?;
    local.initialize().await?;
    let mut child = local.command("serve").spawn()?;
    let check = async {
        // Establish epoch 1, then drop the bridge WITHOUT rotating hub_launch_id.
        let mut first = local.handshake(1, None).await?;
        first.close(None).await?;
        drop(first);

        // Accept Node's reconnect POST /_local/inspect after its pre-inspect
        // check_hub() already pinned the original hub.lock inode.
        let record = local.state()?;
        let identity = record.identity(Service::Hub)?;
        let (mut stream, _) = local.hub.accept().await?;
        local
            .peer
            .check_request(&mut stream, Inspect(identity))
            .await?;

        // Replace hub/hub.lock with an UNLOCKED foreign 0600 file while keeping
        // hub_launch_id unchanged (retain the original file so its inode is not
        // reused), and reply HTTP 409 Conflict from POST /_local/inspect.
        let hub_lock_path = local.dir.root().join("hub/hub.lock");
        let retained_lock = local.dir.root().join("hub/hub.lock.old");
        let Managed {
            peer: _peer,
            dir: _dir,
            hub: _hub,
            _hub_lock,
            launch: _launch,
        } = local;
        drop(_hub_lock);
        std::fs::rename(&hub_lock_path, &retained_lock)?;
        drop(FileLock::acquire_exclusive(&hub_lock_path)?);
        stream
            .write_all(response(409, json!({ "error": "identity_conflict" })).as_bytes())
            .await?;
        drop(stream);

        // Node must re-verify its pinned hub.lock via check_hub(Some(managed_hub))
        // and terminate promptly with CONFLICT instead of looping forever.
        assert_ownership_conflict_exit(&mut child, "HTTP 409 + unlocked foreign hub.lock").await?;
        let _ = std::fs::remove_file(&retained_lock);
        TestResult::Ok(())
    };
    let result = timeout(Duration::from_secs(12), check).await;
    if result.is_err() {
        let _ = child.kill().await;
    }
    result??;
    Ok(())
}

#[tokio::test]
async fn hub_pin_survives_info_failure_reconnect_drop_and_staging_conflict() -> TestResult {
    // 1) After successful POST /_local/inspect, replacing hub.lock with an
    //    unlocked foreign file (same hub_launch_id) and failing GET /v1/info
    //    with EOF must stop Node with CONFLICT instead of retrying forever.
    {
        let local = Managed::new().await?;
        local.initialize().await?;
        let mut child = local.command("serve").spawn()?;
        let check = async {
            let mut first = local.handshake(1, None).await?;
            first.close(None).await?;
            drop(first);

            local.inspect(Mode::Live).await?;
            let (mut stream, _) = local.hub.accept().await?;
            local.peer.check_request(&mut stream, Info).await?;

            let hub_lock_path = local.dir.root().join("hub/hub.lock");
            let retained_lock = local.dir.root().join("hub/hub.lock.old");
            let Managed {
                peer: _peer,
                dir: _dir,
                hub: _hub,
                _hub_lock,
                launch: _launch,
            } = local;
            drop(_hub_lock);
            std::fs::rename(&hub_lock_path, &retained_lock)?;
            drop(FileLock::acquire_exclusive(&hub_lock_path)?);
            drop(stream);

            assert_ownership_conflict_exit(&mut child, "/v1/info EOF + unlocked foreign hub.lock")
                .await?;
            let _ = std::fs::remove_file(&retained_lock);
            TestResult::Ok(())
        };
        let result = timeout(Duration::from_secs(12), check).await;
        if result.is_err() {
            let _ = child.kill().await;
        }
        result??;
    }

    // 2) Replacing hub.lock with an unlocked foreign file (same hub_launch_id)
    //    before closing an active bridge session (End::Reconnect) must stop
    //    Node on reconnect using the Owner-retained hub.lock pin.
    {
        let local = Managed::new().await?;
        local.initialize().await?;
        let mut child = local.command("serve").spawn()?;
        let check = async {
            let mut first = local.handshake(1, None).await?;
            let hub_lock_path = local.dir.root().join("hub/hub.lock");
            let retained_lock = local.dir.root().join("hub/hub.lock.old");
            let Managed {
                peer: _peer,
                dir: _dir,
                hub: _hub,
                _hub_lock,
                launch: _launch,
            } = local;
            drop(_hub_lock);
            std::fs::rename(&hub_lock_path, &retained_lock)?;
            drop(FileLock::acquire_exclusive(&hub_lock_path)?);
            first.close(None).await?;
            drop(first);

            assert_ownership_conflict_exit(
                &mut child,
                "End::Reconnect + unlocked foreign hub.lock",
            )
            .await?;
            let _ = std::fs::remove_file(&retained_lock);
            TestResult::Ok(())
        };
        let result = timeout(Duration::from_secs(12), check).await;
        if result.is_err() {
            let _ = child.kill().await;
        }
        result??;
    }

    // 3) Persistent HTTP 409 on POST /_local/inspect from the same live Hub
    //    identity (e.g. occupied .h.sock with unchanged L1/K1/S1) must stop
    //    Node with CONFLICT instead of looping forever.
    {
        let local = Managed::new().await?;
        local.initialize().await?;
        let mut child = local.command("serve").spawn()?;
        let check = async {
            let mut first = local.handshake(1, None).await?;
            first.close(None).await?;
            drop(first);

            let record = local.state()?;
            let identity = record.identity(Service::Hub)?;
            let (mut stream, _) = local.hub.accept().await?;
            local
                .peer
                .check_request(&mut stream, Inspect(identity))
                .await?;
            let stage_path = local.dir.root().join(".h.sock");
            let stage_listener = UnixListener::bind(&stage_path)?;
            std::fs::set_permissions(&stage_path, std::fs::Permissions::from_mode(0o600))?;
            stream
                .write_all(response(409, json!({ "error": "identity_conflict" })).as_bytes())
                .await?;
            drop(stream);

            assert_ownership_conflict_exit(
                &mut child,
                "persistent HTTP 409 from same Hub identity",
            )
            .await?;
            drop(stage_listener);
            let _ = std::fs::remove_file(&stage_path);
            TestResult::Ok(())
        };
        let result = timeout(Duration::from_secs(12), check).await;
        if result.is_err() {
            let _ = child.kill().await;
        }
        result??;
    }

    Ok(())
}
