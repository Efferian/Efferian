mod admission;
mod handshake;
mod local;
mod receipts;

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use clap::Parser;
use efferian_protocol::{
    BRIDGE_CLOSE_HISTORY_CHANGED, BRIDGE_CLOSE_INCOMPATIBLE_PROTOCOL, BRIDGE_CLOSE_NODE_REVOKED,
    BridgeEnvelope, BridgeReceiver, HelloAckPayload, HistoryId, HubId, ProcessInput,
    ResolvedAction, decode_bridge_frame, encode_bridge_frame,
};
use futures_util::{SinkExt, StreamExt};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_tungstenite::{
    WebSocketStream, accept_async,
    tungstenite::{Message, protocol::CloseFrame},
};

use super::*;
use crate::{Cli, config::Command as CliCommand, executor::fixture_key, storage::Identity};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
type Peer = WebSocketStream<TcpStream>;

const RUNTIME_MS: u64 = 45_000;
const RESERVED_TTL_MS: i64 = RUNTIME_MS as i64 + 30_000 + storage::UNACKED_TTL_MS;

struct Temp(PathBuf);

impl Temp {
    fn settings(&self) -> TestResult<Settings> {
        Ok(Settings::load(self.serve_args()?)?)
    }

    fn serve_args(&self) -> TestResult<Serve> {
        let cli = Cli::try_parse_from([
            std::ffi::OsStr::new("efferian-node"),
            std::ffi::OsStr::new("serve"),
            std::ffi::OsStr::new("--state-dir"),
            self.0.join("state").as_os_str(),
            std::ffi::OsStr::new("--allowed-cwd-root"),
            self.0.join("work").as_os_str(),
        ])?;
        let CliCommand::Serve(args) = cli.command else {
            return Err("expected serve args".into());
        };
        Ok(args)
    }

    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("efferian-node-bridge-{}", NodeId::new())))
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Fixture {
    temp: Temp,
    state: LockedState,
    identity: Identity,
    peer: TcpListener,
    store: Store,
    hub: Hub,
    executor: Executor,
}

impl Runtime<'_> {
    async fn run_hub(self, hub: &Hub, control: watch::Sender<Stop>) -> Result<(), Error> {
        let mut connections = Connector::new(hub, self.concurrency);
        let initial = connections
            .next(&control)
            .await?
            .ok_or(Error::Invalid("no handshake"))?;
        self.run(connections, initial, control).await
    }
}

impl Fixture {
    async fn start() -> TestResult<Self> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let temp = Temp::new();
        let state = LockedState::acquire(&temp.0.join("state"), true)?;
        let cwd = temp.0.join("work/cwd");
        fs::create_dir_all(&cwd)?;
        let settings = temp.settings()?;
        let peer = TcpListener::bind("127.0.0.1:0").await?;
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
        Ok(Self {
            temp,
            state,
            identity,
            peer,
            store,
            hub,
            executor,
        })
    }
}

async fn send(peer: &mut Peer, message: BridgeMessage) -> TestResult {
    send_at(peer, 1, message).await
}

async fn send_at(peer: &mut Peer, epoch: u64, message: BridgeMessage) -> TestResult {
    let frame = encode_bridge_frame(&BridgeEnvelope { epoch, message })?;
    peer.send(Message::text(std::str::from_utf8(&frame)?.to_owned()))
        .await?;
    Ok(())
}

async fn pull(peer: &mut Peer) -> TestResult<BridgeMessage> {
    pull_at(peer, 1).await
}

async fn pull_at(peer: &mut Peer, epoch: u64) -> TestResult<BridgeMessage> {
    let message = tokio::time::timeout(Duration::from_secs(3), peer.next())
        .await?
        .ok_or("test peer closed")??;
    let frame = decode_bridge_frame(&message.into_data(), BridgeReceiver::Hub)?;
    assert_eq!(frame.epoch, epoch);
    Ok(frame.message)
}

async fn upgrade(peer: &TcpListener, identity: &Identity) -> TestResult<Peer> {
    let (mut stream, _) = peer.accept().await?;
    let mut headers = Vec::new();
    while !headers.ends_with(b"\r\n\r\n") {
        headers.push(stream.read_u8().await?);
    }
    assert!(headers.starts_with(b"GET /v1/info "));
    let info = serde_json::json!({
        "hub_id": identity.hub_id,
        "history_id": identity.history_id,
        "contract_version": 2,
        "version": "0.1.0"
    })
    .to_string();
    stream.write_all(format!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        info.len(), info
    ).as_bytes()).await?;
    drop(stream);
    let (stream, _) = peer.accept().await?;
    Ok(accept_async(stream).await?)
}

async fn enter(peer: &TcpListener, identity: &Identity) -> TestResult<Peer> {
    enter_at(peer, identity, 1).await
}

async fn enter_at(peer: &TcpListener, identity: &Identity, epoch: u64) -> TestResult<Peer> {
    let mut peer = upgrade(peer, identity).await?;
    send_at(
        &mut peer,
        epoch,
        BridgeMessage::HelloAck(HelloAckPayload {
            hub_id: identity.hub_id,
            history_id: identity.history_id,
            node_id: identity.node_id,
            session_epoch: epoch,
        }),
    )
    .await?;
    Ok(peer)
}

fn close(code: u16) -> Message {
    Message::Close(Some(CloseFrame {
        code: CloseCode::Library(code),
        reason: "".into(),
    }))
}

async fn revoke(peer: &mut Peer) -> TestResult {
    peer.send(close(BRIDGE_CLOSE_NODE_REVOKED)).await?;
    Ok(())
}

async fn acknowledge(peer: &mut Peer, id: ExecutionId) -> TestResult {
    send(
        peer,
        BridgeMessage::ReceiptAck(ReceiptAckPayload {
            execution_ids: vec![id],
        }),
    )
    .await
}

fn request(
    history_id: HistoryId,
    cwd: &Path,
    marker: &Path,
    text: &str,
) -> TestResult<ExecuteReqPayload> {
    let cwd = cwd.to_str().ok_or("invalid fixture path")?;
    let marker = marker.to_str().ok_or("invalid fixture path")?;
    Ok(ExecuteReqPayload {
        execution_id: ExecutionId::new(),
        request_key: fixture_key(history_id),
        action: ResolvedAction::Command {
            program: "/bin/sh".into(),
            cwd: cwd.into(),
            io: ProcessInput::Text {
                args: vec![
                    "-c".into(),
                    text.replace("{path}", &efferian_protocol::shell_quote(marker)),
                ],
            },
            env: BTreeMap::new(),
        },
        env_secrets: BTreeMap::new(),
        http_auth_headers: vec![],
        ssh_key_pem: None,
        runtime_ms: RUNTIME_MS,
        max_output_bytes: 1024,
    })
}

async fn started(peer: &mut Peer, request: ExecuteReqPayload, path: &Path) -> TestResult {
    let id = request.execution_id;
    send(peer, BridgeMessage::ExecuteReq(request)).await?;
    assert!(matches!(pull(peer).await?, BridgeMessage::ExecuteAck(ack) if ack.execution_id == id));
    tokio::time::timeout(Duration::from_secs(2), async {
        while !path.is_file() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    Ok(())
}

async fn ready(peer: &mut Peer) -> TestResult {
    assert!(
        matches!(pull(peer).await?, BridgeMessage::RosterSync(roster) if roster.pending_receipt_count == 0)
    );
    assert!(matches!(pull(peer).await?, BridgeMessage::SyncComplete(_)));
    Ok(())
}

#[tokio::test]
async fn roster_recovers_automatically_after_durable_and_volatile_orphans_expire() -> TestResult {
    let Fixture {
        temp,
        state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let active = ExecutionId::new();
    let durable = ExecutionId::new();
    let volatile = ExecutionId::new();
    let active_key = fixture_key(identity.history_id);
    let durable_key = fixture_key(identity.history_id);
    let now = now_ms();
    let past = now.saturating_sub(RESERVED_TTL_MS + 1);
    store
        .call(move |conn| {
            storage::insert_running(conn, active, active_key, past, RUNTIME_MS)?;
            storage::insert_running(conn, durable, durable_key, past, RUNTIME_MS)?;
            Ok(())
        })
        .await?;
    let mut runtime = Runtime::new(&store, executor, 4);
    assert!(runtime.pending.insert(
        Completed::new(
            ExecutionIdentity {
                id: durable,
                key: durable_key
            },
            TerminalExecutionState::Unknown,
            true,
            Some(error_codes::NODE_HTTP_REQUEST_FAILED)
        ),
        Backing::Running,
        now - 1
    ));
    assert!(runtime.pending.insert(
        Completed::failure(
            ExecutionIdentity {
                id: volatile,
                key: fixture_key(identity.history_id)
            },
            error_codes::NODE_POLICY_DENIED,
            false
        ),
        Backing::Volatile,
        now - 1
    ));
    let task = tokio::spawn(async move {
        let mut peer = enter(&peer, &identity).await?;
        ready(&mut peer).await?;
        revoke(&mut peer).await
    });
    let (control, _) = watch::channel(Stop::Running);
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), runtime.run_hub(&hub, control)).await?,
        Err(Error::Revoked)
    ));
    task.await??;
    assert_eq!(
        store
            .call(move |conn| Ok((
                storage::lookup(conn, active, active_key, now_ms())?,
                storage::lookup(conn, durable, durable_key, now_ms())?
            )))
            .await?,
        (Lookup::Known, Lookup::Missing)
    );
    store.close().await?;
    drop((state, temp));
    Ok(())
}

#[tokio::test]
async fn an_unacknowledged_orphan_reconnects_after_the_receipt_deadline() -> TestResult {
    let Fixture {
        temp,
        state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let orphan = ExecutionId::new();
    let orphan_key = fixture_key(identity.history_id);
    let expiry = now_ms() + 15_000;
    store
        .call(move |conn| {
            storage::insert_running(
                conn,
                orphan,
                orphan_key,
                expiry - RESERVED_TTL_MS,
                RUNTIME_MS,
            )?;
            Ok(())
        })
        .await?;
    let mut runtime = Runtime::new(&store, executor, 4);
    assert!(runtime.pending.insert(
        Completed::with_fixture_stdout(orphan, orphan_key, 0),
        Backing::Running,
        expiry,
    ));
    let task = tokio::spawn(async move {
        let mut first = enter(&peer, &identity).await?;
        assert!(
            matches!(pull(&mut first).await?, BridgeMessage::RosterSync(roster) if roster.pending_receipt_count == 1)
        );
        let sent = Instant::now();
        assert!(
            matches!(pull(&mut first).await?, BridgeMessage::ExecuteRes(receipt) if receipt.execution_id == orphan)
        );
        // Keep the WebSocket read deadline alive while withholding the receipt ACK.
        let mut pings = tokio::time::interval(Duration::from_secs(4));
        loop {
            tokio::select! {
                _ = pings.tick() => first.send(Message::Ping(Vec::new().into())).await?,
                message = first.next() => match message {
                    Some(Ok(Message::Pong(_))) => {},
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    Some(Ok(_)) => return Err("the orphan allowed SyncComplete without an ACK".into()),
                }
            }
        }
        assert!(sent.elapsed() >= ACK_TIMEOUT.saturating_sub(Duration::from_secs(1)));

        let mut second = enter(&peer, &identity).await?;
        ready(&mut second).await?;
        revoke(&mut second).await
    });
    let (control, _) = watch::channel(Stop::Running);
    assert!(matches!(
        tokio::time::timeout(
            ACK_TIMEOUT + Duration::from_secs(8),
            runtime.run_hub(&hub, control)
        )
        .await?,
        Err(Error::Revoked)
    ));
    task.await??;
    assert_eq!(
        store
            .call(move |conn| storage::lookup(conn, orphan, orphan_key, now_ms()))
            .await?,
        Lookup::Missing
    );
    store.close().await?;
    drop((state, temp));
    Ok(())
}

#[tokio::test]
async fn active_duplicate_is_acknowledged_after_its_working_directory_disappears() -> TestResult {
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
    let marker = temp.0.join("work/started");
    let request = request(
        identity.history_id,
        &cwd,
        &marker,
        "touch {path}; exec /bin/sleep 1",
    )?;
    let id = request.execution_id;
    let task = tokio::spawn(async move {
        let mut peer = enter(&peer, &identity).await?;
        ready(&mut peer).await?;
        started(&mut peer, request.clone(), &marker).await?;
        fs::remove_dir(cwd)?;
        send(&mut peer, BridgeMessage::ExecuteReq(request)).await?;
        assert!(
            matches!(pull(&mut peer).await?, BridgeMessage::ExecuteAck(ack) if ack.execution_id == id)
        );
        assert!(
            matches!(pull(&mut peer).await?, BridgeMessage::ExecuteRes(res) if
            res.execution_id == id && res.state == TerminalExecutionState::Succeeded)
        );
        revoke(&mut peer).await
    });
    let (control, _) = watch::channel(Stop::Running);
    assert!(matches!(
        tokio::time::timeout(
            Duration::from_secs(5),
            Runtime::new(&store, executor, 4).run_hub(&hub, control)
        )
        .await?,
        Err(Error::Revoked)
    ));
    task.await??;
    store.close().await?;
    drop((state, temp));
    Ok(())
}

#[tokio::test]
async fn ws_revocation_interrupts_node_shutdown_grace() -> TestResult {
    let Fixture {
        temp,
        state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let marker = temp.0.join("work/revoke-started");
    let request = request(
        identity.history_id,
        &temp.0.join("work/cwd"),
        &marker,
        "trap '' TERM; printf '%s' \"$$\" > {path}; exec /bin/sleep 30",
    )?;
    let id = request.execution_id;
    let (control, _) = watch::channel(Stop::Running);
    let stop = control.clone();
    let task = tokio::spawn(async move {
        let mut peer = enter(&peer, &identity).await?;
        ready(&mut peer).await?;
        started(&mut peer, request, &marker).await?;
        stop.send_replace(Stop::Shutdown);
        assert!(
            matches!(pull(&mut peer).await?, BridgeMessage::ExecuteRes(res) if
            res.execution_id == id && res.error_code.as_deref() == Some(error_codes::NODE_SHUTTING_DOWN))
        );
        // Do not acknowledge the shutdown receipt. Deliver revocation while
        // both shutdown phases are still running.
        revoke(&mut peer).await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(fs::read_to_string(marker)?)
    });
    assert!(matches!(
        tokio::time::timeout(
            Duration::from_secs(4),
            Runtime::new(&store, executor, 4).run_hub(&hub, control)
        )
        .await?,
        Err(Error::Revoked)
    ));
    let pid = task.await??;
    assert!(
        !std::process::Command::new("/bin/sh")
            .args(["-c", "kill -0 \"$1\"", "sh", &pid])
            .stderr(std::process::Stdio::null())
            .status()?
            .success()
    );
    store.close().await?;
    drop((state, temp));
    Ok(())
}

#[tokio::test]
async fn revocation_bypasses_a_busy_acknowledgement_writer() -> TestResult {
    stop_while_receipt_write_is_busy(Some(BRIDGE_CLOSE_NODE_REVOKED)).await
}

#[tokio::test]
async fn shutdown_flush_bypasses_a_busy_acknowledgement_writer() -> TestResult {
    stop_while_receipt_write_is_busy(None).await
}

#[tokio::test]
async fn fatal_version_and_history_bypass_full_queue_and_busy_writer() -> TestResult {
    for code in [
        BRIDGE_CLOSE_INCOMPATIBLE_PROTOCOL,
        BRIDGE_CLOSE_HISTORY_CHANGED,
    ] {
        stop_while_receipt_write_is_busy(Some(code)).await?;
    }
    Ok(())
}

async fn stop_while_receipt_write_is_busy(fatal_code: Option<u16>) -> TestResult {
    let Fixture {
        temp,
        state,
        identity,
        peer,
        store,
        hub,
        executor,
    } = Fixture::start().await?;
    let marker = temp.0.join("work/long");
    let cwd = temp.0.join("work/cwd");
    let request_long = request(
        identity.history_id,
        &cwd,
        &marker,
        "printf '%s' \"$$\" > {path}; exec /bin/sleep 30",
    )?;
    let requests = (0..RECEIPT_WINDOW)
        .map(|_| request(identity.history_id, &cwd, &marker, "true"))
        .collect::<Result<Vec<_>, _>>()?;
    let long = request_long.execution_id;
    let db = state.path().join("node.sqlite3");
    let (control, _) = watch::channel(Stop::Running);
    let signal = control.clone();
    let task = tokio::spawn(async move {
        let mut peer = enter(&peer, &identity).await?;
        ready(&mut peer).await?;
        started(&mut peer, request_long, &marker).await?;
        let pid = fs::read_to_string(&marker)?;
        let mut short = Vec::new();
        for request in requests {
            let id = request.execution_id;
            send(&mut peer, BridgeMessage::ExecuteReq(request)).await?;
            assert!(
                matches!(pull(&mut peer).await?, BridgeMessage::ExecuteAck(ack) if ack.execution_id == id)
            );
            assert!(
                matches!(pull(&mut peer).await?, BridgeMessage::ExecuteRes(res) if res.execution_id == id)
            );
            short.push(id);
        }
        let blocker = rusqlite::Connection::open(db)?;
        blocker.execute_batch("BEGIN IMMEDIATE")?;
        send(
            &mut peer,
            BridgeMessage::ReceiptAck(ReceiptAckPayload {
                execution_ids: vec![short[0]],
            }),
        )
        .await?;
        tokio::time::sleep(Duration::from_millis(100)).await;
        if let Some(code) = fatal_code {
            // Fill the queue while SQLite still holds the ACK. A fatal frame
            // can also arrive right after the first dropped application frame.
            let overflow = usize::from(code != BRIDGE_CLOSE_NODE_REVOKED);
            for _ in 0..link::capacity(4) + overflow {
                acknowledge(&mut peer, ExecutionId::new()).await?;
            }
            if code == BRIDGE_CLOSE_INCOMPATIBLE_PROTOCOL {
                peer.send(Message::text(
                    r#"{"v":1,"kind":"receipt_ack","epoch":1,"payload":{"execution_ids":[]}}"#,
                ))
                .await?;
                handshake::assert_close(&mut peer, code).await?;
            } else {
                peer.send(close(code)).await?;
            }
            tokio::time::timeout(Duration::from_secs(2), async {
                while tokio::process::Command::new("/bin/sh")
                    .args(["-c", "kill -0 \"$1\"", "sh", &pid])
                    .stderr(std::process::Stdio::null())
                    .status()
                    .await?
                    .success()
                {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Ok::<_, std::io::Error>(())
            })
            .await??;
        } else {
            signal.send_replace(Stop::Shutdown);
            let message = tokio::time::timeout(Duration::from_secs(2), pull(&mut peer)).await??;
            assert!(
                matches!(message, BridgeMessage::ExecuteRes(res) if res.execution_id == long
                && res.error_code.as_deref() == Some(error_codes::NODE_SHUTTING_DOWN))
            );
            send(
                &mut peer,
                BridgeMessage::ReceiptAck(ReceiptAckPayload {
                    execution_ids: short.into_iter().skip(1).chain([long]).collect(),
                }),
            )
            .await?;
            let close = tokio::time::timeout(Duration::from_secs(2), peer.next()).await?;
            assert!(matches!(
                close,
                Some(Ok(Message::Close(Some(CloseFrame {
                    code: CloseCode::Away,
                    ..
                }))))
            ));
        }
        blocker.execute_batch("ROLLBACK")?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    });
    let outcome = tokio::time::timeout(
        Duration::from_secs(8),
        Runtime::new(&store, executor, 4).run_hub(&hub, control),
    )
    .await?;
    task.await??;
    if let Some(code) = fatal_code {
        if code == BRIDGE_CLOSE_NODE_REVOKED {
            assert!(matches!(outcome, Err(Error::Revoked)));
        } else {
            assert!(matches!(outcome, Err(Error::Fatal(_))));
        }
    } else {
        outcome?;
        let saved = store
            .call(move |conn| {
                Ok(conn.query_row(
                    "SELECT acked_by_hub, state, error_code FROM execution_receipts WHERE execution_id=?1",
                    [long.to_string()],
                    |row| Ok((row.get::<_, bool>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?)),
                )?)
            })
            .await?;
        assert_eq!(
            saved,
            (
                true,
                "unknown".into(),
                error_codes::NODE_SHUTTING_DOWN.into()
            )
        );
    }
    store.close().await?;
    drop((state, temp));
    Ok(())
}

#[tokio::test]
async fn durable_zero_byte_results_exhaust_admission_until_the_hub_acknowledges_one() -> TestResult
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
    let runtime = Runtime::new(&store, executor, 64);
    let total = runtime.pending_limit;
    assert_eq!(total, 256);
    let rejected = request(identity.history_id, &cwd, &marker, "true")?;
    let rejected_id = rejected.execution_id;
    let rejected_key = rejected.request_key;
    let task = tokio::spawn(async move {
        let mut peer = enter(&peer, &identity).await?;
        ready(&mut peer).await?;
        let mut received = VecDeque::new();
        for _ in 0..total {
            let req = request(identity.history_id, &cwd, &marker, "true")?;
            let id = req.execution_id;
            send(&mut peer, BridgeMessage::ExecuteReq(req)).await?;
            wait_for_execute_ack(&mut peer, id, &mut received).await?;
        }
        while received.len() < RECEIPT_WINDOW {
            let BridgeMessage::ExecuteRes(receipt) = pull(&mut peer).await? else {
                return Err("expected an unacknowledged result".into());
            };
            received.push_back(receipt);
        }
        assert_eq!(received.len(), RECEIPT_WINDOW);
        send(&mut peer, BridgeMessage::ExecuteReq(rejected)).await?;
        let oldest = received.pop_front().ok_or("missing first receipt")?;
        send(
            &mut peer,
            BridgeMessage::ReceiptAck(ReceiptAckPayload {
                execution_ids: vec![oldest.execution_id],
            }),
        )
        .await?;
        let next = request(identity.history_id, &cwd, &marker, "true")?;
        let next_id = next.execution_id;
        send(&mut peer, BridgeMessage::ExecuteReq(next)).await?;
        wait_for_execute_ack(&mut peer, next_id, &mut received).await?;
        loop {
            let receipt = match received.pop_front() {
                Some(receipt) => receipt,
                None => match pull(&mut peer).await? {
                    BridgeMessage::ExecuteRes(receipt) => receipt,
                    _ => return Err("expected a result after returning credit".into()),
                },
            };
            assert!(receipt.stdout_b64.is_none() && receipt.stderr_b64.is_none());
            if receipt.execution_id == rejected_id {
                assert_eq!(receipt.error_code.as_deref(), Some(error_codes::NODE_BUSY));
                assert!(!receipt.effect_may_have_occurred);
                break;
            }
            send(
                &mut peer,
                BridgeMessage::ReceiptAck(ReceiptAckPayload {
                    execution_ids: vec![receipt.execution_id],
                }),
            )
            .await?;
        }
        revoke(&mut peer).await
    });
    let (control, _) = watch::channel(Stop::Running);
    assert!(matches!(
        tokio::time::timeout(ACK_TIMEOUT, runtime.run_hub(&hub, control)).await?,
        Err(Error::Revoked)
    ));
    task.await??;
    assert!(matches!(
        store.call(move |conn| storage::lookup(conn, rejected_id, rejected_key, now_ms())).await?,
        Lookup::Pending(receipt, _) if receipt.error_code.as_deref() == Some(error_codes::NODE_BUSY) && !receipt.effect_may_have_occurred
    ));
    store.close().await?;
    drop((state, temp));
    Ok(())
}

async fn wait_for_execute_ack(
    peer: &mut Peer,
    id: ExecutionId,
    receipts: &mut VecDeque<ExecuteResPayload>,
) -> TestResult {
    loop {
        match pull(peer).await? {
            BridgeMessage::ExecuteAck(ack) if ack.execution_id == id => return Ok(()),
            BridgeMessage::ExecuteRes(receipt) => receipts.push_back(receipt),
            _ => return Err("expected the current execution ACK or a terminal receipt".into()),
        }
    }
}

#[tokio::test]
async fn replay_window_sends_discarded_metadata_and_waits_for_credit() -> TestResult {
    use efferian_protocol::OutputLossReason;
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
    let mut ids = Vec::new();
    for _ in 0..31 {
        let id = ExecutionId::new();
        let key = fixture_key(identity.history_id);
        let started = now_ms();
        let expires_at_ms = store
            .call(move |conn| storage::insert_running(conn, id, key, started, RUNTIME_MS))
            .await?;
        ids.push(id);
        assert!(runtime.pending.insert(
            Completed::with_fixture_stdout(id, key, 1024 * 1024),
            Backing::Running,
            expires_at_ms
        ));
    }
    let task = tokio::spawn(async move {
        let mut peer = enter(&peer, &identity).await?;
        assert!(
            matches!(pull(&mut peer).await?, BridgeMessage::RosterSync(roster) if roster.pending_receipt_count == 31)
        );
        let mut awaiting_ack = Vec::new();
        let total = ids.len();
        for (i, id) in ids.into_iter().enumerate() {
            let BridgeMessage::ExecuteRes(receipt) = pull(&mut peer).await? else {
                return Err("expected a replayed receipt".into());
            };
            assert_eq!(receipt.execution_id, id);
            awaiting_ack.push(id);
            if i == 0 {
                assert_eq!(receipt.loss_reason, Some(OutputLossReason::RamCap));
                assert!(receipt.stdout_b64.is_none() && receipt.stderr_b64.is_none());
                assert_eq!(
                    receipt.error_code.as_deref(),
                    Some(error_codes::DEADLINE_EXCEEDED)
                );
            }
            if awaiting_ack.len() == RECEIPT_WINDOW || i + 1 == total {
                if i == RECEIPT_WINDOW - 1 {
                    assert!(
                        tokio::time::timeout(Duration::from_millis(40), peer.next())
                            .await
                            .is_err()
                    );
                }
                send(
                    &mut peer,
                    BridgeMessage::ReceiptAck(ReceiptAckPayload {
                        execution_ids: std::mem::take(&mut awaiting_ack),
                    }),
                )
                .await?;
            }
        }
        assert!(matches!(
            pull(&mut peer).await?,
            BridgeMessage::SyncComplete(_)
        ));
        revoke(&mut peer).await
    });
    let (control, _) = watch::channel(Stop::Running);
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(30), runtime.run_hub(&hub, control)).await?,
        Err(Error::Revoked)
    ));
    task.await??;
    store.close().await?;
    drop((state, temp));
    Ok(())
}
