use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use clap::Parser;
use efferian_protocol::{
    BRIDGE_CLOSE_NODE_REVOKED, BridgeEnvelope, BridgeReceiver, HelloAckPayload, HubId,
    ResolvedAction, decode_bridge_frame, encode_bridge_frame,
};
use futures_util::{SinkExt, StreamExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::{
    WebSocketStream, accept_async,
    tungstenite::{Message, protocol::CloseFrame},
};

use super::*;
use crate::{Cli, config::Command as CliCommand, storage::Identity};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
type Peer = WebSocketStream<TcpStream>;

struct Temp(PathBuf);

impl Temp {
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

impl Fixture {
    async fn start() -> TestResult<Self> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let temp = Temp::new();
        let state = LockedState::acquire(&temp.0.join("state"), true)?;
        let cwd = temp.0.join("work/cwd");
        fs::create_dir_all(&cwd)?;
        let cli = Cli::try_parse_from([
            std::ffi::OsStr::new("efferian-node"),
            std::ffi::OsStr::new("serve"),
            std::ffi::OsStr::new("--state-dir"),
            state.path().as_os_str(),
            std::ffi::OsStr::new("--allowed-cwd-root"),
            temp.0.join("work").as_os_str(),
        ])?;
        let CliCommand::Serve(args) = cli.command else {
            return Err("expected serve args".into());
        };
        let settings = Settings::load(args)?;
        let peer = TcpListener::bind("127.0.0.1:0").await?;
        let identity = Identity {
            hub_id: HubId::new(),
            node_id: NodeId::new(),
            hub_url: efferian_protocol::parse_hub_base_url(
                &format!("http://{}", peer.local_addr()?),
                false,
            )?,
        };
        storage::create_staged(&state, &identity, settings.max_page_count)?;
        let (conn, _) = storage::open_existing(&state, settings.max_page_count)?;
        let store = Store::start(conn)?;
        let hub = Hub::new(
            identity.clone(),
            format!("eff_{}.{}", identity.node_id, "a".repeat(64)).as_bytes(),
            false,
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
    let frame = encode_bridge_frame(&BridgeEnvelope { epoch: 1, message })?;
    peer.send(Message::text(std::str::from_utf8(&frame)?.to_owned()))
        .await?;
    Ok(())
}

async fn pull(peer: &mut Peer) -> TestResult<BridgeMessage> {
    let message = tokio::time::timeout(Duration::from_secs(3), peer.next())
        .await?
        .ok_or("test peer closed")??;
    Ok(decode_bridge_frame(&message.into_data(), BridgeReceiver::Hub)?.message)
}

async fn enter(peer: TcpListener, identity: Identity) -> TestResult<Peer> {
    let (stream, _) = peer.accept().await?;
    let mut peer = accept_async(stream).await?;
    send(
        &mut peer,
        BridgeMessage::HelloAck(HelloAckPayload {
            hub_id: identity.hub_id,
            node_id: identity.node_id,
            session_epoch: 1,
        }),
    )
    .await?;
    Ok(peer)
}

async fn revoke(peer: &mut Peer) -> TestResult {
    peer.send(Message::Close(Some(CloseFrame {
        code: CloseCode::Library(BRIDGE_CLOSE_NODE_REVOKED),
        reason: "".into(),
    })))
    .await?;
    Ok(())
}

fn request(cwd: &Path, marker: &Path, text: &str) -> TestResult<ExecuteReqPayload> {
    let cwd = cwd.to_str().ok_or("invalid fixture path")?;
    let marker = marker.to_str().ok_or("invalid fixture path")?;
    Ok(ExecuteReqPayload {
        execution_id: ExecutionId::new(),
        action: ResolvedAction::Command {
            program: "/bin/sh".into(),
            cwd: cwd.into(),
            args: vec![
                "-c".into(),
                text.replace("{path}", &efferian_protocol::shell_quote(marker)),
            ],
            env: BTreeMap::new(),
        },
        env_secrets: BTreeMap::new(),
        http_auth_headers: vec![],
        ssh_key_pem: None,
        runtime_ms: 45_000,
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
    let now = now_ms();
    let past = now.saturating_sub(storage::UNACKED_TTL_MS + 1);
    store
        .call(move |conn| {
            assert!(matches!(
                storage::reserve(conn, active, past)?,
                Reservation::Reserved
            ));
            assert!(matches!(
                storage::reserve(conn, durable, past)?,
                Reservation::Reserved
            ));
            Ok(())
        })
        .await?;
    let mut runtime = Runtime::new(&store, executor, 4);
    assert!(runtime.pending.insert(
        Completed::failure(durable, error_codes::NODE_HTTP_REQUEST_FAILED, true),
        true,
        now - 1
    ));
    assert!(runtime.pending.insert(
        Completed::failure(volatile, error_codes::NODE_POLICY_DENIED, false),
        false,
        now - 1
    ));
    let task = tokio::spawn(async move {
        let mut peer = enter(peer, identity).await?;
        ready(&mut peer).await?;
        revoke(&mut peer).await
    });
    let (_stop, stopping) = watch::channel(false);
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), runtime.run(&hub, stopping)).await?,
        Err(Error::Revoked)
    ));
    task.await??;
    assert_eq!(
        store
            .call(move |conn| Ok((
                storage::contains(conn, active)?,
                storage::contains(conn, durable)?
            )))
            .await?,
        (true, false)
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
    let request = request(&cwd, &marker, "touch {path}; exec /bin/sleep 1")?;
    let id = request.execution_id;
    let task = tokio::spawn(async move {
        let mut peer = enter(peer, identity).await?;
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
    let (_stop, stopping) = watch::channel(false);
    assert!(matches!(
        tokio::time::timeout(
            Duration::from_secs(5),
            Runtime::new(&store, executor, 4).run(&hub, stopping)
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
        &temp.0.join("work/cwd"),
        &marker,
        "trap '' TERM; printf '%s' \"$$\" > {path}; exec /bin/sleep 30",
    )?;
    let id = request.execution_id;
    let (stop, stopping) = watch::channel(false);
    let task = tokio::spawn(async move {
        let mut peer = enter(peer, identity).await?;
        ready(&mut peer).await?;
        started(&mut peer, request, &marker).await?;
        stop.send_replace(true);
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
            Runtime::new(&store, executor, 4).run(&hub, stopping)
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
