//! Only the WebSocket server is substituted. Both enrollment and every
//! preflight go through the TLS proxy to the production Hub.
use std::{fs, path::PathBuf, time::Duration};

use efferian_protocol::{
    API_CONTRACT_VERSION, BridgeEnvelope, BridgeMessage, BridgeReceiver, ExecuteReqPayload,
    ExecuteResPayload, ExecutionId, HEADER_CONTRACT_VERSION, HEADER_HISTORY_ID, HEADER_HUB_ID,
    HelloAckPayload, HttpMethod, NodeId, PrincipalId, ProcessInput, ReceiptAckPayload, RequestId,
    RequestKey, ResolvedAction, TerminalExecutionState, decode_bridge_frame, encode_bridge_frame,
};
use futures_util::{SinkExt, StreamExt};
use tokio::{
    net::{TcpListener, TcpStream},
    process::Command,
    time::timeout,
};
use tokio_tungstenite::{
    WebSocketStream, accept_hdr_async,
    tungstenite::{
        Message,
        handshake::server::{Request, Response},
        protocol::CloseFrame,
    },
};

use super::{Fixture, Hub, Mode, TlsProxy, enroll, enrolled, node_command, utf8};

pub struct Peer {
    pub hub: Hub,
    pub proxy: TlsProxy,
    pub node_id: NodeId,
    pub state: PathBuf,
    pub work: PathBuf,
    pub ssh: PathBuf,
    listener: TcpListener,
    epoch: u64,
    pub fixture: Fixture,
}

impl Peer {
    pub async fn new() -> Self {
        let fixture = Fixture::new();
        let hub = Hub::start(&fixture).await;
        let proxy = TlsProxy::start(&fixture, hub.address).await;
        let state = fixture.path("node");
        let ticket = hub.ticket(None).await;
        let node_id = enrolled(
            enroll(&state, &ticket, &proxy.url, hub.pins, Some(&proxy.ca), &[]).await,
            hub.pins,
        );
        assert_eq!((proxy.infos(), proxy.exchanges()), (1, 1));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        proxy.set(Mode::Peer(listener.local_addr().unwrap()));
        Self {
            hub,
            proxy,
            node_id,
            state,
            work: fixture.dir("work"),
            ssh: fixture.dir("ssh"),
            listener,
            epoch: 0,
            fixture,
        }
    }

    pub fn resume(&self) {
        self.proxy
            .set(Mode::Peer(self.listener.local_addr().unwrap()));
    }

    pub fn command(&self) -> Command {
        node_command(&self.fixture, &self.work, &self.ssh, Some(&self.proxy.ca))
    }

    pub fn database(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.state.join("node.sqlite3")).unwrap()
    }

    pub fn request(&self, action: ResolvedAction) -> ExecuteReqPayload {
        ExecuteReqPayload {
            execution_id: ExecutionId::new(),
            request_key: RequestKey {
                origin_history_id: self.hub.pins.history,
                caller_principal_id: PrincipalId::new_user(),
                request_id: RequestId::new(),
            },
            action,
            env_secrets: Default::default(),
            http_auth_headers: vec![],
            ssh_key_pem: None,
            runtime_ms: 60_000,
            max_output_bytes: 1024,
        }
    }

    pub fn shell(&self, text: &str) -> ExecuteReqPayload {
        self.request(ResolvedAction::Command {
            program: "/bin/sh".into(),
            io: ProcessInput::Text {
                args: vec!["-c".into(), text.into()],
            },
            cwd: utf8(&self.work).into(),
            env: Default::default(),
        })
    }

    pub fn script(&self, code: &str) -> ExecuteReqPayload {
        self.request(ResolvedAction::Script {
            interpreter: "/bin/sh".into(),
            code: code.into(),
            io: ProcessInput::Text {
                args: vec!["script-output".into()],
            },
            cwd: utf8(&self.work).into(),
            env: Default::default(),
        })
    }

    pub fn http(&self, url: &str, limit: u32) -> ExecuteReqPayload {
        let mut req = self.request(ResolvedAction::Http {
            method: HttpMethod::Get,
            url: url.into(),
            headers: [("X-Fixture".into(), "\u{0085}".into())].into(),
            body: None,
        });
        req.max_output_bytes = limit;
        req
    }

    pub async fn connect(&mut self, active: &[ExecutionId], pending: u32) -> Session {
        let mut session = timeout(Duration::from_secs(8), self.handshake())
            .await
            .unwrap();
        let BridgeMessage::RosterSync(roster) = session.recv().await else {
            panic!("expected RosterSync")
        };
        assert_eq!(roster.allowed_cwd_roots, [utf8(&self.work)]);
        assert_eq!(roster.active_execution_ids.len(), active.len());
        assert!(
            active
                .iter()
                .all(|id| roster.active_execution_ids.contains(id))
        );
        assert_eq!(roster.pending_receipt_count, pending);
        if pending == 0 {
            session.sync_complete().await;
        }
        session
    }

    async fn handshake(&mut self) -> Session {
        let (stream, _) = self.listener.accept().await.unwrap();
        let pins = self.hub.pins;
        let token = fs::read_to_string(self.state.join("node.token")).unwrap();
        #[allow(
            clippy::result_large_err,
            reason = "Tungstenite fixes the handshake callback's error response type"
        )]
        let verify = |req: &Request, response: Response| {
            assert_eq!(req.uri(), "/v1/bridge/connect");
            let headers = req.headers();
            assert_eq!(
                headers[HEADER_CONTRACT_VERSION],
                API_CONTRACT_VERSION.to_string()
            );
            assert_eq!(headers[HEADER_HUB_ID], pins.hub.to_string());
            assert_eq!(headers[HEADER_HISTORY_ID], pins.history.to_string());
            assert!(headers["authorization"] == format!("Bearer {token}"));
            Ok(response)
        };
        let socket = accept_hdr_async(stream, verify).await.unwrap();
        self.epoch += 1;
        let mut session = Session {
            socket,
            epoch: self.epoch,
        };
        session
            .send(BridgeMessage::HelloAck(HelloAckPayload {
                hub_id: pins.hub,
                history_id: pins.history,
                node_id: self.node_id,
                session_epoch: self.epoch,
            }))
            .await;
        session
    }

    pub fn assert_metadata_only(&self, markers: &[&str], require_sidecars: bool) {
        let token = fs::read_to_string(self.state.join("node.token")).unwrap();
        let mut paths = vec![
            self.state.join("node.sqlite3"),
            self.state.join("node.sqlite3-wal"),
            self.state.join("node.sqlite3-shm"),
            self.fixture.path("node.log"),
            self.state.join("ephemeral"),
        ];
        while let Some(path) = paths.pop() {
            if path.is_dir() {
                paths.extend(
                    fs::read_dir(path)
                        .unwrap()
                        .map(|entry| entry.unwrap().path()),
                );
                continue;
            }
            if !require_sidecars
                && matches!(
                    path.file_name().unwrap().to_str(),
                    Some("node.sqlite3-wal" | "node.sqlite3-shm")
                )
                && !path.exists()
            {
                continue;
            }
            let bytes = fs::read(&path).unwrap();
            for marker in markers.iter().copied().chain([token.as_str()]) {
                assert!(
                    !bytes
                        .windows(marker.len())
                        .any(|window| window == marker.as_bytes()),
                    "sensitive bytes in {}",
                    path.display()
                );
            }
        }
    }
}

pub struct Session {
    socket: WebSocketStream<TcpStream>,
    epoch: u64,
}

impl Session {
    pub async fn send(&mut self, message: BridgeMessage) {
        let frame = encode_bridge_frame(&BridgeEnvelope {
            epoch: self.epoch,
            message,
        })
        .unwrap();
        self.socket
            .send(Message::text(
                std::str::from_utf8(&frame).unwrap().to_owned(),
            ))
            .await
            .unwrap();
    }

    pub async fn close(&mut self, code: u16) {
        self.socket
            .close(Some(CloseFrame {
                code: code.into(),
                reason: "".into(),
            }))
            .await
            .unwrap();
    }

    async fn recv(&mut self) -> BridgeMessage {
        let message = timeout(Duration::from_secs(8), self.socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let frame = decode_bridge_frame(&message.into_data(), BridgeReceiver::Hub).unwrap();
        assert_eq!(frame.epoch, self.epoch);
        frame.message
    }

    pub async fn sync_complete(&mut self) {
        assert!(matches!(self.recv().await, BridgeMessage::SyncComplete(_)));
    }

    pub async fn start(&mut self, request: &ExecuteReqPayload) {
        self.send(BridgeMessage::ExecuteReq(request.clone())).await;
        let ack = self.recv().await;
        assert!(
            matches!(&ack, BridgeMessage::ExecuteAck(ack) if ack.execution_id == request.execution_id),
            "expected ExecuteAck, got {ack:?}"
        );
    }

    pub async fn receipt(&mut self, request: &ExecuteReqPayload) -> ExecuteResPayload {
        let message = self.recv().await;
        let BridgeMessage::ExecuteRes(result) = message else {
            panic!("expected ExecuteRes, got {message:?}");
        };
        assert_eq!(result.execution_id, request.execution_id);
        assert_eq!(result.request_key, request.request_key);
        result
            .decode_and_validate_output(request.max_output_bytes)
            .unwrap();
        result
    }

    pub async fn ack(&mut self, request: &ExecuteReqPayload) {
        self.send(BridgeMessage::ReceiptAck(ReceiptAckPayload {
            execution_ids: vec![request.execution_id],
        }))
        .await;
    }

    pub async fn run(&mut self, request: &ExecuteReqPayload) -> ExecuteResPayload {
        self.start(request).await;
        let result = self.receipt(request).await;
        self.ack(request).await;
        result
    }

    pub async fn succeeds(
        &mut self,
        request: &ExecuteReqPayload,
        stdout: &str,
    ) -> ExecuteResPayload {
        let result = self.run(request).await;
        assert_eq!(
            result.state,
            TerminalExecutionState::Succeeded,
            "{result:?}"
        );
        let output = result
            .decode_and_validate_output(request.max_output_bytes)
            .unwrap();
        assert_eq!(output.stdout.as_slice(), stdout.as_bytes());
        result
    }

    pub async fn rejects(&mut self, request: &ExecuteReqPayload, code: &str) {
        self.send(BridgeMessage::ExecuteReq(request.clone())).await;
        let result = self.receipt(request).await;
        assert_eq!(result.state, TerminalExecutionState::Failed);
        assert_eq!(result.error_code.as_deref(), Some(code));
        assert!(!result.effect_may_have_occurred);
    }
}
