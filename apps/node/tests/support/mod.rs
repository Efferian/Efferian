#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "fail at the test fixture boundary"
)]

mod peer;
mod proxy;

pub use peer::{Peer, Session};
pub use proxy::{Mode, TlsProxy};

use std::{
    fs, io,
    net::SocketAddr,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use efferian_protocol::{
    API_CONTRACT_VERSION, ExecutionId, HEADER_CONTRACT_VERSION, HEADER_HISTORY_ID, HEADER_HUB_ID,
    HistoryId, HubId, NodeId,
};
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    time::Instant,
};

pub struct Fixture(PathBuf);

impl Fixture {
    pub fn new() -> Self {
        let path = std::env::temp_dir().join(format!("efferian-e2e-{}", HubId::new()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    pub fn dir(&self, name: &str) -> PathBuf {
        let path = self.path(name);
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        path
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn binary(name: &str) -> Command {
    let mut command = Command::new(std::env::var_os(name).unwrap());
    command.kill_on_drop(true);
    for (key, _) in std::env::vars_os() {
        if key.to_str().is_some_and(|key| {
            key.starts_with("EFFERIAN_HUB_") || key.starts_with("EFFERIAN_NODE_")
        }) {
            command.env_remove(key);
        }
    }
    command
}

#[derive(Clone, Copy)]
pub struct Pins {
    pub hub: HubId,
    pub history: HistoryId,
}

pub struct Hub {
    pub address: SocketAddr,
    pub pins: Pins,
    client: Client,
    admin: String,
    _child: Child,
}

impl Hub {
    pub async fn start(fixture: &Fixture) -> Self {
        let state = fixture.path("hub");
        let output = binary("EFFERIAN_HUB_BIN")
            .args(["init", "--state-dir"])
            .arg(&state)
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let admin = String::from_utf8(output.stdout).unwrap().trim().to_owned();
        let (address, child) = start_hub_listener(&state, "127.0.0.1:0").await;
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(15))
            .build()
            .unwrap();
        let info: Value = client
            .get(format!("http://{address}/v1/info"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(info["contract_version"], API_CONTRACT_VERSION);
        Self {
            address,
            pins: Pins {
                hub: serde_json::from_value(info["hub_id"].clone()).unwrap(),
                history: serde_json::from_value(info["history_id"].clone()).unwrap(),
            },
            client,
            admin,
            _child: child,
        }
    }

    pub async fn restart(&mut self, fixture: &Fixture) {
        self.restart_with(fixture, |_| {}).await;
    }

    pub async fn restart_with(&mut self, fixture: &Fixture, offline: impl FnOnce(&Path)) {
        assert!(stop(&mut self._child, "TERM").await.success());
        let state = fixture.path("hub");
        offline(&state);
        let (address, child) = start_hub_listener(&state, &self.address.to_string()).await;
        assert_eq!(address, self.address);
        self._child = child;
    }

    pub async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        status: StatusCode,
    ) -> Value {
        let mut req = self
            .client
            .request(method, format!("http://{}/v1/{path}", self.address))
            .bearer_auth(&self.admin)
            .header(HEADER_CONTRACT_VERSION, API_CONTRACT_VERSION.to_string())
            .header(HEADER_HUB_ID, self.pins.hub.to_string())
            .header(HEADER_HISTORY_ID, self.pins.history.to_string());
        if let Some(body) = body {
            req = req.json(&body);
        }
        let response = req.send().await.unwrap();
        let actual = response.status();
        let bytes = response.bytes().await.unwrap();
        assert_eq!(actual, status, "unexpected response for {path}");
        if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        }
    }

    pub async fn ticket(&self, node: Option<NodeId>) -> String {
        let (path, body) = match node {
            Some(id) => (format!("nodes/{id}/reenroll-tokens"), json!({})),
            None => (
                "enrollment/tokens".to_owned(),
                json!({"target_node_name":"runner","tags":["fixture"]}),
            ),
        };
        let ticket = self
            .request(Method::POST, &path, Some(body), StatusCode::CREATED)
            .await;
        assert_eq!(ticket["hub_id"], self.pins.hub.to_string());
        assert_eq!(ticket["history_id"], self.pins.history.to_string());
        ticket["enrollment_token"].as_str().unwrap().to_owned()
    }

    pub async fn live(&self, id: NodeId, expected: &str) {
        let until = Instant::now() + Duration::from_secs(15);
        loop {
            let node = self
                .request(Method::GET, &format!("nodes/{id}"), None, StatusCode::OK)
                .await;
            if node["live_status"] == expected {
                return;
            }
            assert!(Instant::now() < until, "expected {expected}, got {node}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

async fn start_hub_listener(state: &Path, listen: &str) -> (SocketAddr, Child) {
    let mut child = binary("EFFERIAN_HUB_BIN")
        .args(["serve", "--state-dir"])
        .arg(state)
        .args(["--listen", listen])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    let address = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let line = lines.next_line().await.unwrap().unwrap();
            if let Some(address) = line.strip_prefix("Hub listening on ") {
                break address.parse().unwrap();
            }
            eprintln!("{line}");
        }
    })
    .await
    .unwrap();
    tokio::spawn(async move {
        while let Ok(Some(line)) = lines.next_line().await {
            eprintln!("{line}");
        }
    });
    (address, child)
}

pub async fn enroll(
    state: &Path,
    ticket: &str,
    url: &str,
    pins: Pins,
    ca: Option<&Path>,
    extra: &[&str],
) -> std::process::Output {
    let mut cmd = binary("EFFERIAN_NODE_BIN");
    cmd.args(["enroll", "--state-dir"]).arg(state).args([
        "--hub",
        url,
        "--hub-id",
        &pins.hub.to_string(),
        "--history-id",
        &pins.history.to_string(),
        "--token-stdin",
    ]);
    if let Some(ca) = ca {
        cmd.arg("--ca-cert").arg(ca);
    }
    let mut child = cmd
        .args(extra)
        .env("HTTP_PROXY", "http://127.0.0.1:1")
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    if let Err(error) = stdin.write_all(ticket.as_bytes()).await {
        // A rejected local configuration can close stdin before reading the ticket.
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }
    drop(stdin);
    let output = tokio::time::timeout(Duration::from_secs(20), child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(!String::from_utf8_lossy(&output.stdout).contains(ticket));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(ticket));
    output
}

pub fn enrolled(output: std::process::Output, pins: Pins) -> NodeId {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let node: NodeId = stdout
        .lines()
        .next()
        .unwrap()
        .strip_prefix("node_id=")
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        stdout
            == format!(
                "node_id={node}\nhub_id={}\nhistory_id={}\n",
                pins.hub, pins.history
            )
    );
    node
}

pub fn start_node(fixture: &Fixture, work: &Path, ssh: &Path, ca: Option<&Path>) -> Child {
    node_command(fixture, work, ssh, ca).spawn().unwrap()
}

pub fn node_command(fixture: &Fixture, work: &Path, ssh: &Path, ca: Option<&Path>) -> Command {
    let diagnostics = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(fixture.path("node.log"))
        .unwrap();
    let mut command = binary("EFFERIAN_NODE_BIN");
    command
        .args(["serve", "--state-dir"])
        .arg(fixture.path("node"))
        .arg("--allowed-cwd-root")
        .arg(work)
        .arg("--allowed-ssh-root")
        .arg(ssh)
        .env("HTTP_PROXY", "http://127.0.0.1:1")
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("EFFERIAN_NODE_ALLOWED_EGRESS_CIDRS", "127.0.0.1/32")
        .env("EFFERIAN_NODE_MAX_CONCURRENT_EXECUTIONS", "8")
        .stderr(diagnostics);
    if let Some(ca) = ca {
        command.arg("--ca-cert").arg(ca);
    }
    command
}

pub async fn stop(child: &mut Child, signal: &str) -> std::process::ExitStatus {
    let pid = child.id().unwrap().to_string();
    let status = Command::new("kill")
        .args(["-s", signal, &pid])
        .status()
        .await
        .unwrap();
    assert!(status.success());
    tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .unwrap()
        .unwrap()
}

pub fn check_ack(node_state: &Path, id: ExecutionId) -> Option<(String, bool)> {
    let file = node_state.join("node.sqlite3");
    let conn =
        rusqlite::Connection::open_with_flags(file, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    use rusqlite::OptionalExtension;
    conn.query_row(
        "SELECT state,acked_by_hub FROM execution_receipts WHERE execution_id=?1",
        [id.to_string()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .optional()
    .unwrap()
}

pub async fn wait_for(mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !condition() {
        assert!(Instant::now() < deadline, "fixture condition timed out");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

pub async fn run(program: &str, args: &[&str]) {
    let output = Command::new(program).args(args).output().await.unwrap();
    assert!(
        output.status.success(),
        "{program}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

pub fn utf8(path: &Path) -> &str {
    path.to_str().unwrap()
}

pub async fn read_headers(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<String> {
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        header.push(reader.read_u8().await?);
        if header.len() > 16 * 1024 {
            return Err(io::Error::other("header exceeds fixture limit"));
        }
    }
    String::from_utf8(header).map_err(io::Error::other)
}

pub struct Ssh {
    pub port: u16,
    pub known: PathBuf,
    pub key: String,
    _child: Child,
}

impl Ssh {
    pub async fn start(dir: &Path) -> Self {
        let host = dir.join("host");
        let client = dir.join("client");
        for key in [&host, &client] {
            run(
                "ssh-keygen",
                &["-q", "-t", "ed25519", "-N", "", "-f", utf8(key)],
            )
            .await;
        }
        let authorized = client.with_extension("pub");
        fs::set_permissions(&authorized, fs::Permissions::from_mode(0o600)).unwrap();
        let port = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let known = dir.join("known-é");
        let public = fs::read_to_string(host.with_extension("pub")).unwrap();
        fs::write(&known, format!("[127.0.0.1]:{port} {public}")).unwrap();
        let config = dir.join("sshd_config");
        fs::write(&config, format!(
            "ListenAddress 127.0.0.1\nPort {port}\nHostKey {}\nPidFile {}\nAuthorizedKeysFile {}\nUsePAM no\nStrictModes no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n",
            host.display(), dir.join("sshd.pid").display(), authorized.display()
        )).unwrap();
        let child = Command::new("/usr/sbin/sshd")
            .kill_on_drop(true)
            .args(["-D", "-e", "-f", utf8(&config)])
            .spawn()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while TcpStream::connect(("127.0.0.1", port)).await.is_err() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        let key = fs::read_to_string(client).unwrap();
        Self {
            port,
            known,
            key,
            _child: child,
        }
    }
}
