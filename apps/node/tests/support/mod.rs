#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "fail at the test fixture boundary"
)]

use std::{
    fs, io,
    net::SocketAddr,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};

use efferian_protocol::{HubId, NodeId};
use reqwest::{Client, Method, StatusCode};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    sync::watch,
    task::JoinHandle,
    time::Instant,
};
use tokio_rustls::TlsAcceptor;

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

pub struct Hub {
    pub address: SocketAddr,
    pub id: HubId,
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
        Self {
            address,
            id: serde_json::from_value(info["hub_id"].clone()).unwrap(),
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
            .header("X-Efferian-Hub", self.id.to_string());
        if let Some(body) = body {
            req = req.json(&body);
        }
        let response = req.send().await.unwrap();
        let actual = response.status();
        let bytes = response.bytes().await.unwrap();
        assert_eq!(
            actual,
            status,
            "{path}: {}",
            String::from_utf8_lossy(&bytes)
        );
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
        self.request(Method::POST, &path, Some(body), StatusCode::CREATED)
            .await["enrollment_token"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    pub async fn tool(&self, name: &str, target: NodeId, mut spec: Value) -> Value {
        spec["target_selector"] = json!({"kind":"fixed","node_ids":[target]});
        if spec.get("runtime_ms").is_none() {
            spec["runtime_ms"] = json!(60_000);
        }
        if spec.get("max_output_bytes").is_none() {
            spec["max_output_bytes"] = json!(1024);
        }
        let reply = self.request(Method::PUT, &format!("tools/{name}"), Some(json!({"description":"Managed integration fixture","input_schema":{"type":"object"},"spec":spec})), StatusCode::CREATED).await;
        json!({"public_name":name,"tool_id":reply["tool"]["tool_id"],"tool_version":1,"execution_mode":"async"})
    }

    pub async fn publish(&self, bindings: Vec<Value>) {
        self.request(
            Method::PUT,
            "profiles/demo",
            Some(json!({"discovery_mode":"full","bindings":bindings})),
            StatusCode::CREATED,
        )
        .await;
        self.request(
            Method::POST,
            "profiles/demo/publish",
            None,
            StatusCode::CREATED,
        )
        .await;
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

    pub async fn invoke(&self, body: Value, status: StatusCode) -> Value {
        self.request(Method::POST, "profiles/demo/invoke", Some(body), status)
            .await
    }

    pub async fn mcp_call(&self, name: &str, arguments: Value) -> Value {
        let response = self.client.post(format!("http://{}/mcp/demo/v/1", self.address))
            .bearer_auth(&self.admin)
            .header("accept", "application/json, text/event-stream")
            .header("mcp-protocol-version", "2025-11-25")
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":arguments}}))
            .send().await.unwrap().error_for_status().unwrap();
        let reply: Value = response.json().await.unwrap();
        assert_eq!(reply["result"]["isError"], false, "{reply}");
        reply["result"].clone()
    }

    pub async fn result(&self, id: &Value) -> Value {
        self.request(
            Method::GET,
            &format!(
                "executions/{}?wait_ms=8000&sensitive=true",
                id.as_str().unwrap()
            ),
            None,
            StatusCode::OK,
        )
        .await
    }
}

async fn start_hub_listener(state: &Path, listen: &str) -> (SocketAddr, Child) {
    let mut child = binary("EFFERIAN_HUB_BIN")
        .args(["serve", "--state-dir"])
        .arg(state)
        .args(["--listen", listen])
        .env("EFFERIAN_HUB_ALLOWED_EGRESS_CIDRS", "127.0.0.0/8")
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
    hub_id: HubId,
    ca: Option<&Path>,
    extra: &[&str],
) -> std::process::Output {
    let mut cmd = binary("EFFERIAN_NODE_BIN");
    cmd.args(["enroll", "--state-dir"]).arg(state).args([
        "--hub",
        url,
        "--hub-id",
        &hub_id.to_string(),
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
    stdin.write_all(ticket.as_bytes()).await.unwrap();
    drop(stdin);
    child.wait_with_output().await.unwrap()
}

pub fn enrolled(output: std::process::Output) -> NodeId {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    stdout
        .lines()
        .find_map(|line| line.strip_prefix("node_id="))
        .unwrap()
        .parse()
        .unwrap()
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

pub fn check_ack(node_state: &Path, id: &Value) -> Option<(String, bool)> {
    let file = node_state.join("node.sqlite3");
    let conn =
        rusqlite::Connection::open_with_flags(file, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    use rusqlite::OptionalExtension;
    conn.query_row(
        "SELECT state,acked_by_hub FROM execution_receipts WHERE execution_id=?1",
        [id.as_str().unwrap()],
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

pub struct TlsProxy {
    pub ca: PathBuf,
    pub url: String,
    mode: watch::Sender<Mode>,
    pause_reply: watch::Sender<bool>,
    task: JoinHandle<()>,
}

#[derive(Clone, Copy)]
pub enum Mode {
    Pass,
    Offline,
    Forbidden,
    PinMismatch,
}

impl TlsProxy {
    pub async fn start(fixture: &Fixture, upstream: SocketAddr) -> Self {
        let ca = fixture.path("ca.pem");
        let ca_key = fixture.path("ca-key.pem");
        let leaf = fixture.path("leaf.pem");
        let leaf_key = fixture.path("leaf-key.pem");
        let request = fixture.path("request.pem");
        let extensions = fixture.path("tls-ext.cnf");
        fs::write(
            &extensions,
            "subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n",
        )
        .unwrap();
        run(
            "openssl",
            &[
                "req",
                "-x509",
                "-newkey",
                "ed25519",
                "-nodes",
                "-days",
                "2",
                "-subj",
                "/CN=Efferian test CA",
                "-keyout",
                utf8(&ca_key),
                "-out",
                utf8(&ca),
                "-addext",
                "basicConstraints=critical,CA:TRUE",
            ],
        )
        .await;
        run(
            "openssl",
            &[
                "req",
                "-new",
                "-newkey",
                "ed25519",
                "-nodes",
                "-subj",
                "/CN=localhost",
                "-keyout",
                utf8(&leaf_key),
                "-out",
                utf8(&request),
            ],
        )
        .await;
        run(
            "openssl",
            &[
                "x509",
                "-req",
                "-in",
                utf8(&request),
                "-CA",
                utf8(&ca),
                "-CAkey",
                utf8(&ca_key),
                "-set_serial",
                "2",
                "-days",
                "2",
                "-extfile",
                utf8(&extensions),
                "-out",
                utf8(&leaf),
            ],
        )
        .await;
        let cert = CertificateDer::from_pem_file(&leaf).unwrap();
        let key = PrivateKeyDer::from_pem_file(&leaf_key).unwrap();
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        let tls = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "https://localhost:{}/efferian",
            listener.local_addr().unwrap().port()
        );
        let (mode, modes) = watch::channel(Mode::Pass);
        let (pause_reply, replies) = watch::channel(false);
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    stream = listener.accept() => {
                        let (stream, _) = stream.unwrap();
                        connections.spawn(proxy(stream, tls.clone(), upstream, modes.clone(), replies.clone()));
                    }
                    _ = connections.join_next(), if !connections.is_empty() => {}
                }
            }
        });
        Self {
            ca,
            url,
            mode,
            pause_reply,
            task,
        }
    }

    pub fn set(&self, mode: Mode) {
        self.mode.send_replace(mode);
    }

    pub fn pause_replies(&self, pause: bool) {
        self.pause_reply.send_replace(pause);
    }
}

impl Drop for TlsProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn proxy(
    stream: TcpStream,
    tls: TlsAcceptor,
    upstream: SocketAddr,
    mut modes: watch::Receiver<Mode>,
    replies: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut tls = tls.accept(stream).await?;
    let mut request = read_headers(&mut tls).await?;
    let mode = *modes.borrow_and_update();
    let prefixed = request
        .lines()
        .next()
        .and_then(|line| line.split_ascii_whitespace().nth(1))
        .is_some_and(|path| path.starts_with("/efferian/v1/"));
    let pinned = request.lines().any(|line| {
        line.split_once(':')
            .is_some_and(|(name, _)| name.eq_ignore_ascii_case("x-efferian-hub"))
    });
    let status = match mode {
        _ if !prefixed => Some("404 Not Found"),
        _ if !pinned => Some("400 Bad Request"),
        Mode::Pass | Mode::PinMismatch => None,
        Mode::Offline => Some("503 Service Unavailable"),
        Mode::Forbidden => Some("403 Forbidden"),
    };
    if let Some(status) = status {
        return tls
            .write_all(
                format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await;
    }
    request = request.replacen(" /efferian/v1/", " /v1/", 1);
    let mut clear = TcpStream::connect(upstream).await?;
    for line in request.split_inclusive("\r\n") {
        let name = line
            .split_once(':')
            .map(|(name, _)| name)
            .unwrap_or_default();
        if name.eq_ignore_ascii_case("host") {
            clear
                .write_all(format!("Host: {upstream}\r\n").as_bytes())
                .await?;
        } else if matches!(mode, Mode::PinMismatch) && name.eq_ignore_ascii_case("x-efferian-hub") {
            clear
                .write_all(format!("X-Efferian-Hub: {}\r\n", HubId::new()).as_bytes())
                .await?;
        } else {
            clear.write_all(line.as_bytes()).await?;
        }
    }
    let (mut incoming, outgoing) = tokio::io::split(tls);
    let (clear_read, mut clear_write) = clear.into_split();
    tokio::select! {
        _ = modes.changed() => {}
        result = tokio::io::copy(&mut incoming, &mut clear_write) => { result?; }
        result = relay_replies(clear_read, outgoing, replies) => { result?; }
    }
    Ok(())
}

async fn relay_replies(
    mut input: impl AsyncRead + Unpin,
    mut output: impl AsyncWrite + Unpin,
    mut replies: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut buf = [0; 8192];
    loop {
        let read = input.read(&mut buf).await?;
        if read == 0 {
            return Ok(());
        }
        if replies.wait_for(|pause| !*pause).await.is_err() {
            return Ok(());
        }
        output.write_all(&buf[..read]).await?;
        output.flush().await?;
    }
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
