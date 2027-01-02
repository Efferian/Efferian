#[path = "hub_contract/local.rs"]
mod local;

use std::{
    collections::BTreeMap, fs, os::unix::fs::PermissionsExt, path::PathBuf, process::Output,
    time::Duration,
};

use efferian_node::storage::{
    DEFAULT_MAX_PAGE_COUNT, Identity, LockedState, inspect, open_existing,
};
use efferian_platform::PrivateFs;
use efferian_protocol::{
    EnrollmentId, ExecutionId, HistoryId, HubId, NodeId, PrincipalId, ProblemDetails, RequestId,
    TraceId,
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    process::Command,
    time::timeout,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[derive(Clone, Copy, Debug)]
enum Request {
    Info,
    Inspect(efferian_protocol::local::Identity),
    New,
    Rotate,
    Upgrade,
}

use Request::*;

struct Peer {
    dir: PathBuf,
    listener: TcpListener,
    identity: Identity,
    ticket: String,
    token: String,
}

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Peer {
    async fn new() -> TestResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let node_id = NodeId::new();
        let dir = PrivateFs::ensure_private_dir(
            &std::env::temp_dir().join(format!("efferian-contract-{node_id}")),
        )?;
        let identity = Identity {
            node_id,
            hub_id: HubId::new(),
            history_id: HistoryId::new(),
            hub_url: format!("http://{}/prefix", listener.local_addr()?).parse()?,
        };
        let ticket = format!("eff_{}.{}", EnrollmentId::new(), "a".repeat(64));
        let token = format!("eff_{node_id}.{}", "b".repeat(64));
        PrivateFs::write_private_file_atomic(&dir, "ticket", ticket.as_bytes())?;
        Ok(Self {
            dir,
            listener,
            identity,
            ticket,
            token,
        })
    }

    fn state(&self) -> PathBuf {
        self.dir.join("state")
    }

    fn command(&self, action: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_efferian-node"));
        command
            .env_clear()
            .env("TOKIO_WORKER_THREADS", "1")
            .kill_on_drop(true);
        command.arg(action).arg("--state-dir").arg(self.state());
        command
    }

    fn enroll(&self) -> Command {
        let mut command = self.command("enroll");
        command
            .arg("--hub")
            .arg(self.identity.hub_url.as_str())
            .arg("--hub-id")
            .arg(self.identity.hub_id.to_string())
            .arg("--history-id")
            .arg(self.identity.history_id.to_string())
            .arg("--token-file")
            .arg(self.dir.join("ticket"));
        command
    }

    fn info(&self) -> Value {
        json!({
            "hub_id": self.identity.hub_id,
            "history_id": self.identity.history_id,
            "contract_version": 2,
            "version": "0.1.0"
        })
    }

    fn exchanged(&self) -> Value {
        json!({
            "hub_id": self.identity.hub_id,
            "history_id": self.identity.history_id,
            "node_id": self.identity.node_id,
            "node_token": self.token
        })
    }

    async fn check_request(
        &self,
        stream: &mut (impl AsyncRead + Unpin),
        step: Request,
    ) -> TestResult {
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await?;
        let prefix = self.identity.hub_url.path().trim_end_matches('/');
        let path = match step {
            Inspect(_) => "POST /_local/inspect".to_owned(),
            Info => format!("GET {prefix}/v1/info"),
            New | Rotate => format!("POST {prefix}/v1/enrollment/exchange"),
            Upgrade => format!("GET {prefix}/v1/bridge/connect"),
        };
        assert_eq!(line, format!("{path} HTTP/1.1\r\n"));
        let mut headers = BTreeMap::new();
        loop {
            line.clear();
            reader.read_line(&mut line).await?;
            if line == "\r\n" {
                break;
            }
            let (key, value) = line.split_once(':').ok_or("invalid header")?;
            assert!(
                headers
                    .insert(key.to_ascii_lowercase(), value.trim().to_owned())
                    .is_none()
            );
        }
        assert_eq!(headers["host"], self.listener.local_addr()?.to_string());
        if matches!(step, Info | Inspect(_)) {
            assert!(!headers.contains_key("authorization"));
            assert!(!headers.keys().any(|key| key.starts_with("x-efferian-")));
            if let Inspect(identity) = step {
                use efferian_protocol::local::{Control, ControlRequest};
                let mut bytes = vec![0; headers["content-length"].parse()?];
                reader.read_exact(&mut bytes).await?;
                assert_eq!(
                    ControlRequest::decode(&bytes)?,
                    ControlRequest {
                        identity,
                        command: Control::Inspect
                    }
                );
            }
            return Ok(());
        }
        assert_eq!(headers["x-efferian-contract"], "2");
        assert_eq!(headers["x-efferian-hub"], self.identity.hub_id.to_string());
        assert_eq!(
            headers["x-efferian-history"],
            self.identity.history_id.to_string()
        );
        if matches!(step, Upgrade) {
            assert_eq!(headers["authorization"], format!("Bearer {}", self.token));
            assert_eq!(headers["upgrade"], "websocket");
        } else {
            assert_eq!(headers["authorization"], format!("Bearer {}", self.ticket));
            assert_eq!(headers["content-type"], "application/json");
            let mut body = vec![0; headers["content-length"].parse()?];
            reader.read_exact(&mut body).await?;
            let expected = if matches!(step, Rotate) {
                json!({"kind": "rotate", "expected_node_id": self.identity.node_id})
            } else {
                json!({"kind": "new"})
            };
            assert_eq!(serde_json::from_slice::<Value>(&body)?, expected);
        }
        Ok(())
    }

    // Drop an empty reply. Otherwise keep the socket open so a body can stall.
    async fn run(
        &self,
        command: &mut Command,
        steps: Vec<(Request, String)>,
    ) -> TestResult<Output> {
        let mut child = std::pin::pin!(command.output());
        let mut sockets = vec![];
        let sequence = async {
            for (step, response) in steps {
                let mut stream = tokio::select! {
                    conn = self.listener.accept() => conn?.0,
                    result = &mut child => return Err(format!("exited before {step:?}: {:?}", result?).into()),
                };
                self.check_request(&mut stream, step).await?;
                if !response.is_empty() {
                    stream.write_all(response.as_bytes()).await?;
                    sockets.push(stream);
                }
            }
            tokio::select! {
                biased;
                _ = self.listener.accept() => Err("unexpected extra request".into()),
                result = &mut child => Ok(result?),
            }
        };
        timeout(Duration::from_secs(3), sequence).await?
    }

    async fn reject(&self, command: &mut Command, steps: Vec<(Request, String)>) -> TestResult {
        let output = self.run(command, steps).await?;
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("eff_"));
        Ok(())
    }

    async fn initialize(&self) -> TestResult {
        let output = self
            .run(
                &mut self.enroll(),
                vec![
                    (Info, response(200, self.info())),
                    (New, response(200, self.exchanged())),
                ],
            )
            .await?;
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            String::from_utf8(output.stdout)?,
            format!(
                "node_id={}\nhub_id={}\nhistory_id={}\n",
                self.identity.node_id, self.identity.hub_id, self.identity.history_id,
            )
        );
        assert_eq!(
            fs::read_to_string(self.state().join("node.token"))?,
            self.token
        );
        let locked = LockedState::acquire(&self.state(), false)?;
        assert_eq!(inspect(&locked, DEFAULT_MAX_PAGE_COUNT)?, self.identity);
        Ok(())
    }

    fn seed_receipt(&self) -> TestResult<ExecutionId> {
        let locked = LockedState::acquire(&self.state(), false)?;
        let (conn, _) = open_existing(&locked, DEFAULT_MAX_PAGE_COUNT)?;
        let id = ExecutionId::new();
        conn.execute(
            "INSERT INTO execution_receipts (execution_id, origin_history_id, caller_principal_id,
                request_id, state, started_at_ms, expires_at_ms) VALUES (?1,?2,?3,?4,'running',1,2)",
            [id.to_string(), self.identity.history_id.to_string(),
                PrincipalId::new_user().to_string(), RequestId::new().to_string()],
        )?;
        Ok(id)
    }

    fn files(&self) -> TestResult<[Vec<u8>; 3]> {
        let state = self.state();
        Ok([
            fs::read(state.join("node.sqlite3"))?,
            fs::read(state.join("node.sqlite3-wal"))?,
            fs::read(state.join("node.token"))?,
        ])
    }
}

fn response(status: u16, body: Value) -> String {
    let mime = if status == 200 {
        "application/json"
    } else {
        "application/problem+json"
    };
    let body = body.to_string();
    format!(
        "HTTP/1.1 {status} Response\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn problem(status: u16, code: &str, retryable: bool) -> String {
    response(
        status,
        json!(ProblemDetails::new(
            status,
            code,
            "Problem",
            retryable,
            TraceId::new()
        )),
    )
}

fn stalled(status: u16) -> String {
    format!(
        "HTTP/1.1 {status} Rejected\r\nContent-Type: application/problem+json\r\nContent-Length: 128\r\nConnection: close\r\n\r\n{{"
    )
}

#[tokio::test]
async fn enroll_requires_matching_history_id() -> TestResult {
    let peer = Peer::new().await?;
    let usage = peer
        .run(
            peer.command("enroll")
                .arg("--hub")
                .arg(peer.identity.hub_url.as_str())
                .arg("--hub-id")
                .arg(peer.identity.hub_id.to_string())
                .arg("--token-file")
                .arg(peer.dir.join("ticket")),
            vec![],
        )
        .await?;
    assert_eq!(usage.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&usage.stderr).contains("--history-id"));
    PrivateFs::ensure_private_dir(&peer.state())?;
    peer.reject(peer.enroll().arg("--replace"), vec![]).await?;
    for (field, invalid) in [
        ("contract_version", json!(1)),
        ("hub_id", json!(HubId::new())),
        ("history_id", json!(HistoryId::new())),
    ] {
        let mut info = peer.info();
        info[field] = invalid;
        peer.reject(&mut peer.enroll(), vec![(Info, response(200, info))])
            .await?;
    }
    let mut stale = peer.exchanged();
    stale["history_id"] = json!(HistoryId::new());
    let mut wrong_token = peer.exchanged();
    wrong_token["node_token"] = json!(format!("eff_{}.{}", NodeId::new(), "c".repeat(64)));
    for reply in [
        String::new(),
        stalled(409),
        response(200, stale),
        response(200, wrong_token),
    ] {
        peer.reject(
            &mut peer.enroll(),
            vec![(Info, response(200, peer.info())), (New, reply)],
        )
        .await?;
        assert!(!peer.state().join("node.sqlite3").exists());
        assert!(!peer.state().join("node.token").exists());
    }
    peer.initialize().await
}

#[tokio::test]
async fn replace_pins_the_original_node_and_preserves_receipts() -> TestResult {
    let mut peer = Peer::new().await?;
    peer.initialize().await?;
    let id = peer.seed_receipt()?;
    let before = peer.files()?;
    peer.reject(&mut peer.enroll(), vec![]).await?;
    let token_path = peer.state().join("node.token");
    fs::set_permissions(&token_path, fs::Permissions::from_mode(0o644))?;
    peer.reject(peer.enroll().arg("--replace"), vec![]).await?;
    fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600))?;
    let history = peer.identity.history_id;
    peer.identity.history_id = HistoryId::new();
    peer.reject(peer.enroll().arg("--replace"), vec![]).await?;
    peer.identity.history_id = history;
    let mut wrong_node = peer.exchanged();
    let other = NodeId::new();
    wrong_node["node_id"] = json!(other);
    wrong_node["node_token"] = json!(format!("eff_{other}.{}", "c".repeat(64)));
    for reply in [
        problem(409, "enrollment_target_mismatch", false),
        response(200, wrong_node),
    ] {
        peer.reject(
            peer.enroll().arg("--replace"),
            vec![(Info, response(200, peer.info())), (Rotate, reply)],
        )
        .await?;
    }
    assert_eq!(peer.files()?, before);
    fs::remove_file(token_path)?;
    peer.token = format!("eff_{}.{}", peer.identity.node_id, "c".repeat(64));
    let output = peer
        .run(
            peer.enroll().arg("--replace"),
            vec![
                (Info, response(200, peer.info())),
                (Rotate, response(200, peer.exchanged())),
            ],
        )
        .await?;
    assert!(output.status.success(), "{output:?}");
    let [db, wal, token] = peer.files()?;
    assert_eq!(db, before[0]);
    assert_eq!(wal, before[1]);
    assert_eq!(token, peer.token.as_bytes());
    peer.listener = TcpListener::bind("127.0.0.1:0").await?;
    peer.identity.hub_url = format!("http://{}/prefix", peer.listener.local_addr()?).parse()?;
    peer.reject(peer.enroll().arg("--replace"), vec![]).await?;
    let output = peer
        .run(
            peer.enroll().args(["--replace", "--allow-hub-url-change"]),
            vec![
                (Info, response(200, peer.info())),
                (Rotate, response(200, peer.exchanged())),
            ],
        )
        .await?;
    assert!(output.status.success(), "{output:?}");
    let locked = LockedState::acquire(&peer.state(), false)?;
    let (conn, identity) = open_existing(&locked, DEFAULT_MAX_PAGE_COUNT)?;
    assert_eq!(identity, peer.identity);
    let stored: String =
        conn.query_row("SELECT execution_id FROM execution_receipts", [], |row| {
            row.get(0)
        })?;
    assert_eq!(stored, id.to_string());
    Ok(())
}

#[tokio::test]
async fn fatal_without_retry_on_info_and_upgrade() -> TestResult {
    let peer = Peer::new().await?;
    peer.initialize().await?;
    peer.seed_receipt()?;
    let before = peer.files()?;
    let other = format!("eff_{}.{}", NodeId::new(), "d".repeat(64));
    PrivateFs::write_private_file_atomic(&peer.state(), "node.token", other.as_bytes())?;
    peer.reject(&mut peer.command("serve"), vec![]).await?;
    PrivateFs::write_private_file_atomic(&peer.state(), "node.token", peer.token.as_bytes())?;
    for failure in [
        stalled(401),
        stalled(409),
        stalled(426),
        problem(409, "hub_identity_mismatch", false),
        problem(409, "history_changed", false),
        problem(403, "managed_by_disabled", false),
        problem(400, "invalid_input", false),
        problem(403, "forbidden", false),
        problem(404, "not_found", false),
        problem(405, "method_not_allowed", false),
        problem(503, "admission_closed", false),
    ] {
        peer.reject(&mut peer.command("serve"), vec![(Info, failure.clone())])
            .await?;
        peer.reject(
            &mut peer.command("serve"),
            vec![(Info, response(200, peer.info())), (Upgrade, failure)],
        )
        .await?;
    }
    let mut wrong_version = peer.info();
    wrong_version["contract_version"] = json!(1);
    let mut stale = peer.info();
    stale["history_id"] = json!(HistoryId::new());
    let mut oversized = peer.info();
    oversized["version"] = json!("x".repeat(16_385));
    let chunk = oversized.to_string();
    let chunked = format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n{:x}\r\n{chunk}\r\n0\r\n\r\n",
        chunk.len()
    );
    peer.reject(&mut peer.command("serve"), vec![(Info, chunked)])
        .await?;
    for invalid in [
        wrong_version,
        stale,
        oversized,
        json!({"hub_id":peer.identity.hub_id, "version":"0.1.0"}),
        json!([peer.identity.hub_id, peer.identity.history_id, 2, "0.1.0"]),
    ] {
        peer.reject(
            &mut peer.command("serve"),
            vec![(Info, response(200, invalid))],
        )
        .await?;
    }
    peer.reject(&mut peer.command("serve"), vec![
        (Info, response(200, peer.info())),
        (Upgrade, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n".to_owned()),
    ]).await?;
    assert_eq!(peer.files()?, before);
    Ok(())
}

#[tokio::test]
async fn transient_rejections_repeat_anonymous_preflight() -> TestResult {
    let peer = Peer::new().await?;
    peer.initialize().await?;
    peer.reject(
        &mut peer.command("serve"),
        vec![(Info, response(503, json!({}))), (Info, stalled(409))],
    )
    .await?;
    for failure in [
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned(),
        String::new(),
        problem(403, "forbidden", true),
        problem(429, "overloaded", false),
        problem(502, "bad_gateway", false),
        problem(503, "overloaded", true),
        problem(504, "timeout", false),
    ] {
        peer.reject(
            &mut peer.command("serve"),
            vec![
                (Info, response(200, peer.info())),
                (Upgrade, failure),
                (Info, stalled(409)),
            ],
        )
        .await?;
    }
    Ok(())
}

#[tokio::test]
async fn enroll_exits_bounded_and_releases_lock_on_blocked_stderr() -> TestResult {
    use std::io::Write as _;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let peer = Peer::new().await?;
    let (reader_end, mut writer_end) = UnixStream::pair()?;
    writer_end.set_nonblocking(true)?;
    let chunk = [b'x'; 4096];
    let mut filled = 0usize;
    loop {
        match writer_end.write(&chunk) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(err) => return Err(err.into()),
        }
    }
    assert!(filled > 0);
    writer_end.set_nonblocking(false)?;

    let steps = vec![(Info, response(200, peer.info())), (New, stalled(503))];
    let mut command = peer.enroll();
    command
        .stdout(Stdio::null())
        .stderr(Stdio::from(OwnedFd::from(writer_end)));

    let started = Instant::now();
    let mut child = std::pin::pin!(command.status());
    let mut sockets = vec![];
    let status = timeout(Duration::from_secs(5), async {
        for (step, reply) in steps {
            let mut stream = tokio::select! {
                conn = peer.listener.accept() => conn?.0,
                result = &mut child => return Err(format!("exited before {step:?}: {:?}", result?).into()),
            };
            peer.check_request(&mut stream, step).await?;
            stream.write_all(reply.as_bytes()).await?;
            sockets.push(stream);
        }
        let status = child.await?;
        Ok::<_, Box<dyn std::error::Error>>(status)
    })
    .await??;
    drop(reader_end);

    assert_eq!(status.code(), Some(1), "enroll on HTTP 503 must fail");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "enroll must stay bounded on blocked stderr, elapsed={:?}",
        started.elapsed()
    );
    // Exclusive `node.lock` must be released immediately on exit.
    let _lock = efferian_platform::FileLock::acquire_exclusive(&peer.state().join("node.lock"))?;
    Ok(())
}

#[tokio::test]
async fn hub_client_enforces_strict_json_on_info_and_problem_details() -> TestResult {
    let peer = Peer::new().await?;
    let raw_response = |status: u16, mime: &str, body: &str| {
        format!(
            "HTTP/1.1 {status} Response\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    let dup_info = format!(
        r#"{{"hub_id":"{}","history_id":"{}","contract_version":2,"version":"0.1.0","extra":1,"extra":2}}"#,
        peer.identity.hub_id, peer.identity.history_id
    );
    // Reject non-strict `/v1/info` BEFORE exchanging the enrollment token.
    peer.reject(
        &mut peer.enroll(),
        vec![(Info, raw_response(200, "application/json", &dup_info))],
    )
    .await?;
    assert!(!peer.state().join("node.token").exists());

    // Valid strict 403 `managed_by_disabled` on `/v1/info` triggers `Error::Revoked`.
    let valid_problem = format!(
        r#"{{"type":"urn:efferian:problem:managed_by_disabled","title":"Forbidden","status":403,"code":"managed_by_disabled","retryable":false,"trace_id":"{}","extensions":{{"a":1}}}}"#,
        TraceId::new()
    );
    let revoked = peer
        .run(
            &mut peer.enroll(),
            vec![(
                Info,
                raw_response(403, "application/problem+json", &valid_problem),
            )],
        )
        .await?;
    assert_eq!(revoked.status.code(), Some(1));
    let revoked_stderr = String::from_utf8_lossy(&revoked.stderr);
    assert!(
        revoked_stderr.contains("revoked or rotated"),
        "strict ProblemDetails control must trigger Revoked: {revoked_stderr}"
    );

    // Non-strict 403 `application/problem+json` (`managed_by_disabled` with
    // duplicate extension keys) on `/v1/info` must NOT be trusted as
    // `Error::Revoked`; `enroll` must surface the transient HTTP status instead.
    let dup_problem = format!(
        r#"{{"type":"urn:efferian:problem:managed_by_disabled","title":"Forbidden","status":403,"code":"managed_by_disabled","retryable":false,"trace_id":"{}","extensions":{{"a":1,"a":2}}}}"#,
        TraceId::new()
    );
    let out = peer
        .run(
            &mut peer.enroll(),
            vec![(
                Info,
                raw_response(403, "application/problem+json", &dup_problem),
            )],
        )
        .await?;
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("403"),
        "expected transient HTTP 403 fallback, got: {stderr}"
    );
    assert!(
        !stderr.contains("revoked or rotated"),
        "non-strict ProblemDetails must not trigger Revoked: {stderr}"
    );
    Ok(())
}

#[tokio::test]
async fn serve_rejects_readonly_database_before_contacting_hub() -> TestResult {
    let peer = Peer::new().await?;
    let enrolled = peer
        .run(
            &mut peer.enroll(),
            vec![
                (Info, response(200, peer.info())),
                (New, response(200, peer.exchanged())),
            ],
        )
        .await?;
    assert!(enrolled.status.success());
    let db = peer.state().join("node.sqlite3");
    fs::set_permissions(&db, fs::Permissions::from_mode(0o400))?;
    let out = peer.run(&mut peer.command("serve"), vec![]).await?;
    let _ = fs::set_permissions(&db, fs::Permissions::from_mode(0o600));
    assert_eq!(out.status.code(), Some(1));
    Ok(())
}
