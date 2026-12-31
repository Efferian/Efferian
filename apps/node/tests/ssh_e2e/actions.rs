use std::{fs, path::Path, process::Stdio, time::Duration};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use efferian_protocol::{
    BodyTruncationReason, BridgeMessage, CancelReqPayload, ResolvedAction, SecretString,
    TerminalExecutionState as State, error_codes,
};
use tokio::{
    io::AsyncWriteExt,
    net::TcpListener,
    process::Command,
    time::{Instant, timeout},
};

use crate::support::{Peer, Session, Ssh, read_headers, stop, utf8};

#[tokio::test]
#[ignore = "requires the offline OpenSSH test container and production binaries"]
async fn resolved_actions_respect_output_limits_and_leave_only_metadata() {
    let mut peer = Peer::new().await;
    let ssh = Ssh::start(&peer.ssh).await;
    let mut node = peer.command().spawn().unwrap();
    let mut session = peer.connect(&[], 0).await;

    let secret = "node-secret-fixture-1998";
    let mut command = peer.shell(
        r#"[ -n "$FIXTURE_TOKEN" ] && printf 'command-output' && printf 'command-stderr' >&2"#,
    );
    command
        .env_secrets
        .insert("FIXTURE_TOKEN".into(), SecretString::new(secret));
    let result = session.succeeds(&command, "command-output").await;
    let output = result
        .decode_and_validate_output(command.max_output_bytes)
        .unwrap();
    assert_eq!(output.stderr.as_slice(), b"command-stderr");

    // Neither pipe can consume the other's reservation.
    let mut bounded = peer.shell("printf abcd; printf efgh >&2");
    bounded.max_output_bytes = 6;
    let result = session.run(&bounded).await;
    assert_eq!(result.state, State::Succeeded);
    assert!(result.truncated && result.stdout_truncated && result.stderr_truncated);
    let output = result.decode_and_validate_output(6).unwrap();
    assert_eq!(output.stdout.as_slice(), b"abc");
    assert_eq!(output.stderr.as_slice(), b"efg");

    let script = peer.script(
        r#"test "$(stat -c %a "$0")" = 600 && test "$PYTHONSAFEPATH" = 1 && printf '%s' "$1""#,
    );
    session.succeeds(&script, "script-output").await;
    let start = Instant::now();
    let detached = peer.shell("/usr/bin/setsid /bin/sleep 3 & sleep .05; printf 'leader-exited'");
    let result = session.succeeds(&detached, "leader-exited").await;
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(result.truncated);

    let remote = |known: &Path| {
        let mut req = peer.request(ResolvedAction::Ssh {
            host: "127.0.0.1".into(),
            port: ssh.port,
            user: "efferian-test".into(),
            command: "/usr/bin/printf".into(),
            args: vec!["%s".into(), "two words and a 'quote'".into()],
            known_hosts_file: utf8(known).into(),
            identity_file: None,
        });
        req.ssh_key_pem = Some(SecretString::new(ssh.key.trim_end().replace('\n', "\r\n")));
        req
    };
    session
        .succeeds(&remote(&ssh.known), "two words and a 'quote'")
        .await;
    let other = peer.ssh.join("other-known");
    let wrong_key = fs::read_to_string(peer.ssh.join("client.pub")).unwrap();
    fs::write(&other, format!("[127.0.0.1]:{} {wrong_key}", ssh.port)).unwrap();
    let untrusted = session.run(&remote(&other)).await;
    assert_eq!(untrusted.state, State::Failed);
    assert_eq!(untrusted.exit_code, Some(255));

    let forbidden = remote(&peer.ssh.join("bad%known"));
    session
        .rejects(&forbidden, error_codes::NODE_INVALID_REQUEST)
        .await;
    session.ack(&forbidden).await;
    for directory in ["ephemeral/scripts", "ephemeral/ssh"] {
        assert_eq!(fs::read_dir(peer.state.join(directory)).unwrap().count(), 0);
    }
    for known in [&ssh.known, &other] {
        assert_literal_ssh_config(known).await;
    }
    http_actions(&peer, &mut session).await;

    let markers = [
        secret,
        ssh.key.lines().nth(2).unwrap(),
        "command-output",
        "command-stderr",
        "script-output",
        "leader-exited",
        "two words and a 'quote'",
        &STANDARD.encode("command-output"),
        &STANDARD.encode("command-stderr"),
    ];
    peer.assert_metadata_only(&markers, true);
    assert!(stop(&mut node, "TERM").await.success());
    peer.assert_metadata_only(&markers, false);
}

async fn assert_literal_ssh_config(known: &Path) {
    let evaluated = Command::new("ssh")
        .args([
            "-G",
            "-F",
            "/dev/null",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "IdentityAgent=none",
            "-o",
            "IdentityFile=/nonexistent/key",
            "-o",
            &format!("UserKnownHostsFile={}", known.display()),
            "localhost",
        ])
        .stderr(Stdio::null())
        .output()
        .await
        .unwrap();
    assert!(evaluated.status.success());
    let config = String::from_utf8(evaluated.stdout).unwrap();
    assert_eq!(
        config
            .lines()
            .filter(|line| line.starts_with("identityfile "))
            .collect::<Vec<_>>(),
        ["identityfile /nonexistent/key"]
    );
    assert!(
        config
            .lines()
            .any(|line| line == format!("userknownhostsfile {}", known.display()))
    );
}

async fn http_actions(peer: &Peer, session: &mut Session) {
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/resource", http.local_addr().unwrap());
    for (status, limit, expected) in [
        (404, 4, "body"),
        (200, 3, "bod"),
        (503, 0, ""),
        (302, 4, "body"),
    ] {
        let req = peer.http(&url, limit);
        session.start(&req).await;
        let (mut stream, _) = timeout(Duration::from_secs(3), http.accept())
            .await
            .unwrap()
            .unwrap();
        let request = read_headers(&mut stream).await.unwrap();
        assert!(request.starts_with("GET /resource HTTP/1.1"));
        assert!(request.contains("\u{0085}"));
        stream.write_all(format!(
            "HTTP/1.1 {status} Fixture\r\nLocation: http://127.0.0.1:1/redirected\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody"
        ).as_bytes()).await.unwrap();
        let result = session.receipt(&req).await;
        if (200..300).contains(&status) {
            assert_eq!(result.state, State::Succeeded);
            assert!(result.error_code.is_none());
        } else {
            assert_eq!(result.state, State::Failed);
            assert_eq!(result.error_code.as_deref(), Some(error_codes::HTTP_STATUS));
        }
        assert!(result.effect_may_have_occurred);
        assert_eq!(result.http_status, Some(status));
        assert_eq!(result.truncated, limit < 4);
        assert_eq!(result.stdout_truncated, limit < 4);
        assert!(!result.stderr_truncated);
        assert_eq!(
            result.body_truncation_reason,
            (limit < 4).then_some(BodyTruncationReason::BodyLimit)
        );
        let output = result.decode_and_validate_output(limit).unwrap();
        assert_eq!(output.stdout.as_slice(), expected.as_bytes());
        session.ack(&req).await;
    }

    let denied = peer.http("http://127.0.0.2:80/", 4);
    session
        .rejects(&denied, error_codes::NODE_EGRESS_DENIED)
        .await;
    session.ack(&denied).await;
    let refused = session.run(&peer.http("http://127.0.0.1:1/", 4)).await;
    assert_eq!(
        refused.error_code.as_deref(),
        Some(error_codes::NODE_HTTP_CONNECT_FAILED)
    );
    assert!(!refused.effect_may_have_occurred);
    let mut slow = peer.http(&url, 4);
    slow.runtime_ms = 400;
    session.start(&slow).await;
    let (mut stalled, _) = timeout(Duration::from_secs(3), http.accept())
        .await
        .unwrap()
        .unwrap();
    read_headers(&mut stalled).await.unwrap();
    let result = session.receipt(&slow).await;
    assert_eq!(result.state, State::Unknown);
    assert_eq!(
        result.error_code.as_deref(),
        Some(error_codes::DEADLINE_EXCEEDED)
    );
    assert!(result.effect_may_have_occurred);
    session.ack(&slow).await;
}

#[tokio::test]
#[ignore = "requires both production binaries in the offline test container"]
async fn http_interruptions_preserve_observed_status_without_retrying() {
    let mut peer = Peer::new().await;
    let mut node = peer.command().spawn().unwrap();
    let mut session = peer.connect(&[], 0).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/counter", listener.local_addr().unwrap());
    for (status, stall) in [(200, false), (500, false), (200, true)] {
        let mut req = peer.http(&url, 1024);
        req.runtime_ms = 1000;
        session.start(&req).await;
        let (mut stream, _) = timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap();
        assert!(
            read_headers(&mut stream)
                .await
                .unwrap()
                .starts_with("GET /counter ")
        );
        stream.write_all(format!(
            "HTTP/1.1 {status} Fixture\r\nContent-Length: 12\r\nConnection: close\r\n\r\nprefix"
        ).as_bytes()).await.unwrap();
        if !stall {
            stream.shutdown().await.unwrap();
        }
        let receipt = session.receipt(&req).await;
        assert_eq!(receipt.http_status, Some(status));
        if status == 200 {
            assert_eq!(receipt.state, State::Succeeded);
            assert!(receipt.error_code.is_none());
        } else {
            assert_eq!(receipt.state, State::Failed);
            assert_eq!(
                receipt.error_code.as_deref(),
                Some(error_codes::HTTP_STATUS)
            );
        }
        assert!(receipt.effect_may_have_occurred);
        assert!(receipt.stdout_truncated && receipt.truncated && !receipt.stderr_truncated);
        assert_eq!(
            receipt.body_truncation_reason,
            Some(if stall {
                BodyTruncationReason::DeadlineExceeded
            } else {
                BodyTruncationReason::BodyReadFailed
            })
        );
        assert_eq!(
            receipt
                .decode_and_validate_output(1024)
                .unwrap()
                .stdout
                .as_slice(),
            b"prefix"
        );
        session.send(BridgeMessage::ExecuteReq(req.clone())).await;
        assert_eq!(session.receipt(&req).await, receipt);
        session.ack(&req).await;
    }
    for code in [
        error_codes::NODE_HTTP_REQUEST_FAILED,
        error_codes::CANCELLED,
    ] {
        let req = peer.http(&url, 1024);
        session.start(&req).await;
        let (mut stream, _) = timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap();
        read_headers(&mut stream).await.unwrap();
        if code == error_codes::CANCELLED {
            session
                .send(BridgeMessage::CancelReq(CancelReqPayload {
                    execution_id: req.execution_id,
                }))
                .await;
        } else {
            stream.shutdown().await.unwrap();
        }
        let receipt = session.receipt(&req).await;
        assert_eq!(receipt.state, State::Unknown);
        assert!(receipt.effect_may_have_occurred);
        assert_eq!(receipt.error_code.as_deref(), Some(code));
        assert!(receipt.http_status.is_none() && receipt.body_truncation_reason.is_none());
        session.ack(&req).await;
    }
    // Informational 101 without a final status leaves the HTTP outcome unknown,
    // while 103 Early Hints followed by 200 succeeds normally.
    for (raw, expected_state, expected_status, expected_code) in [
        (
            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: other\r\n\r\n",
            State::Unknown,
            None,
            Some(error_codes::NODE_HTTP_REQUEST_FAILED),
        ),
        (
            "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            State::Succeeded,
            Some(200),
            None,
        ),
    ] {
        let req = peer.http(&url, 1024);
        session.start(&req).await;
        let (mut stream, _) = timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap();
        read_headers(&mut stream).await.unwrap();
        stream.write_all(raw.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
        let receipt = session.receipt(&req).await;
        assert_eq!(receipt.state, expected_state);
        assert_eq!(receipt.http_status, expected_status);
        assert_eq!(receipt.error_code.as_deref(), expected_code);
        assert!(receipt.effect_may_have_occurred);
        session.ack(&req).await;
    }
    assert!(
        timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err()
    );
    assert!(stop(&mut node, "TERM").await.success());
}
