use std::{fs, os::unix::fs::PermissionsExt, time::Duration};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use efferian_protocol::{
    BRIDGE_CLOSE_NODE_REVOKED, BridgeMessage, CancelReqPayload, ExecuteReqPayload, ExecutionId,
    MAX_OUTPUT_BYTES, MAX_RESOLVED_ACTION_BYTES, ProcessInput, ResolvedAction, SecretString,
    TerminalExecutionState as State, error_codes,
};
use tokio::time::{Instant, timeout};

use crate::support::{Peer, check_ack, stop, utf8, wait_for};

fn script(peer: &Peer, code: &str, input: &str) -> ExecuteReqPayload {
    peer.request(ResolvedAction::Script {
        interpreter: "/usr/bin/python3".into(),
        code: code.into(),
        io: ProcessInput::Json {
            stdin_json: SecretString::new(input),
        },
        cwd: utf8(&peer.work).into(),
        env: Default::default(),
    })
}

#[tokio::test]
#[ignore = "requires Python and the production binaries in the offline test container"]
async fn node_rechecks_the_resolved_action_including_json_and_secret_bytes() {
    let mut peer = Peer::new().await;
    let mut node = peer.command().spawn().unwrap();
    let mut session = peer.connect(&[], 0).await;
    let code = "import sys; sys.stdin.buffer.read(); open('runs','a').write('x'); print(0,end='')";
    let token = "reserved-env-bytes";
    let fixed = "/usr/bin/python3".len()
        + code.len()
        + utf8(&peer.work).len()
        + "TOKEN".len()
        + token.len()
        + r#"{"arg":""}"#.len();
    let request = |padding| {
        let input = format!(r#"{{"arg":"{}"}}"#, "x".repeat(padding));
        let mut req = script(&peer, code, &input);
        req.env_secrets
            .insert("TOKEN".into(), SecretString::new(token));
        req.max_output_bytes = 1;
        req
    };
    let available = MAX_RESOLVED_ACTION_BYTES - fixed;
    let mut zero = request(0);
    zero.max_output_bytes = 0;
    for rejected in [
        request(available + 1),
        zero,
        script(&peer, code, "false"),
        script(&peer, code, r#"{"arg":0,"arg":1}"#),
        script(&peer, code, "{} {}"),
    ] {
        session
            .rejects(&rejected, error_codes::NODE_INVALID_REQUEST)
            .await;
        session.ack(&rejected).await;
    }
    assert!(!peer.work.join("runs").exists());
    for size in [available - 1, available] {
        session.succeeds(&request(size), "0").await;
    }
    assert_eq!(fs::read(peer.work.join("runs")).unwrap(), b"xx");
    assert!(stop(&mut node, "TERM").await.success());
}

const DUPLEX: &str = r#"import fcntl, os, resource, sys, time
from pathlib import Path
assert len(sys.argv) == 1
tag = os.environ["TAG"]
assert os.environ["TOKEN"] == "secret-" + tag
pad_len = int(os.environ["PAD_LEN"])
check_stdin = os.environ["CHECK_STDIN_PIPE"] == "1"
target = max(resource.getpagesize(), 65536)
sizes = []
for fd in (0, 1, 2):
    size = fcntl.fcntl(fd, fcntl.F_GETPIPE_SZ)
    if fd != 0 and size >= pad_len:
        size = fcntl.fcntl(fd, fcntl.F_SETPIPE_SZ, target)
    if fd != 0 or check_stdin:
        assert size < pad_len, (fd, size, pad_len)
    sizes.append(str(size))
Path("sizes").write_text(" ".join(sizes))
with open("runs", "a") as runs:
    runs.write("x")
# Write more than both pipe capacities before reading any input.
sys.stdout.buffer.write(('"out-' + tag + '|' + 'o' * pad_len + '"').encode())
sys.stdout.flush()
sys.stderr.buffer.write(('err-' + tag + '|' + 'e' * pad_len).encode())
sys.stderr.flush()
expected = '{"entry":{"arg":"in-' + tag + '","items":[1,2]},"pad":"' + 'i'*pad_len + '"}'
assert sys.stdin.buffer.read() == expected.encode()
Path("verified").touch()
while not Path("complete").is_file():
    time.sleep(.01)
"#;

struct PipePlan {
    pad_len: usize,
    page_size: usize,
    stdin_overflows_default: bool,
}

fn pipe_plan() -> PipePlan {
    let output = std::process::Command::new("/usr/bin/python3")
        .args([
            "-c",
            "import fcntl, os, resource; r, w = os.pipe(); print(fcntl.fcntl(w, fcntl.F_GETPIPE_SZ), resource.getpagesize()); os.close(r); os.close(w)",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    let mut parts = text.split_whitespace();
    let pipe_cap: usize = parts.next().unwrap().parse().unwrap();
    let page_size: usize = parts.next().unwrap().parse().unwrap();
    // On 4 KiB hosts default pipe is 64 KiB, so 128 KiB overflows stdin directly.
    // On 16/64 KiB ARM64 hosts default pipe is 256 KiB / 1 MiB (>= MAX_RESOLVED_ACTION_BYTES),
    // so stdout/stderr are shrunk to max(page_size, 64 KiB) <= 64 KiB and overflowed at 128 KiB.
    let target = page_size.max(65_536);
    let desired = (pipe_cap + 65_536).max(131_072);
    if desired < 220_000 {
        PipePlan {
            pad_len: desired,
            page_size,
            stdin_overflows_default: true,
        }
    } else {
        let shrunk_overflow = (target + 65_536).max(131_072);
        assert!(
            shrunk_overflow < 220_000,
            "page size {page_size} exceeds 256 KiB resolved-action headroom"
        );
        PipePlan {
            pad_len: shrunk_overflow,
            page_size,
            stdin_overflows_default: false,
        }
    }
}

#[tokio::test]
#[ignore = "requires Python and the production binaries in the offline test container"]
async fn json_command_and_script_transfer_one_object_through_eof_without_spooling() {
    let mut peer = Peer::new().await;
    let mut node = peer.command().spawn().unwrap();
    let mut session = peer.connect(&[], 0).await;
    let program = peer.work.join("duplex");
    fs::write(&program, format!("#!/usr/bin/python3\n{DUPLEX}")).unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
    let plan = pipe_plan();
    let pad_len = plan.pad_len;
    let tag = ExecutionId::new().to_string();
    let input = format!(
        r#"{{"entry":{{"arg":"in-{tag}","items":[1,2]}},"pad":"{}"}}"#,
        "i".repeat(pad_len)
    );
    let stdout = format!(r#""out-{tag}|{}""#, "o".repeat(pad_len));
    let stderr = format!("err-{tag}|{}", "e".repeat(pad_len));
    let secret = format!("secret-{tag}");
    let markers: Vec<String> = ["in", "out", "err", "secret"]
        .into_iter()
        .flat_map(|prefix| {
            let marker = format!("{prefix}-{tag}");
            // Include all three Base64 alignments of each marker inside a larger stream.
            let mut variants: Vec<_> = (0..3)
                .map(|offset| STANDARD.encode(&marker.as_bytes()[offset..offset + 33]))
                .collect();
            variants.push(marker);
            variants
        })
        .collect();
    let markers: Vec<_> = markers.iter().map(String::as_str).collect();
    for is_script in [false, true] {
        let mut req = if is_script {
            script(&peer, DUPLEX, &input)
        } else {
            peer.request(ResolvedAction::Command {
                program: utf8(&program).into(),
                io: ProcessInput::Json {
                    stdin_json: SecretString::new(&input),
                },
                cwd: utf8(&peer.work).into(),
                env: Default::default(),
            })
        };
        req.env_secrets
            .insert("TOKEN".into(), SecretString::new(&secret));
        req.env_secrets
            .insert("TAG".into(), SecretString::new(&tag));
        req.env_secrets
            .insert("PAD_LEN".into(), SecretString::new(pad_len.to_string()));
        req.env_secrets.insert(
            "CHECK_STDIN_PIPE".into(),
            SecretString::new(if plan.stdin_overflows_default {
                "1"
            } else {
                "0"
            }),
        );
        req.max_output_bytes = MAX_OUTPUT_BYTES;
        req.runtime_ms = 8_000;
        session.start(&req).await;
        wait_for(|| peer.work.join("verified").is_file()).await;
        let sizes = fs::read_to_string(peer.work.join("sizes")).unwrap();
        eprintln!("Pipe capacities (stdin, stdout, stderr) in bytes: {sizes}");
        peer.assert_metadata_only(&markers, true);
        fs::write(peer.work.join("complete"), []).unwrap();
        let receipt = session.receipt(&req).await;
        assert_eq!(receipt.state, State::Succeeded);
        assert_eq!(receipt.exit_code, Some(0));
        assert!(!receipt.truncated);
        let output = receipt
            .decode_and_validate_output(MAX_OUTPUT_BYTES)
            .unwrap();
        assert_eq!(output.stdout.as_slice(), stdout.as_bytes());
        assert_eq!(output.stderr.as_slice(), stderr.as_bytes());
        drop(session);
        session = peer.connect(&[], 1).await;
        assert_eq!(session.receipt(&req).await, receipt);
        session.ack(&req).await;
        session.sync_complete().await;
        assert_eq!(
            check_ack(&peer.state, req.execution_id),
            Some(("succeeded".into(), true))
        );
        assert_eq!(fs::read(peer.work.join("runs")).unwrap(), b"x");
        for name in ["verified", "complete", "runs"] {
            fs::remove_file(peer.work.join(name)).unwrap();
        }
        peer.assert_metadata_only(&markers, true);
    }
    assert!(stop(&mut node, "TERM").await.success());
    peer.assert_metadata_only(&markers, false);
    let mut node = peer.command().spawn().unwrap();
    let _ready = peer.connect(&[], 0).await;
    peer.assert_metadata_only(&markers, true);
    assert!(stop(&mut node, "TERM").await.success());
}

#[tokio::test]
#[ignore = "requires Python and the production binaries in the offline test container"]
async fn json_output_requires_full_delivery_success_and_one_complete_value() {
    let mut peer = Peer::new().await;
    let mut node = peer.command().spawn().unwrap();
    let mut session = peer.connect(&[], 0).await;
    for value in ["null", "false", "0", "[]", "\"\"", " {} \n"] {
        let code = format!("import sys; sys.stdin.read(); sys.stdout.write({value:?})");
        session.succeeds(&script(&peer, &code, "{}"), value).await;
    }
    for bytes in [
        "b''",
        "b'\\xff'",
        "b'{'",
        "b'[] false'",
        r#"b'{"v":1,"v":2}'"#,
        "b'['*65 + b'0' + b']'*65",
    ] {
        let code = format!("import sys; sys.stdin.read(); sys.stdout.buffer.write({bytes})");
        let receipt = session.run(&script(&peer, &code, "{}")).await;
        assert_eq!(receipt.state, State::Failed);
        assert_eq!(receipt.exit_code, Some(0));
        assert_eq!(
            receipt.error_code.as_deref(),
            Some(error_codes::INVALID_OUTPUT)
        );
        assert!(receipt.stdout_b64.is_none());
    }
    let failure = script(
        &peer,
        "import sys; sys.stdin.read(); print('null'); print('why', file=sys.stderr); sys.exit(7)",
        "{}",
    );
    let receipt = session.run(&failure).await;
    assert_eq!(receipt.state, State::Failed);
    assert_eq!(receipt.exit_code, Some(7));
    assert!(receipt.stdout_b64.is_none());
    assert_eq!(
        receipt
            .decode_and_validate_output(1024)
            .unwrap()
            .stderr
            .as_slice(),
        b"why\n"
    );

    let plan = pipe_plan();
    if plan.stdin_overflows_default {
        let pad_len = plan.pad_len;
        let closed = script(
            &peer,
            "import os, signal; signal.signal(signal.SIGTERM, signal.SIG_IGN); os.write(2,b'diag-before-close\\n'); os.write(1,b'null'); os.close(0); os._exit(0)",
            &format!(r#"{{"arg":"{}"}}"#, "x".repeat(pad_len)),
        );
        let receipt = session.run(&closed).await;
        assert_eq!(receipt.state, State::Failed);
        assert_eq!(receipt.exit_code, Some(0));
        assert_eq!(
            receipt.error_code.as_deref(),
            Some(error_codes::INPUT_DELIVERY_FAILED)
        );
        assert!(receipt.effect_may_have_occurred && receipt.stdout_b64.is_none());
        assert!(!receipt.stderr_truncated);
        assert_eq!(
            receipt
                .decode_and_validate_output(1024)
                .unwrap()
                .stderr
                .as_slice(),
            b"diag-before-close\n"
        );

        // A live process that closes stdin and keeps running must be terminated and reaped.
        let mut closed_alive = script(
            &peer,
            r#"import os, time
from pathlib import Path
Path("alive.pid").write_text(str(os.getpid()))
os.write(1, b"null")
os.close(0)
time.sleep(30)
"#,
            &format!(r#"{{"arg":"{}"}}"#, "x".repeat(pad_len)),
        );
        closed_alive.runtime_ms = 10_000;
        let start = Instant::now();
        let receipt = session.run(&closed_alive).await;
        assert!(start.elapsed() < Duration::from_secs(8));
        assert_eq!(receipt.state, State::Failed);
        assert_eq!(
            receipt.error_code.as_deref(),
            Some(error_codes::INPUT_DELIVERY_FAILED)
        );
        assert!(receipt.effect_may_have_occurred && receipt.stdout_b64.is_none());
        let alive_pid = fs::read_to_string(peer.work.join("alive.pid")).unwrap();
        assert!(!crate::pid_alive(&alive_pid));
    }

    // A valid prefix from the leader is insufficient without EOF on stdout.
    // The orphaned helper exits promptly as soon as the Node closes the read
    // end of stdout (`POLLERR`), with a 3s fallback timeout so no child lingers.
    let inherited = script(
        &peer,
        r#"import subprocess, sys
sys.stdin.read()
subprocess.Popen(
    [sys.executable, "-c", "import select, sys; p = select.poll(); p.register(1, select.POLLERR); p.poll(3000)"],
    start_new_session=True,
    stderr=subprocess.DEVNULL,
)
print("null")
"#,
        "{}",
    );
    let start = Instant::now();
    let receipt = session.run(&inherited).await;
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(receipt.state, State::Failed);
    assert_eq!(
        receipt.error_code.as_deref(),
        Some(error_codes::INVALID_OUTPUT)
    );
    assert!(receipt.stdout_truncated && !receipt.stderr_truncated && receipt.stdout_b64.is_none());
    assert!(stop(&mut node, "TERM").await.success());
}

#[tokio::test]
#[ignore = "requires Python and the production binaries in the offline test container"]
async fn each_stream_keeps_its_own_budget_even_when_stderr_fills_first() {
    let mut peer = Peer::new().await;
    let mut node = peer.command().spawn().unwrap();
    let mut session = peer.connect(&[], 0).await;
    for extra in [0, 1] {
        let code = format!(
            r#"import fcntl, resource, sys
target = max(resource.getpagesize(), 65536)
for fd in (1, 2):
    if fcntl.fcntl(fd, fcntl.F_GETPIPE_SZ) >= 131072:
        fcntl.fcntl(fd, fcntl.F_SETPIPE_SZ, target)
sys.stdin.read()
sys.stderr.buffer.write(b"!" * 131072)
sys.stderr.flush()
sys.stdout.buffer.write(b"null" + b" " * (3068 + {extra}))
"#
        );
        let mut req = script(&peer, &code, "{}");
        req.max_output_bytes = 4096;
        let receipt = session.run(&req).await;
        assert!(receipt.truncated && receipt.stderr_truncated);
        let output = receipt.decode_and_validate_output(4096).unwrap();
        assert_eq!(output.stderr.as_slice(), &[b'!'; 1024]);
        if extra == 0 {
            assert_eq!(receipt.state, State::Succeeded);
            assert!(!receipt.stdout_truncated);
            assert_eq!(output.stdout.len(), 3072);
        } else {
            assert_eq!(receipt.state, State::Failed);
            assert_eq!(
                receipt.error_code.as_deref(),
                Some(error_codes::OUTPUT_TOO_LARGE)
            );
            assert!(receipt.stdout_truncated && receipt.stdout_b64.is_none());
        }
    }
    let mut zero = peer.shell(
        "if read -r line; then exit 1; fi; head -c 2097152 /dev/zero >&2; head -c 2097152 /dev/zero",
    );
    zero.max_output_bytes = 0;
    let receipt = session.run(&zero).await;
    assert_eq!(receipt.state, State::Succeeded);
    assert!(receipt.truncated && receipt.stdout_truncated && receipt.stderr_truncated);
    assert!(receipt.stdout_b64.is_none() && receipt.stderr_b64.is_none());
    assert!(stop(&mut node, "TERM").await.success());
}

async fn blocked_input(cause: State) {
    let mut peer = Peer::new().await;
    let mut node = peer.command().spawn().unwrap();
    let mut session = peer.connect(&[], 0).await;
    let plan = pipe_plan();
    if plan.page_size == 4096 {
        assert!(
            plan.stdin_overflows_default,
            "standard 4 KiB page hosts must overflow default stdin pipe capacity"
        );
    }
    let pad_len = plan.pad_len;
    let stdin_payload = format!(r#"{{"arg":"{}"}}"#, "x".repeat(pad_len));
    let stdin_len = stdin_payload.len();
    let check_stdin_blocked = i32::from(plan.stdin_overflows_default);
    let mut req = script(
        &peer,
        &format!(
            r#"import array, fcntl, os, resource, signal, sys, termios, time
from pathlib import Path
signal.signal(signal.SIGTERM, signal.SIG_IGN)
target = max(resource.getpagesize(), 65536)
for fd in (1, 2):
    if fcntl.fcntl(fd, fcntl.F_GETPIPE_SZ) >= {pad_len}:
        fcntl.fcntl(fd, fcntl.F_SETPIPE_SZ, target)
    assert fcntl.fcntl(fd, fcntl.F_GETPIPE_SZ) < {pad_len}
sys.stdout.buffer.write(b'0' * {pad_len})
sys.stderr.buffer.write(b'e' * {pad_len})
if {check_stdin_blocked} == 1:
    # Confirm stdin capacity is smaller than the JSON payload and that the
    # Node writer is genuinely blocked rather than already finished.
    assert fcntl.fcntl(0, fcntl.F_GETPIPE_SZ) < {stdin_len}
    queued = array.array('i', [0])
    for _ in range(100):
        fcntl.ioctl(0, termios.FIONREAD, queued, True)
        if queued[0] > 0:
            break
        time.sleep(0.01)
    assert 0 < queued[0] < {stdin_len}, (queued[0], {stdin_len})
Path('pid').write_text(str(os.getpid()))
Path('ready').touch()
time.sleep(30)
"#
        ),
        &stdin_payload,
    );
    if cause == State::TimedOut {
        req.runtime_ms = 1000;
    }
    session.start(&req).await;
    wait_for(|| peer.work.join("ready").is_file()).await;
    let pid = fs::read_to_string(peer.work.join("pid")).unwrap();
    if cause == State::Unknown {
        session.close(BRIDGE_CLOSE_NODE_REVOKED).await;
        let status = timeout(Duration::from_secs(3), node.wait())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status.code(), Some(1));
    } else {
        if cause == State::Cancelled {
            session
                .send(BridgeMessage::CancelReq(CancelReqPayload {
                    execution_id: req.execution_id,
                }))
                .await;
        }
        let receipt = session.receipt(&req).await;
        assert_eq!(receipt.state, cause);
        assert!(receipt.effect_may_have_occurred && receipt.stdout_b64.is_none());
        if cause == State::TimedOut {
            assert_eq!(
                receipt.error_code.as_deref(),
                Some(error_codes::DEADLINE_EXCEEDED)
            );
        }
        session.ack(&req).await;
        assert!(stop(&mut node, "TERM").await.success());
    }
    assert!(!crate::pid_alive(&pid));
}

#[tokio::test]
#[ignore = "requires Python and the production binaries in the offline test container"]
async fn blocked_stdin_never_hides_timeout_cancellation_or_revocation() {
    tokio::join!(
        blocked_input(State::TimedOut),
        blocked_input(State::Cancelled),
        blocked_input(State::Unknown)
    );
}
