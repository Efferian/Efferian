use std::{fs, io, path::Path, time::Duration};

use efferian_protocol::{
    BRIDGE_CLOSE_INCOMPATIBLE_PROTOCOL, BRIDGE_CLOSE_NODE_REVOKED, BridgeMessage, CancelReqPayload,
    ExecuteReqPayload, OutputLossReason, PrincipalId, TerminalExecutionState as State, error_codes,
};
use reqwest::{Method, StatusCode};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

use crate::support::{Mode, Peer, Session, check_ack, read_headers, stop, wait_for};

#[tokio::test]
#[ignore = "requires both production binaries in the offline test container"]
async fn work_completed_offline_waits_for_receipt_ack_after_reconnect() {
    let mut peer = Peer::new().await;
    let mut node = peer.command().spawn().unwrap();
    let mut session = peer.connect(&[], 0).await;
    let run = peer.shell(
        "printf '%s' \"$$\" > long-pid; touch long-started; while [ ! -f complete ]; do sleep .02; done; printf offline-output",
    );
    session.start(&run).await;
    let pid = process(&peer).await;
    let upgrades = peer.proxy.upgrades();
    peer.proxy.set(Mode::Offline);
    wait_for(|| peer.proxy.upgrades() > upgrades && peer.proxy.last_status() == 503).await;
    assert!(exists(&pid));
    fs::write(peer.work.join("complete"), []).unwrap();
    wait_for(|| !exists(&pid)).await;
    assert_eq!(
        check_ack(&peer.state, run.execution_id),
        Some(("running".into(), false))
    );
    peer.assert_metadata_only(&["offline-output"], true);

    peer.resume();
    let mut session = peer.connect(&[], 1).await;
    let receipt = session.receipt(&run).await;
    assert_eq!(receipt.state, State::Succeeded);
    assert_eq!(
        receipt
            .decode_and_validate_output(1024)
            .unwrap()
            .stdout
            .as_slice(),
        b"offline-output"
    );
    session.ack(&run).await;
    session.sync_complete().await;
    assert_eq!(
        check_ack(&peer.state, run.execution_id),
        Some(("succeeded".into(), true))
    );
    assert!(stop(&mut node, "TERM").await.success());
}

#[tokio::test]
#[ignore = "requires both production binaries in the offline test container"]
async fn unacknowledged_output_replays_until_commit_without_restarting_the_command() {
    let mut peer = Peer::new().await;
    let mut node = peer.command().spawn().unwrap();
    let mut session = peer.connect(&[], 0).await;
    let run = peer.shell("printf x >> runs; printf receipt-after-link-loss");
    session.start(&run).await;
    let first = session.receipt(&run).await;
    assert_eq!(first.state, State::Succeeded);
    assert_eq!(
        first
            .decode_and_validate_output(1024)
            .unwrap()
            .stdout
            .as_slice(),
        b"receipt-after-link-loss"
    );
    drop(session);
    let mut session = peer.connect(&[], 1).await;
    assert_eq!(session.receipt(&run).await, first);
    assert_eq!(
        check_ack(&peer.state, run.execution_id),
        Some(("running".into(), false))
    );

    // Even a wire ACK releases no durable state when SQLite cannot commit it.
    let blocker = peer.database();
    blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
    session.ack(&run).await;
    let mut retry = peer.connect(&[], 1).await;
    assert_eq!(retry.receipt(&run).await, first);
    assert_eq!(
        check_ack(&peer.state, run.execution_id),
        Some(("running".into(), false))
    );
    blocker.execute_batch("ROLLBACK").unwrap();
    retry.ack(&run).await;
    retry.sync_complete().await;
    assert_eq!(
        check_ack(&peer.state, run.execution_id),
        Some(("succeeded".into(), true))
    );
    drop(retry);

    let mut ready = peer.connect(&[], 0).await;
    // An already-confirmed ID must not run again or produce a new receipt.
    ready.send(BridgeMessage::ExecuteReq(run.clone())).await;
    ready.succeeds(&peer.shell("printf live"), "live").await;
    assert_eq!(fs::read(peer.work.join("runs")).unwrap(), b"x");
    peer.assert_metadata_only(&["receipt-after-link-loss"], true);
    assert!(stop(&mut node, "TERM").await.success());
}

#[tokio::test]
#[ignore = "requires both production binaries in the offline test container"]
async fn crash_before_ack_recovers_unknown_only_after_a_matching_session() {
    let mut peer = Peer::new().await;
    for (crash_during_action, denied) in [
        (false, Mode::ContractMismatch),
        (true, Mode::HistoryMismatch),
    ] {
        let mut node = peer.command().spawn().unwrap();
        let mut session = peer.connect(&[], 0).await;
        let req = peer.shell(if crash_during_action {
            "printf discarded-crash-marker; touch crash-started; sleep 1"
        } else {
            "printf discarded-crash-marker"
        });
        session.start(&req).await;
        if crash_during_action {
            wait_for(|| peer.work.join("crash-started").exists()).await;
        } else {
            let committed = session.receipt(&req).await;
            assert_eq!(committed.state, State::Succeeded);
            assert_eq!(
                committed
                    .decode_and_validate_output(1024)
                    .unwrap()
                    .stdout
                    .as_slice(),
                b"discarded-crash-marker"
            );
        }
        assert!(!stop(&mut node, "KILL").await.success());
        drop(session);
        peer.assert_metadata_only(&["discarded-crash-marker"], true);
        let files = || {
            ["node.sqlite3", "node.sqlite3-wal"]
                .map(|file| fs::read(peer.state.join(file)).unwrap())
        };
        let before = files();
        let upgrades = peer.proxy.upgrades();
        peer.proxy.set(denied);
        let mut wrong = peer.command().spawn().unwrap();
        assert_eq!(
            timeout(Duration::from_secs(3), wrong.wait())
                .await
                .unwrap()
                .unwrap()
                .code(),
            Some(1)
        );
        assert_eq!(peer.proxy.upgrades(), upgrades + 1);
        assert!(
            files() == before,
            "failed negotiation changed the Node database or WAL"
        );
        peer.resume();
        assert_eq!(
            check_ack(&peer.state, req.execution_id),
            Some(("running".into(), false))
        );

        let mut node = peer.command().spawn().unwrap();
        let mut session = peer.connect(&[], 1).await;
        let recovered = session.receipt(&req).await;
        assert_eq!(recovered.state, State::Unknown);
        assert_eq!(
            recovered.error_code.as_deref(),
            Some(error_codes::NODE_RESTARTED)
        );
        assert_eq!(recovered.loss_reason, Some(OutputLossReason::NodeRestarted));
        assert!(recovered.effect_may_have_occurred && recovered.truncated);
        assert!(recovered.stdout_b64.is_none() && recovered.stderr_b64.is_none());
        session.ack(&req).await;
        session.sync_complete().await;
        assert_eq!(
            check_ack(&peer.state, req.execution_id),
            Some(("unknown".into(), true))
        );
        assert!(stop(&mut node, "TERM").await.success());
        peer.assert_metadata_only(&["discarded-crash-marker"], false);
    }
}

fn running(peer: &Peer) -> ExecuteReqPayload {
    peer.shell("trap '' TERM; printf '%s' \"$$\" > long-pid; touch long-started; exec sleep 30")
}

async fn process(peer: &Peer) -> String {
    wait_for(|| peer.work.join("long-started").is_file()).await;
    fs::read_to_string(peer.work.join("long-pid")).unwrap()
}

fn exists(pid: &str) -> bool {
    Path::new("/proc").join(pid).is_dir()
}

#[tokio::test]
#[ignore = "requires both production binaries in the offline test container"]
async fn term_flushes_an_active_receipt_while_the_process_group_stops() {
    let mut peer = Peer::new().await;
    let mut node = peer.command().spawn().unwrap();
    let mut session = peer.connect(&[], 0).await;
    let req = running(&peer);
    session.start(&req).await;
    let pid = process(&peer).await;

    let stopping = stop(&mut node, "TERM");
    tokio::pin!(stopping);
    let result = tokio::select! {
        _ = &mut stopping => panic!("Node stopped before flushing the active receipt"),
        result = timeout(Duration::from_secs(2), session.receipt(&req)) => result.unwrap(),
    };
    assert_eq!(result.state, State::Unknown);
    assert_eq!(
        result.error_code.as_deref(),
        Some(error_codes::NODE_SHUTTING_DOWN)
    );
    assert!(result.effect_may_have_occurred);
    assert!(efferian_node::storage::LockedState::acquire(&peer.state, false).is_err());
    session.ack(&req).await;
    assert!(stopping.await.success());
    assert!(!exists(&pid));
    assert_eq!(
        check_ack(&peer.state, req.execution_id),
        Some(("unknown".into(), true))
    );
}

async fn stalled_actions(
    peer: &Peer,
    session: &mut Session,
) -> (ExecuteReqPayload, ExecuteReqPayload, String, TcpStream) {
    let job = running(peer);
    session.start(&job).await;
    let pid = process(peer).await;
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let request = peer.http(
        &format!("http://{}/resource", http.local_addr().unwrap()),
        4,
    );
    session.start(&request).await;
    let (mut stalled, _) = timeout(Duration::from_secs(3), http.accept())
        .await
        .unwrap()
        .unwrap();
    assert!(
        read_headers(&mut stalled)
            .await
            .unwrap()
            .starts_with("GET /resource")
    );
    (job, request, pid, stalled)
}

#[tokio::test]
#[ignore = "requires both production binaries in the offline test container"]
async fn transient_disconnect_preserves_active_process_and_http() {
    let mut peer = Peer::new().await;
    let mut node = peer.command().spawn().unwrap();
    let mut session = peer.connect(&[], 0).await;
    let (job, http, pid, mut stalled) = stalled_actions(&peer, &mut session).await;
    let upgrades = peer.proxy.upgrades();
    peer.proxy.set(Mode::RateLimited);
    wait_for(|| peer.proxy.upgrades() > upgrades && peer.proxy.last_status() == 429).await;
    peer.resume();
    let mut session = peer
        .connect(&[job.execution_id, http.execution_id], 0)
        .await;
    assert!(exists(&pid));
    stalled
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody")
        .await
        .unwrap();
    let result = session.receipt(&http).await;
    assert_eq!(result.state, State::Succeeded);
    assert_eq!(
        result
            .decode_and_validate_output(4)
            .unwrap()
            .stdout
            .as_slice(),
        b"body"
    );
    session.ack(&http).await;
    session
        .send(BridgeMessage::CancelReq(CancelReqPayload {
            execution_id: job.execution_id,
        }))
        .await;
    assert_eq!(session.receipt(&job).await.state, State::Cancelled);
    assert!(!exists(&pid));
    session.ack(&job).await;
    assert!(stop(&mut node, "TERM").await.success());
}

#[derive(Clone, Copy, Debug)]
enum Fatal {
    Revoked,
    ManagerDisabled,
    WsRevoked,
    Incompatible,
}

#[tokio::test]
#[ignore = "requires both production binaries in the offline test container"]
async fn permanent_refusal_stops_active_process_and_http_even_with_a_busy_writer() {
    for reason in [
        Fatal::Revoked,
        Fatal::ManagerDisabled,
        Fatal::WsRevoked,
        Fatal::Incompatible,
    ] {
        let mut peer = Peer::new().await;
        let mut command = peer.command();
        if matches!(reason, Fatal::WsRevoked) {
            // Diagnostics must be best-effort even during revocation.
            command.stderr(
                fs::OpenOptions::new()
                    .write(true)
                    .open("/dev/full")
                    .unwrap(),
            );
        }
        let mut node = command.spawn().unwrap();
        let mut session = peer.connect(&[], 0).await;
        let (_, _, pid, mut stalled) = stalled_actions(&peer, &mut session).await;
        let upgrades = peer.proxy.upgrades();
        let blocker = peer.database();
        let id = peer.node_id;
        match reason {
            Fatal::Revoked => {
                peer.hub
                    .request(
                        Method::POST,
                        &format!("nodes/{id}/revoke"),
                        None,
                        StatusCode::NO_CONTENT,
                    )
                    .await;
            }
            Fatal::ManagerDisabled => {
                // The manager is disabled independently of Node revocation.
                peer.hub.restart_with(&peer.fixture, |state| {
                    let db = rusqlite::Connection::open(state.join("hub.sqlite3")).unwrap();
                    let manager = PrincipalId::new_service().to_string();
                    db.execute(
                        "INSERT INTO principals(principal_id, kind, name, is_orchestrator, disabled_at_ms, created_at_ms, updated_at_ms)
                         VALUES(?1,'service','disabled-manager',1,1,1,1)",
                        [&manager],
                    ).unwrap();
                    assert_eq!(db.execute(
                        "UPDATE nodes SET managed_by_principal_id=?1 WHERE node_id=?2 AND revoked_at_ms IS NULL",
                        [&manager, &id.to_string()],
                    ).unwrap(), 1);
                }).await;
            }
            _ => {}
        }
        let pending = peer.shell("true");
        session.start(&pending).await;
        assert_eq!(session.receipt(&pending).await.state, State::Succeeded);
        blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
        match reason {
            // The next Upgrade is handled by the real Hub.
            Fatal::Revoked | Fatal::ManagerDisabled => peer.proxy.set(Mode::Pass),
            Fatal::WsRevoked | Fatal::Incompatible => {
                session.ack(&pending).await;
                let code = if matches!(reason, Fatal::WsRevoked) {
                    BRIDGE_CLOSE_NODE_REVOKED
                } else {
                    BRIDGE_CLOSE_INCOMPATIBLE_PROTOCOL
                };
                session.close(code).await;
            }
        }
        // Keep SQLite locked until the process has been reaped and the HTTP
        // connection has closed. Waiting for the 5s busy timeout is a failure.
        timeout(Duration::from_secs(3), async {
            let mut next = [0];
            let read = stalled.read(&mut next).await;
            assert!(
                matches!(read, Ok(0))
                    || read.is_err_and(|e| e.kind() == io::ErrorKind::ConnectionReset)
            );
            wait_for(|| !exists(&pid)).await;
        })
        .await
        .unwrap_or_else(|_| panic!("active work survived {reason:?}"));
        blocker.execute_batch("ROLLBACK").unwrap();
        let exit = timeout(Duration::from_secs(3), node.wait())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(exit.code(), Some(1), "{reason:?}");
        assert!(efferian_node::storage::LockedState::acquire(&peer.state, false).is_ok());
        match reason {
            Fatal::Revoked | Fatal::ManagerDisabled => {
                assert_eq!(peer.proxy.upgrades(), upgrades + 1);
                let status = if matches!(reason, Fatal::Revoked) {
                    401
                } else {
                    403
                };
                assert_eq!(peer.proxy.last_status(), status);
            }
            _ => assert_eq!(peer.proxy.upgrades(), upgrades),
        }
    }
}
