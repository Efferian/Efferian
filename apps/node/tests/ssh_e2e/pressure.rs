use std::fs;

use efferian_protocol::{
    BridgeMessage, CancelReqPayload, ExecutionId, PrincipalId, RequestId,
    TerminalExecutionState as State, error_codes,
};
use rusqlite::{Connection, params};

use crate::support::{Peer, check_ack, stop, wait_for};

fn fill_unacknowledged(db: &Connection, caller: PrincipalId) {
    db.pragma_update(None, "max_page_count", 64).unwrap();
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    loop {
        let pages: i64 = db
            .pragma_query_value(None, "page_count", |row| row.get(0))
            .unwrap();
        let free: i64 = db
            .pragma_query_value(None, "freelist_count", |row| row.get(0))
            .unwrap();
        if pages - free >= 55 {
            break;
        }
        let id = ExecutionId::new();
        db.execute(
            "INSERT INTO execution_receipts
                (execution_id, origin_history_id, caller_principal_id, request_id, state,
                 error_code, effect_may_have_occurred, started_at_ms, finished_at_ms, expires_at_ms)
             SELECT ?1, history_id, ?2, ?3, 'failed', 'node_busy', 0, ?4, ?4, ?4+86400000
               FROM node_meta WHERE id=1",
            params![
                id.to_string(),
                caller.to_string(),
                RequestId::new().to_string(),
                id.timestamp_ms()
            ],
        )
        .unwrap();
    }
    db.execute_batch("COMMIT").unwrap();
}

#[tokio::test]
#[ignore = "requires both production binaries in the offline test container"]
async fn pressure_precedes_busy_and_preparation_and_preserves_the_reserve() {
    let mut peer = Peer::new().await;
    let mut child = peer
        .command()
        .env("EFFERIAN_NODE_MAX_PAGE_COUNT", "64")
        .env("EFFERIAN_NODE_MAX_CONCURRENT_EXECUTIONS", "1")
        .spawn()
        .unwrap();
    let mut session = peer.connect(&[], 0).await;
    let active = peer.shell("touch running; exec sleep 30");
    session.start(&active).await;
    wait_for(|| peer.work.join("running").is_file()).await;

    let caller = PrincipalId::new_user();
    let db = peer.database();
    fill_unacknowledged(&db, caller);
    let count = || {
        db.query_row("SELECT COUNT(*) FROM execution_receipts", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap()
    };
    let filled = count();
    let scripts = peer.state.join("ephemeral/scripts");
    let saved = peer.state.join("ephemeral/scripts.saved");
    fs::rename(&scripts, &saved).unwrap();
    let body = "touch ran; printf after-pressure";
    // Fill the receipt window while the only executor slot is occupied.
    let requests = [peer.shell(body), peer.script(body), peer.shell(body)];
    for req in &requests {
        session
            .rejects(req, error_codes::NODE_STORAGE_PRESSURE)
            .await;
        assert_eq!(check_ack(&peer.state, req.execution_id), None);
    }
    assert_eq!(count(), filled);
    for req in &requests {
        session.ack(req).await;
    }

    session
        .send(BridgeMessage::CancelReq(CancelReqPayload {
            execution_id: active.execution_id,
        }))
        .await;
    assert_eq!(session.receipt(&active).await.state, State::Cancelled);
    // Leave the active result unacknowledged. No rows can be reclaimed, even
    // though the slot is now free and the scripts directory is unavailable.
    for req in [peer.script(body), peer.shell(body)] {
        session
            .rejects(&req, error_codes::NODE_STORAGE_PRESSURE)
            .await;
        session.ack(&req).await;
        assert_eq!(check_ack(&peer.state, req.execution_id), None);
    }
    assert_eq!(count(), filled);
    assert!(!peer.work.join("ran").exists());
    session.ack(&active).await;

    let removed = db
        .execute(
            "DELETE FROM execution_receipts WHERE caller_principal_id=?1",
            [caller.to_string()],
        )
        .unwrap();
    assert_eq!(removed as i64, filled - 1);
    drop(db);
    fs::rename(saved, scripts).unwrap();
    session.succeeds(&peer.script(body), "after-pressure").await;
    session.succeeds(&peer.shell(body), "after-pressure").await;
    assert!(peer.work.join("ran").is_file());
    assert!(stop(&mut child, "TERM").await.success());
}

#[tokio::test]
#[ignore = "requires both production binaries in the offline test container"]
async fn failed_durable_reservation_cannot_start_a_command() {
    let mut peer = Peer::new().await;
    let mut child = peer.command().spawn().unwrap();
    let mut session = peer.connect(&[], 0).await;
    let db = peer.database();
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    let blocked = peer.shell("touch ran");
    session
        .rejects(&blocked, error_codes::NODE_STORAGE_ERROR)
        .await;
    assert!(!peer.work.join("ran").exists());
    assert_eq!(check_ack(&peer.state, blocked.execution_id), None);
    db.execute_batch("ROLLBACK").unwrap();
    session.ack(&blocked).await;
    session.succeeds(&peer.shell("touch ran"), "").await;
    assert!(peer.work.join("ran").is_file());
    assert_eq!(check_ack(&peer.state, blocked.execution_id), None);
    assert!(stop(&mut child, "TERM").await.success());
}
