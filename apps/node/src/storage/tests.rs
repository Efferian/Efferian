use std::fs;

use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use efferian_protocol::{
    BridgeEnvelope, BridgeMessage, BridgeReceiver, PrincipalId, RequestId, decode_bridge_frame,
    encode_bridge_frame, parse_hub_base_url,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const CAP: u32 = 64;
const RUNTIME_MS: u64 = 45_000;
const RESERVED_TTL_MS: i64 = RUNTIME_MS as i64 + 30_000 + UNACKED_TTL_MS;

struct Database {
    state: LockedState,
    history: HistoryId,
}

impl Database {
    fn new() -> TestResult<Self> {
        let path = std::env::temp_dir().join(format!("efferian-receipts-{}", NodeId::new()));
        let state = LockedState::acquire(&path, true)?;
        let identity = Identity {
            node_id: NodeId::new(),
            hub_id: HubId::new(),
            history_id: HistoryId::new(),
            hub_url: parse_hub_base_url("http://localhost:8080", false)?,
        };
        create_staged(&state, &identity, CAP)?;
        Ok(Self {
            state,
            history: identity.history_id,
        })
    }

    fn open(&self) -> Result<Connection, Error> {
        Ok(open_existing(&self.state, CAP)?.0)
    }

    fn key(&self) -> RequestKey {
        RequestKey {
            origin_history_id: self.history,
            caller_principal_id: PrincipalId::new_user(),
            request_id: RequestId::new(),
        }
    }

    fn rejection(&self) -> ExecuteResPayload {
        ExecuteResPayload {
            execution_id: ExecutionId::new(),
            request_key: self.key(),
            state: TerminalExecutionState::Failed,
            effect_may_have_occurred: false,
            exit_code: None,
            http_status: None,
            error_code: Some(error_codes::NODE_BUSY.to_owned()),
            error_message: None,
            finished_at_ms: now_ms(),
            stdout_truncated: false,
            stderr_truncated: false,
            body_truncation_reason: None,
            truncated: false,
            loss_reason: None,
            stdout_b64: None,
            stderr_b64: None,
        }
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(self.state.path());
    }
}

fn roundtrip(receipt: &ExecuteResPayload) -> TestResult {
    let envelope = BridgeEnvelope {
        epoch: 1,
        message: BridgeMessage::ExecuteRes(receipt.clone()),
    };
    let frame = encode_bridge_frame(&envelope)?;
    assert_eq!(decode_bridge_frame(&frame, BridgeReceiver::Hub)?, envelope);
    Ok(())
}

#[test]
fn standalone_acquire_allows_unrelated_sibling_local_json_and_blocks_managed_root() -> TestResult {
    use efferian_protocol::local::{Installation, LocalId, Phase};

    const RELATIVE_ENV: &str = "EFFERIAN_TEST_RELATIVE_NODE_ROOT";
    if std::env::var_os(RELATIVE_ENV).is_some() {
        let rel = std::path::Path::new("NODE");
        let existed = rel.exists();
        assert!(matches!(
            LockedState::acquire(rel, true),
            Err(Error::Invalid(msg)) if msg.contains("managed")
        ));
        if !existed {
            assert!(!rel.exists());
        }
        return Ok(());
    }

    struct TempDir(std::path::PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let base = TempDir(std::env::temp_dir().join(format!("efferian-standalone-{}", NodeId::new())));
    let root = base.0.join("local");
    let node_dir = root.join("node");
    fs::create_dir_all(&root)?;

    // An unrelated sibling `local.json` without a `managed` marker must not
    // block a standalone Node directory named `.../local/node`.
    fs::write(root.join("local.json"), b"")?;
    let lock = LockedState::acquire(&node_dir, true)?;
    drop(lock);

    // A valid managed `Installation` record bound to the canonical parent root
    // must block standalone acquire even if `node/managed` was removed.
    let canonical_root = fs::canonicalize(&root)?;
    let record = Installation {
        version: efferian_protocol::API_CONTRACT_VERSION,
        installation_id: LocalId::new(),
        root: canonical_root,
        endpoint: "http://127.0.0.1:8080".into(),
        hub: None,
        hub_launch_id: LocalId::new(),
        node: None,
        phase: Phase::Initializing,
        last_failure: None,
    };
    fs::write(root.join("local.json"), record.encode()?)?;
    assert!(matches!(
        LockedState::acquire(&node_dir, true),
        Err(Error::Invalid(msg)) if msg.contains("managed")
    ));
    let upper_node_dir = root.join("NODE");
    let upper_existed_before = upper_node_dir.exists();
    assert!(matches!(
        LockedState::acquire(&upper_node_dir, true),
        Err(Error::Invalid(msg)) if msg.contains("managed")
    ));
    if !upper_existed_before {
        assert!(!upper_node_dir.exists());
    }
    // Single-component relative path `NODE` from inside `root` (where
    // `Path::new("NODE").parent()` is `Some("")`) must also reject without
    // creating `NODE` even when only `local.json` exists (no `hub/managed`).
    let child = std::process::Command::new(std::env::current_exe()?)
        .current_dir(&root)
        .env(RELATIVE_ENV, "1")
        .args([
            "--exact",
            "storage::tests::standalone_acquire_allows_unrelated_sibling_local_json_and_blocks_managed_root",
        ])
        .output()?;
    assert!(
        child.status.success(),
        "relative NODE subprocess failed: stdout={} stderr={}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr),
    );
    assert!(
        String::from_utf8_lossy(&child.stdout).contains("1 passed"),
        "unexpected child output: {}",
        String::from_utf8_lossy(&child.stdout),
    );
    if !upper_existed_before {
        assert!(!upper_node_dir.exists());
    }
    let root_alias = base.0.join("LOCAL");
    if !super::lifecycle::same_directory(&root, &root_alias) {
        std::os::unix::fs::symlink(&root, &root_alias)?;
    }
    assert!(super::lifecycle::is_managed_node_dir(
        &root_alias.join("NODE")
    )?);

    // A damaged/unreadable `local.json` paired with a valid `hub/managed`
    // LocalId marker must also block standalone acquire, including alternate
    // ASCII case on casefold filesystems.
    fs::write(root.join("local.json"), b"corrupt")?;
    fs::create_dir_all(root.join("hub"))?;
    fs::write(
        root.join("hub").join("managed"),
        LocalId::new().to_string().as_bytes(),
    )?;
    assert!(matches!(
        LockedState::acquire(&node_dir, true),
        Err(Error::Invalid(msg)) if msg.contains("managed")
    ));
    assert!(matches!(
        LockedState::acquire(&upper_node_dir, true),
        Err(Error::Invalid(msg)) if msg.contains("managed")
    ));
    Ok(())
}

#[tokio::test]
async fn local_stop_checks_the_whole_ack_queue_in_store_order() -> TestResult {
    let db = Database::new()?;
    let store = Store::start(db.open()?).await?;
    assert!(!store.call(has_unacknowledged).await?);
    for running in [true, false] {
        let receipt = db.rejection();
        let write = receipt.clone();
        let queued = store.reserve().await?.send(move |conn| {
            if running {
                insert_running(
                    conn,
                    write.execution_id,
                    write.request_key,
                    now_ms(),
                    RUNTIME_MS,
                )?;
            } else {
                reject(conn, &write)?;
            }
            conn.execute(
                "UPDATE execution_receipts SET expires_at_ms=0 WHERE acked_by_hub=0",
                [],
            )?;
            assert_eq!(recovered_count(conn, now_ms())?, 0);
            Ok(())
        });
        assert!(store.call(has_unacknowledged).await?);
        queued.await??;
        // The probe must not collect even an expired pending receipt.
        let ack = store
            .reserve()
            .await?
            .send(move |conn| acknowledge(conn, &[receipt]));
        assert!(!store.call(has_unacknowledged).await?);
        ack.await??;
    }
    store
        .call(|conn| {
            conn.execute_batch("DROP TABLE execution_receipts")?;
            Ok(())
        })
        .await?;
    assert!(store.call(has_unacknowledged).await.is_err());
    store.close().await?;
    Ok(())
}

#[tokio::test]
async fn receipt_identity_and_recovery() -> TestResult {
    let db = Database::new()?;
    let conn = db.open()?;
    let id = ExecutionId::new();
    let key = db.key();
    let now = now_ms();
    assert_eq!(lookup(&conn, id, key, now)?, Lookup::Missing);
    let stale = RequestKey {
        origin_history_id: HistoryId::new(),
        ..key
    };
    assert!(insert_running(&conn, id, stale, now, RUNTIME_MS).is_err());
    insert_running(&conn, id, key, now, RUNTIME_MS)?;
    assert_eq!(lookup(&conn, id, key, now)?, Lookup::Known);
    for other in [
        stale,
        RequestKey {
            caller_principal_id: PrincipalId::new_agent(),
            ..key
        },
        RequestKey {
            request_id: RequestId::new(),
            ..key
        },
    ] {
        assert_eq!(lookup(&conn, id, other, now)?, Lookup::Collision);
    }
    assert_eq!(
        lookup(&conn, ExecutionId::new(), key, now)?,
        Lookup::Collision
    );

    let busy = db.rejection();
    reject(&conn, &busy)?;
    let expiry = busy.finished_at_ms + UNACKED_TTL_MS;
    assert_eq!(
        lookup(&conn, busy.execution_id, busy.request_key, now)?,
        Lookup::Pending(busy.clone(), expiry)
    );
    assert_eq!(lookup(&conn, id, busy.request_key, now)?, Lookup::Collision);
    assert_eq!(recovered_count(&conn, now)?, 1);
    let expired = db.rejection();
    insert_running(
        &conn,
        expired.execution_id,
        expired.request_key,
        now - RESERVED_TTL_MS,
        RUNTIME_MS,
    )?;
    drop(conn);

    let store = Store::start(db.open()?).await?;
    let (crashed, rejected) = store
        .call(move |conn| {
            assert_eq!(recovered_count(conn, now)?, 2);
            assert_eq!(
                lookup(conn, expired.execution_id, expired.request_key, now)?,
                Lookup::Missing
            );
            let (cursor, first) =
                recovered_after(conn, i64::MIN, now)?.ok_or(Error::Invalid("missing unknown"))?;
            let (end, second) =
                recovered_after(conn, cursor, now)?.ok_or(Error::Invalid("missing rejection"))?;
            assert!(recovered_after(conn, end, now)?.is_none());
            Ok((first, second))
        })
        .await?;
    store.close().await?;
    assert_eq!(crashed.execution_id, id);
    assert_eq!(crashed.request_key, key);
    assert_eq!(crashed.state, TerminalExecutionState::Unknown);
    assert_eq!(
        crashed.error_code.as_deref(),
        Some(error_codes::NODE_RESTARTED)
    );
    assert!(crashed.effect_may_have_occurred && crashed.truncated);
    assert_eq!(crashed.loss_reason, Some(OutputLossReason::NodeRestarted));
    assert!(crashed.stdout_b64.is_none() && crashed.stderr_b64.is_none());
    assert_eq!(rejected, busy);
    roundtrip(&crashed)?;
    roundtrip(&rejected)?;

    Store::start(db.open()?).await?.close().await?;
    let conn = db.open()?;
    assert_eq!(
        lookup(&conn, id, key, now)?,
        Lookup::Pending(crashed, now + RESERVED_TTL_MS)
    );
    assert_eq!(
        lookup(&conn, busy.execution_id, busy.request_key, expiry)?,
        Lookup::Known
    );
    assert_eq!(recovered_count(&conn, expiry)?, 1);
    assert_eq!(recovered_count(&conn, now + RESERVED_TTL_MS)?, 0);
    assert!(recovered_after(&conn, i64::MIN, now + RESERVED_TTL_MS)?.is_none());
    Ok(())
}

#[tokio::test]
async fn long_action_keeps_the_same_delivery_deadline_across_restarts() -> TestResult {
    let db = Database::new()?;
    let id = ExecutionId::new();
    let key = db.key();
    // The full-day action just exhausted its runtime and five-second cleanup.
    // A restart before ACK must still leave a complete delivery window.
    let now = now_ms();
    let started = now - 86_400_000 - 5_000;
    let expires = started + 86_400_000 + 30_000 + 86_400_000;
    let conn = db.open()?;
    assert_eq!(
        insert_running(&conn, id, key, started, 86_400_000)?,
        expires
    );
    drop(conn);

    let mut previous = None;
    for _ in 0..2 {
        let store = Store::start(db.open()?).await?;
        let receipt = store
            .call(move |conn| {
                let Lookup::Pending(receipt, deadline) = lookup(conn, id, key, expires - 1)? else {
                    return Err(Error::Invalid("unacknowledged receipt expired early"));
                };
                assert_eq!(deadline, expires);
                assert_eq!(receipt.state, TerminalExecutionState::Unknown);
                assert_eq!(receipt.loss_reason, Some(OutputLossReason::NodeRestarted));
                assert!(!receipt.stdout_truncated && !receipt.stderr_truncated);
                assert!(receipt.truncated && receipt.body_truncation_reason.is_none());
                assert_eq!(recovered_count(conn, expires - 1)?, 1);
                for instant in [expires, expires + 1] {
                    assert_eq!(recovered_count(conn, instant)?, 0);
                    assert_eq!(lookup(conn, id, key, instant)?, Lookup::Known);
                    assert!(recovered_after(conn, i64::MIN, instant)?.is_none());
                }
                Ok(receipt)
            })
            .await?;
        if let Some(first) = previous.as_ref() {
            assert_eq!(first, &receipt);
        }
        previous = Some(receipt);
        store.close().await?;
    }

    let mut conn = db.open()?;
    acknowledge(&mut conn, &[previous.ok_or("no receipt")?])?;
    assert_eq!(recovered_count(&conn, now_ms())?, 0);
    assert_eq!(lookup(&conn, id, key, now_ms())?, Lookup::Known);
    Ok(())
}

#[tokio::test]
async fn failed_recovery_is_a_start_error() -> TestResult {
    let db = Database::new()?;
    let conn = db.open()?;
    insert_running(&conn, ExecutionId::new(), db.key(), now_ms(), RUNTIME_MS)?;
    conn.pragma_update(None, "query_only", true)?;
    assert!(matches!(Store::start(conn).await, Err(Error::Sqlite(_))));
    Ok(())
}

#[test]
fn malformed_local_receipts_cannot_be_retried_on_another_connection() -> TestResult {
    let db = Database::new()?;
    let mut conn = db.open()?;
    let busy = db.rejection();
    reject(&conn, &busy)?;
    for update in [
        "UPDATE execution_receipts SET request_id='invalid'",
        "UPDATE execution_receipts SET request_id=replace(request_id,'-','')",
        "UPDATE execution_receipts SET request_id='01950000-0000-7000-8000-0000000000AB'",
        "UPDATE execution_receipts SET loss_reason='storage_pressure'",
        "UPDATE execution_receipts SET error_code='invalid code'",
        "UPDATE execution_receipts SET effect_may_have_occurred=1",
    ] {
        let tx = conn.transaction()?;
        assert_eq!(tx.execute(update, [])?, 1);
        assert!(matches!(
            recovered_after(&tx, i64::MIN, busy.finished_at_ms),
            Err(Error::Fatal(_))
        ));
        tx.rollback()?;
    }
    Ok(())
}

#[test]
fn request_ids_are_scoped_to_the_origin_and_caller() -> TestResult {
    let db = Database::new()?;
    let conn = db.open()?;
    let first = db.rejection();
    let mut second = db.rejection();
    second.request_key.request_id = first.request_key.request_id;
    reject(&conn, &first)?;
    let now = now_ms();
    assert_eq!(
        lookup(&conn, second.execution_id, second.request_key, now)?,
        Lookup::Missing
    );
    reject(&conn, &second)?;
    for (id, other_key) in [
        (first.execution_id, second.request_key),
        (second.execution_id, first.request_key),
    ] {
        assert_eq!(lookup(&conn, id, other_key, now)?, Lookup::Collision);
    }
    assert_eq!(recovered_count(&conn, now)?, 2);
    Ok(())
}

#[test]
fn aborted_launch_settles_only_its_reservation_without_extending_expiry() -> TestResult {
    let db = Database::new()?;
    let conn = db.open()?;
    let mut result = db.rejection();
    result.error_code = Some(error_codes::NODE_WS_BACKPRESSURE.to_owned());
    let started = result.finished_at_ms - 100;
    insert_running(
        &conn,
        result.execution_id,
        result.request_key,
        started,
        RUNTIME_MS,
    )?;
    let mut wrong = result.clone();
    wrong.request_key = db.key();
    assert!(reject_running(&conn, &wrong).is_err());
    reject_running(&conn, &result)?;
    assert!(reject_running(&conn, &result).is_err());
    assert_eq!(
        lookup(&conn, result.execution_id, result.request_key, now_ms())?,
        Lookup::Pending(result, started + RESERVED_TTL_MS)
    );
    Ok(())
}

#[test]
fn ack_requires_both_ids_rolls_back_the_batch_and_persists_only_metadata() -> TestResult {
    let db = Database::new()?;
    let mut conn = db.open()?;
    let now = now_ms();
    let mut first = db.rejection();
    first.state = TerminalExecutionState::TimedOut;
    first.exit_code = Some(42);
    first.error_code = Some(error_codes::DEADLINE_EXCEEDED.to_owned());
    first.effect_may_have_occurred = true;
    first.loss_reason = Some(OutputLossReason::RamCap);
    first.truncated = true;
    roundtrip(&first)?;
    insert_running(
        &conn,
        first.execution_id,
        first.request_key,
        now,
        RUNTIME_MS,
    )?;
    let mut second = db.rejection();
    second.error_code = Some(error_codes::NODE_PROCESS_SIGNALED.to_owned());
    second.effect_may_have_occurred = true;
    insert_running(
        &conn,
        second.execution_id,
        second.request_key,
        now - RESERVED_TTL_MS + 120_000,
        RUNTIME_MS,
    )?;
    let mut wrong = second.clone();
    wrong.request_key.request_id = RequestId::new();
    assert!(acknowledge(&mut conn, &[first.clone(), wrong]).is_err());
    let acked = |conn: &Connection| {
        conn.query_row(
            "SELECT count(*) FROM execution_receipts WHERE acked_by_hub=1",
            [],
            |row| row.get::<_, u32>(0),
        )
    };
    assert_eq!(acked(&conn)?, 0);
    assert_eq!(recovered_count(&conn, now)?, 0);

    // Non-persistent fields must never reach either the database or the WAL.
    let canary = "sensitive-output-canary";
    let encoded = STANDARD.encode(canary);
    second.error_message = Some(canary.to_owned());
    second.stderr_b64 = Some(encoded.clone());
    second.stdout_b64 = Some(encoded.clone());
    roundtrip(&second)?;
    acknowledge(&mut conn, &[first.clone(), second.clone()])?;
    assert_eq!(acked(&conn)?, 2);
    assert_eq!(recovered_count(&conn, now)?, 0);
    assert_eq!(
        lookup(&conn, first.execution_id, first.request_key, now)?,
        Lookup::Known
    );
    let persisted = |id: ExecutionId| -> TestResult<_> {
        let mut stmt = conn.prepare("SELECT * FROM execution_receipts WHERE execution_id=?1")?;
        let mut rows = stmt.query([id.to_string()])?;
        let row = rows.next()?.ok_or("missing receipt after ACK")?;
        Ok((read_receipt(row)?, row.get::<_, i64>("expires_at_ms")?))
    };
    let (saved, deadline) = persisted(first.execution_id)?;
    assert_eq!(saved, first);
    assert!((now + ACKED_TTL_MS..=now_ms() + ACKED_TTL_MS).contains(&deadline));
    assert_eq!(persisted(second.execution_id)?.1, now + 120_000);
    for file in ["node.sqlite3", "node.sqlite3-wal", "node.sqlite3-shm"] {
        let bytes = fs::read(db.state.path().join(file))?;
        for value in [canary, &encoded] {
            assert!(!bytes.windows(value.len()).any(|s| s == value.as_bytes()));
        }
    }
    Ok(())
}

#[test]
fn only_runtime_completed_ids_may_leave_running_on_ttl_expiry() -> TestResult {
    let db = Database::new()?;
    let mut conn = db.open()?;
    let active = db.rejection();
    let completed = db.rejection();
    let now = now_ms();
    for receipt in [&active, &completed] {
        insert_running(
            &conn,
            receipt.execution_id,
            receipt.request_key,
            now - RESERVED_TTL_MS,
            RUNTIME_MS,
        )?;
    }
    collect(&mut conn, &[])?;
    assert_eq!(
        lookup(&conn, completed.execution_id, completed.request_key, now)?,
        Lookup::Known
    );
    expire_completed(&mut conn, &[completed.execution_id], now)?;
    assert_eq!(
        lookup(&conn, completed.execution_id, completed.request_key, now)?,
        Lookup::Missing
    );
    assert_eq!(
        lookup(&conn, active.execution_id, active.request_key, now)?,
        Lookup::Known
    );
    Ok(())
}

fn fill_to_pressure(db: &Database, conn: &mut Connection, percent: u64) -> TestResult {
    let now = now_ms();
    let tx = conn.transaction()?;
    while !pressure(&tx, percent)? {
        let [id, history, caller, request] = receipt_ids(ExecutionId::new(), db.key());
        tx.execute(
            "INSERT INTO execution_receipts(
                execution_id,origin_history_id,caller_principal_id,request_id,
                state,started_at_ms,finished_at_ms,effect_may_have_occurred,expires_at_ms)
             VALUES (?1,?2,?3,?4,'unknown',1,2,1,?5)",
            params![id, history, caller, request, now + UNACKED_TTL_MS],
        )?;
    }
    tx.commit()?;
    Ok(())
}

#[test]
fn admission_reclaims_acknowledged_receipts_only_at_soft_pressure() -> TestResult {
    let db = Database::new()?;
    let mut conn = db.open()?;
    let ack = db.rejection();
    reject(&conn, &ack)?;
    acknowledge(&mut conn, std::slice::from_ref(&ack))?;
    let mut expired = db.rejection();
    expired.finished_at_ms -= UNACKED_TTL_MS;
    reject(&conn, &expired)?;
    let lookup_receipt = |conn: &Connection, receipt: &ExecuteResPayload| {
        lookup(conn, receipt.execution_id, receipt.request_key, now_ms())
    };

    assert!(!pressure(&conn, 75)?);
    assert!(has_receipt_capacity(&mut conn, &[])?);
    assert_eq!(lookup_receipt(&conn, &ack)?, Lookup::Known);
    assert_eq!(lookup_receipt(&conn, &expired)?, Lookup::Known);
    collect(&mut conn, &[])?;
    assert_eq!(lookup_receipt(&conn, &expired)?, Lookup::Missing);
    assert_eq!(lookup_receipt(&conn, &ack)?, Lookup::Known);

    // Populate directly so post-commit maintenance cannot mask admission GC.
    fill_to_pressure(&db, &mut conn, 75)?;
    assert!(pressure(&conn, 75)? && !pressure(&conn, 85)?);
    let pending = recovered_count(&conn, now_ms())?;
    assert!(has_receipt_capacity(&mut conn, &[])?);
    assert_eq!(lookup_receipt(&conn, &ack)?, Lookup::Missing);
    assert_eq!(recovered_count(&conn, now_ms())?, pending);
    let next = db.rejection();
    insert_running(
        &conn,
        next.execution_id,
        next.request_key,
        now_ms(),
        RUNTIME_MS,
    )?;
    assert_eq!(lookup_receipt(&conn, &next)?, Lookup::Known);
    Ok(())
}

#[test]
fn collect_and_capacity_preserve_protected_expired_terminals() -> TestResult {
    let db = Database::new()?;
    let mut conn = db.open()?;
    let mut protected = db.rejection();
    protected.finished_at_ms -= UNACKED_TTL_MS + 1_000;
    reject(&conn, &protected)?;
    let mut unprotected = Vec::new();
    for _ in 0..8 {
        let mut row = db.rejection();
        row.finished_at_ms -= UNACKED_TTL_MS + 1_000;
        reject(&conn, &row)?;
        unprotected.push(row);
    }

    collect(&mut conn, &[protected.execution_id])?;
    for row in &unprotected {
        assert_eq!(
            lookup(&conn, row.execution_id, row.request_key, now_ms())?,
            Lookup::Missing
        );
    }

    // Exercise has_receipt_capacity at >= 75% fill with a non-empty protected set.
    let mut extra_expired = db.rejection();
    extra_expired.finished_at_ms -= UNACKED_TTL_MS + 1_000;
    reject(&conn, &extra_expired)?;
    fill_to_pressure(&db, &mut conn, 75)?;
    assert!(pressure(&conn, 75)? && !pressure(&conn, 85)?);
    assert!(has_receipt_capacity(&mut conn, &[protected.execution_id])?);
    assert_eq!(
        lookup(
            &conn,
            extra_expired.execution_id,
            extra_expired.request_key,
            now_ms()
        )?,
        Lookup::Missing
    );

    // Protected row remains on disk under >=75% pressure so the ACK batch
    // commits cleanly (and post-commit maintenance reclaims it once acknowledged).
    assert!(matches!(
        lookup(
            &conn,
            protected.execution_id,
            protected.request_key,
            protected.finished_at_ms
        )?,
        Lookup::Pending(..)
    ));
    acknowledge(&mut conn, std::slice::from_ref(&protected))?;
    assert_eq!(
        lookup(
            &conn,
            protected.execution_id,
            protected.request_key,
            protected.finished_at_ms
        )?,
        Lookup::Missing
    );
    Ok(())
}

#[test]
fn reserve_protects_ack_writes_and_pressure_cleanup_preserves_the_roster() -> TestResult {
    let db = Database::new()?;
    let mut conn = db.open()?;
    let active = db.rejection();
    let ack = db.rejection();
    let expiring = db.rejection();
    let now = now_ms();
    assert!(has_receipt_capacity(&mut conn, &[])?);
    insert_running(
        &conn,
        active.execution_id,
        active.request_key,
        0,
        RUNTIME_MS,
    )?;
    reject(&conn, &ack)?;
    reject(&conn, &expiring)?;
    fill_to_pressure(&db, &mut conn, 85)?;
    assert!(!has_receipt_capacity(&mut conn, &[])?);
    assert_eq!(
        lookup(&conn, active.execution_id, active.request_key, now)?,
        Lookup::Known
    );
    assert!(matches!(
        lookup(&conn, ack.execution_id, ack.request_key, now)?,
        Lookup::Pending(..)
    ));

    // The snapshot includes one row for which the TTL elapses before the ACK.
    conn.execute(
        "UPDATE execution_receipts SET expires_at_ms=?1 WHERE execution_id=?2",
        params![now, expiring.execution_id.to_string()],
    )?;
    let snapshot = now - 1;
    let count = recovered_count(&conn, snapshot)?;
    acknowledge(&mut conn, std::slice::from_ref(&ack))?;
    assert_eq!(recovered_count(&conn, snapshot)?, count - 1);
    assert_eq!(
        lookup(&conn, ack.execution_id, ack.request_key, snapshot)?,
        Lookup::Missing
    );
    assert!(matches!(
        lookup(&conn, expiring.execution_id, expiring.request_key, snapshot)?,
        Lookup::Pending(..)
    ));
    conn.execute(
        "UPDATE execution_receipts SET acked_by_hub=1 WHERE state='unknown'",
        [],
    )?;
    assert!(has_receipt_capacity(&mut conn, &[])?);
    assert!(!pressure(&conn, 75)?);
    assert_eq!(
        lookup(&conn, active.execution_id, active.request_key, now)?,
        Lookup::Known
    );
    assert_eq!(
        lookup(&conn, expiring.execution_id, expiring.request_key, now)?,
        Lookup::Missing
    );
    Ok(())
}

#[test]
fn lookup_replay_and_ack_cleanup_use_index_searches() -> TestResult {
    let db = Database::new()?;
    let conn = db.open()?;
    for (sql, expected) in [
        (
            LOOKUP_RECEIPT,
            "origin_history_id=? AND caller_principal_id=? AND request_id=?",
        ),
        (NEXT_RECEIPT, "idx_receipts_unacked"),
        (PURGE_ACKNOWLEDGED, "idx_receipts_expires"),
    ] {
        let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
        let parameters = rusqlite::params_from_iter(1..=stmt.parameter_count());
        let plan = stmt
            .query_map(parameters, |row| row.get::<_, String>(3))?
            .collect::<rusqlite::Result<Vec<_>>>()?
            .join(" | ");
        assert!(plan.contains(expected), "{plan}");
        assert!(
            !plan.contains("SCAN execution_receipts") && !plan.contains("TEMP B-TREE"),
            "{plan}"
        );
    }
    Ok(())
}
