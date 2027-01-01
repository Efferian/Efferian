use efferian_protocol::{
    AccountId, EditionId, ExecutionId, ExecutionSummary, GrantId, PrincipalId, ProfileId,
    RequestId, ResultLossReason, TokenId, ToolId, UpstreamId,
};

use super::super::tests::{Fixture, TestResult, seed_token};
use super::*;
use crate::storage::{
    CatalogWrite, DAY_MS, OpenMode, PrincipalLiveness, ShutdownReport, StorageConfig, WriteError,
    principal_liveness,
};

fn seed_execution(
    conn: &Connection,
    fixture: &Fixture,
    caller: PrincipalId,
    state: &str,
    result_expiry: i64,
    metadata_expiry: i64,
    bytes: usize,
) -> rusqlite::Result<ExecutionId> {
    let execution_id = ExecutionId::new();
    let summary = ExecutionSummary {
        effect_may_have_occurred: (!matches!(state, "accepted" | "running")).then_some(true),
        ..ExecutionSummary::default()
    };
    conn.execute(
        "INSERT INTO executions(execution_id, invoke_kind, origin_history_id, request_id, request_digest,
            caller_principal_id, caller_token_id, tool_id, tool_version, public_name, executor_kind, node_id,
            node_session_epoch, state, deadline_at_ms, created_at_ms, finished_at_ms, result_expires_at_ms,
            expires_at_ms, sealed_result_blob, result_bytes, result_status, summary_json)
         VALUES (?1, 'tool_test', ?2, ?3, 'digest', ?4, ?5, ?6, 1, 'tool', 'node', ?7, 1, ?8,
            0, 0, CASE WHEN ?8 NOT IN ('accepted','running') THEN 0 END, ?9, ?10,
            CASE WHEN ?11 > 0 THEN zeroblob(?11) END, ?11,
            CASE WHEN ?11 = 0 THEN 'none' ELSE 'available' END, ?12)",
        params![execution_id.to_string(), fixture.history_id.to_string(), RequestId::new().to_string(),
            caller.to_string(), fixture.token.to_string(), fixture.tool.to_string(),
            fixture.node.to_string(), state, result_expiry, metadata_expiry, bytes,
            serde_json::to_string(&summary).map_err(super::super::events::json_write_error)?],
    )?;
    Ok(execution_id)
}

/// Set the baseline independently of how many pages the schema and fixtures need.
fn fill_pages(conn: &Connection, fixture: &Fixture, target: u32) -> rusqlite::Result<()> {
    let pages = Pages::read(conn)?;
    let bytes = (target - (pages.count - pages.free)) * PAGE_SIZE;
    conn.execute(
        "INSERT INTO accounts(account_id, slug, owner_principal_id, visibility, kind, sealed_secret_blob,
                               created_at_ms, updated_at_ms)
         VALUES (?1, 'pressure', ?2, 'private', 'secret_kv', zeroblob(?3), 0, 0)",
        params![AccountId::new().to_string(), fixture.principal.to_string(), bytes],
    )?;
    Ok(())
}

#[tokio::test]
async fn catalog_pressure_includes_indexes_rechecks_pages_and_wakes_expiry() -> TestResult {
    let f = Fixture::create(StorageConfig {
        max_page_count: 300,
        ..StorageConfig::default()
    })?;
    let db = f.open(OpenMode::Serve)?;
    let conn = &db.conn;
    fill_pages(conn, &f, 190)?;
    let expired = seed_execution(conn, &f, f.principal, "failed", 0, 100, 8)?;
    let fresh = seed_execution(conn, &f, f.principal, "failed", 100, 200, 8)?;
    let p = Pages::read(conn)?;
    let used = p.count - p.free;
    // Account data fits below 75%, its table and four indexes reach 75%.
    let bytes = ((225 - used - 5) * (PAGE_SIZE - 4)) as usize;
    let (handle, runtime) = db.start_runtime()?;
    let (entered, observed) = tokio::sync::oneshot::channel();
    let projected = handle
        .execute_work(bytes, move |tx| {
            tx.write_catalog(
                CatalogWrite::Account {
                    sealed_bytes: bytes,
                    previous_bytes: None,
                },
                |_| {
                    let _ = entered.send(());
                    Ok(())
                },
            )?;
            Ok::<_, WriteTxError<std::convert::Infallible>>(())
        })
        .await;
    assert!(matches!(
        projected,
        Err(WriteError::Storage(StorageError::StoragePressure))
    ));
    assert!(observed.await.is_err());
    handle.work_barrier().await?;
    handle
        .read_snapshot(move |conn| {
            for (id, status) in [(expired, "expired"), (fresh, "available")] {
                assert_eq!(
                    conn.query_row(
                        "SELECT result_status FROM executions WHERE execution_id = ?1",
                        [id.to_string()],
                        |row| row.get::<_, String>(0),
                    )?,
                    status
                );
            }
            Ok::<_, StorageError>(())
        })
        .await?;

    // Inject unforecast page allocations in the same savepoint, including
    // the journal head, staged event and access revision.
    let mut events = handle.subscribe_events()?;
    let author = efferian_protocol::ActorId::Principal(f.principal);
    let node = f.node;
    let (entered, observed) = tokio::sync::oneshot::channel();
    let denied = handle
        .execute_work(bytes, move |tx| {
            tx.write_catalog(
                CatalogWrite::Revision {
                    definition_bytes: 2,
                    new_tool: true,
                },
                |tx| {
                    tx.conn().execute(
                        "INSERT INTO accounts(account_id, slug, owner_principal_id, visibility, kind,
                                              sealed_secret_blob, created_at_ms, updated_at_ms)
                         SELECT 'extra', 'extra', owner_principal_id, 'shared', 'secret_kv',
                                zeroblob(?1), 0, 0 FROM accounts WHERE slug = 'pressure'",
                        [45 * PAGE_SIZE],
                    )?;
                    tx.bump_access_revision()?;
                    tx.append_event(author, efferian_protocol::Event::NodeConnected(node))?;
                    let _ = entered.send(());
                    Ok(())
                },
            )?;
            Ok::<_, WriteTxError<std::convert::Infallible>>(())
        })
        .await;
    assert!(matches!(
        denied,
        Err(WriteError::Storage(StorageError::StoragePressure))
    ));
    observed.await?;
    let status = handle.status_snapshot().await?;
    assert_eq!(status.page_count - status.freelist_count, used);
    assert_eq!(status.storage_pressure, StoragePressure::Normal);
    assert_eq!(status.access_revision, 0);
    assert_eq!(status.events_head_seq, 0);
    assert!(matches!(
        events.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));
    handle
        .execute_work(0, |tx| {
            assert_eq!(tx.catalog, CatalogUsage::read(tx.conn())?);
            Ok::<_, WriteTxError<std::convert::Infallible>>(())
        })
        .await?;
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn replay_outlives_the_result_and_the_full_node_receipt_window() -> TestResult {
    let config = StorageConfig {
        result_ttl_ms: 1,
        execution_ttl_ms: 2,
        ..StorageConfig::default()
    };
    let key = RequestId::new();
    let now = key.timestamp_ms();
    let deadline = now + DAY_MS + 30_000;
    let expires = deadline + DAY_MS + DEFAULT_REQUEST_ID_MAX_FUTURE_SKEW_MS;
    let earliest = now - DEFAULT_REQUEST_ID_MAX_FUTURE_SKEW_MS;
    assert_eq!(
        config.execution_expiry(earliest, earliest, key),
        now + DEFAULT_REQUEST_ID_MAX_AGE_MS + 1
    );
    assert_eq!(config.execution_expiry(now, i64::MAX, key), i64::MAX);
    assert_eq!(
        StorageConfig::default().execution_expiry(now, deadline, key),
        now + 30 * DAY_MS
    );

    let f = Fixture::create(config)?;
    f.set_wall_ms(now);
    let (handle, runtime) = f.start()?;
    let mut request = f.request(key);
    request.deadline_at_ms = deadline;
    let id = handle.invoke(request).await?.execution_id;
    handle
        .apply_receipt(f.receipt(id, key, efferian_protocol::TerminalExecutionState::Failed))
        .await?;
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));

    let db = f.open(OpenMode::Offline)?;
    let conn = &db.conn;
    assert_eq!(gc_transaction(conn, |tx| expire_results(tx, now))?, 0);
    assert_eq!(gc_transaction(conn, |tx| expire_results(tx, now + 1))?, 1);
    assert_eq!(
        gc_transaction(conn, |tx| expire_executions(tx, expires - 1))?,
        0
    );
    assert_eq!(
        conn.query_row(
            "SELECT expires_at_ms FROM executions WHERE execution_id = ?1
             AND request_id = ?2 AND result_status = 'expired' AND sealed_result_blob IS NULL",
            params![id.to_string(), key.to_string()],
            |row| row.get::<_, i64>(0),
        )?,
        expires
    );
    assert_eq!(
        gc_transaction(conn, |tx| expire_executions(tx, expires))?,
        1
    );
    assert_eq!(
        gc_transaction(conn, |tx| expire_executions(tx, expires + 1))?,
        0
    );
    Ok(())
}

#[test]
fn ttl_work_is_row_and_byte_bounded_and_vacuum_drains_multiple_pages() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let db = f.open(OpenMode::Offline)?;
    let conn = &db.conn;
    for _ in 0..33 {
        seed_execution(conn, &f, f.principal, "succeeded", 1, 9, 1)?;
    }
    assert_eq!(gc_transaction(conn, |tx| expire_results(tx, 1))?, 32);
    assert_eq!(gc_transaction(conn, |tx| expire_results(tx, 1))?, 1);

    let first = seed_execution(conn, &f, f.principal, "succeeded", 2, 9, 2_500_000)?;
    let second = seed_execution(conn, &f, f.principal, "succeeded", 2, 9, 2_500_000)?;
    seed_execution(conn, &f, f.principal, "succeeded", 3, 9, MAX_WORK_BYTES)?;
    seed_execution(conn, &f, f.principal, "succeeded", 4, 9, MAX_WORK_BYTES + 1)?;
    for cutoff in [2, 2, 3, 4] {
        assert_eq!(gc_transaction(conn, |tx| expire_results(tx, cutoff))?, 1);
        if cutoff == 2 && conn.query_row("SELECT count(*) FROM executions WHERE sealed_result_blob IS NOT NULL AND result_expires_at_ms = 2",
            [], |row| row.get::<_, i64>(0))? == 1
        {
            let remaining: String = conn.query_row(
                "SELECT execution_id FROM executions WHERE sealed_result_blob IS NOT NULL AND result_expires_at_ms = 2",
                [], |row| row.get(0),
            )?;
            assert_eq!(remaining, first.max(second).to_string());
        }
    }
    let active = seed_execution(conn, &f, f.principal, "running", 100, 5, 0)?;
    let active2 = seed_execution(conn, &f, f.principal, "accepted", 100, 5, 0)?;
    for _ in 0..2 {
        seed_execution(conn, &f, f.principal, "failed", 100, 5, 2_500_000)?;
    }
    assert_eq!(gc_transaction(conn, |tx| expire_executions(tx, 5))?, 1);
    assert_eq!(gc_transaction(conn, |tx| expire_executions(tx, 5))?, 1);
    assert_eq!(gc_transaction(conn, |tx| expire_executions(tx, 5))?, 0);
    for active in [active, active2] {
        assert!(
            conn.query_row(
                "SELECT 1 FROM executions WHERE execution_id = ?1",
                [active.to_string()],
                |row| row.get::<_, i64>(0)
            )
            .is_ok()
        );
    }
    let before = Pages::read(conn)?;
    assert!(before.free >= 10);
    incremental_vacuum(conn)?;
    let after = Pages::read(conn)?;
    assert!(before.count - after.count > 1);
    assert!((2..=64).contains(&(before.free - after.free)));
    Ok(())
}

#[test]
fn pressure_classifies_each_result_against_real_time_and_preserves_outcomes() -> TestResult {
    for (pages, grace_ms, level) in [
        (240, 10, StoragePressure::Soft),
        (240, 0, StoragePressure::Soft),
        (265, 60_000, StoragePressure::Hard),
    ] {
        let f = Fixture::create(StorageConfig {
            max_page_count: 300,
            soft_pressure_grace_ms: grace_ms,
            ..StorageConfig::default()
        })?;
        f.set_wall_ms(100);
        let db = f.open(OpenMode::Offline)?;
        let conn = &db.conn;
        fill_pages(conn, &f, pages)?;
        let expired = seed_execution(conn, &f, f.principal, "failed", 100, 200, 8)?;
        let lost = seed_execution(conn, &f, f.principal, "failed", 101, 200, 8)?;
        conn.execute(
            "UPDATE executions SET summary_json = json_set(summary_json, '$.exit_code', 42, '$.error_code', 'test_failure')",
            [],
        )?;
        let mut maintenance = Maintenance::new(
            &db,
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicU64::new(0)),
        )?;
        assert_eq!(maintenance.level(), level);
        let before = conn.total_changes();
        maintenance.run_lane(&db, GcLane::Soft)?;
        assert_eq!(conn.total_changes() - before, 2);
        for (execution, status, reason) in [
            (expired, "expired", None),
            (lost, "lost", Some(ResultLossReason::StoragePressure)),
        ] {
            let raw: String = conn.query_row(
                "SELECT summary_json FROM executions
                 WHERE execution_id = ?1 AND state = 'failed' AND revision = 2 AND result_status = ?2
                   AND sealed_result_blob IS NULL AND result_bytes = 0 AND finished_at_ms = 0",
                params![execution.to_string(), status],
                |r| r.get(0),
            )?;
            let summary: ExecutionSummary = serde_json::from_str(&raw)?;
            assert_eq!(summary.effect_may_have_occurred, Some(true));
            assert_eq!(summary.exit_code, Some(42));
            assert_eq!(summary.error_code.as_deref(), Some("test_failure"));
            assert_eq!(summary.loss_reason, reason);
            assert_eq!(summary.truncated, status == "lost");
            assert!(!summary.stdout_truncated && !summary.stderr_truncated);
        }
        assert_eq!(gc_transaction(conn, |tx| expire_results(tx, 200))?, 0);
    }
    Ok(())
}

#[test]
fn gc_revision_overflow_leaves_the_entire_batch_unchanged() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let db = f.open(OpenMode::Offline)?;
    let conn = &db.conn;
    seed_execution(conn, &f, f.principal, "succeeded", 100, 200, 8)?;
    let last = seed_execution(conn, &f, f.principal, "succeeded", 101, 200, 8)?;
    conn.execute(
        "UPDATE executions SET revision = ?1 WHERE execution_id = ?2",
        params![i64::MAX, last.to_string()],
    )?;
    assert!(gc_transaction(conn, |tx| expire_results(tx, 101)).is_err());
    assert!(gc_transaction(conn, |tx| expire_results_with_grace(tx, 100, i64::MAX)).is_err());
    let unchanged: i64 = conn.query_row(
        "SELECT count(*) FROM executions WHERE typeof(revision) = 'integer'
         AND revision = CASE WHEN execution_id = ?1 THEN ?2 ELSE 1 END
         AND result_status = 'available' AND result_bytes = 8 AND sealed_result_blob IS NOT NULL",
        params![last.to_string(), i64::MAX],
        |r| r.get(0),
    )?;
    assert_eq!(unchanged, 2);

    let agent = PrincipalId::new_agent().to_string();
    conn.execute(
        "INSERT INTO principals(principal_id, kind, name, managed_by_principal_id, disabled_at_ms, created_at_ms, updated_at_ms)
         VALUES (?1, 'agent', 'cleanup', ?2, -1, 0, 0)",
        params![agent, f.principal.to_string()],
    )?;
    conn.execute("UPDATE hub_meta SET access_revision = ?1", [i64::MAX])?;
    assert!(gc_transaction(conn, |tx| claim_agent(tx, 1, 0)).is_err());
    assert!(purging_principal(conn)?.is_none());
    let (name, revision): (String, i64) = conn.query_row(
        "SELECT p.name, h.access_revision FROM principals p JOIN hub_meta h ON h.id = 1
         WHERE p.principal_id = ?1",
        [agent],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    assert_eq!(name, "cleanup");
    assert_eq!(revision, i64::MAX);
    Ok(())
}

#[test]
fn event_pruning_is_contiguous_bounded_and_atomic() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let db = f.open(OpenMode::Offline)?;
    let conn = &db.conn;
    for seq in 1..=39 {
        conn.execute(
            "INSERT INTO events(seq, event_id, kind, aggregate_type, aggregate_id, actor_id, created_at_ms, expires_at_ms, history_id)
             VALUES (?1, ?1, 'auth.revoked', 'principal', ?1, ?1, 0, ?2, ?3)",
            params![seq, if seq == 2 { 11 } else { 10 }, f.history_id.to_string()],
        )?;
    }
    conn.execute("UPDATE hub_meta SET events_head_seq = 39", [])?;
    let failed = gc_transaction(conn, |tx| {
        assert_eq!(prune_events(tx, 10, 0)?, 1);
        Err::<(), _>(rusqlite::Error::InvalidQuery)
    });
    assert!(failed.is_err());
    let watermark = || {
        conn.query_row(
            "SELECT events_pruned_through_seq FROM hub_meta",
            [],
            |row| row.get::<_, i64>(0),
        )
    };
    assert_eq!(watermark()?, 0);
    assert_eq!(gc_transaction(conn, |tx| prune_events(tx, 10, 0))?, 1);
    assert_eq!(watermark()?, 1);
    assert_eq!(gc_transaction(conn, |tx| prune_events(tx, 10, 0))?, 0);
    let before = conn.total_changes();
    assert_eq!(gc_transaction(conn, |tx| prune_events(tx, 10, 37))?, 31);
    assert_eq!(conn.total_changes() - before, 32);
    assert_eq!(watermark()?, 32);
    assert_eq!(gc_transaction(conn, |tx| prune_events(tx, 10, 0))?, 7);
    assert_eq!(watermark()?, 39);
    assert_eq!(
        conn.query_row("SELECT events_head_seq FROM hub_meta", [], |row| row
            .get::<_, i64>(0))?,
        39
    );
    Ok(())
}

#[test]
fn soft_pressure_uses_result_order_hysteresis_and_preserves_events() -> TestResult {
    let f = Fixture::create(StorageConfig {
        max_page_count: 5_600,
        soft_pressure_grace_ms: 0,
        ..StorageConfig::default()
    })?;
    let db = f.open(OpenMode::Offline)?;
    let conn = &db.conn;
    fill_pages(conn, &f, 3_360)?;
    // Each blob exceeds MAX_WORK_BYTES / 2 so one soft pass evicts only the
    // oldest result, proving both ordering and 75%->65% hysteresis.
    let old = seed_execution(conn, &f, f.principal, "succeeded", 100, 200, 2_500_000)?;
    let recent = seed_execution(conn, &f, f.principal, "succeeded", 200, 300, 2_500_000)?;
    conn.execute(
        "INSERT INTO events(event_id, kind, aggregate_type, aggregate_id, actor_id, created_at_ms, expires_at_ms, history_id)
         VALUES ('one', 'auth.revoked', 'principal', 'a', 'a', 0, 0, ?1)",
        [f.history_id.to_string()],
    )?;
    let mut maintenance = Maintenance::new(
        &db,
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicU64::new(0)),
    )?;
    assert!(matches!(maintenance.soft, SoftState::Active { .. }));
    assert!(
        (75..85).contains(&maintenance.used_percent),
        "{}",
        maintenance.used_percent
    );
    let has_blob = |id: ExecutionId| {
        conn.query_row(
            "SELECT sealed_result_blob IS NOT NULL FROM executions WHERE execution_id = ?1",
            [id.to_string()],
            |row| row.get::<_, bool>(0),
        )
    };
    maintenance.run_lane(&db, GcLane::Soft)?;
    assert!(!has_blob(old)?);
    assert!(has_blob(recent)?);
    assert!(
        (65..75).contains(&maintenance.used_percent),
        "{}",
        maintenance.used_percent
    );
    assert!(matches!(maintenance.soft, SoftState::Active { .. }));

    maintenance.run_lane(&db, GcLane::Soft)?;
    assert!(!has_blob(recent)?);
    assert!(
        maintenance.used_percent < 65,
        "{}",
        maintenance.used_percent
    );
    assert_eq!(maintenance.soft, SoftState::Idle);
    assert_eq!(
        conn.query_row("SELECT count(*) FROM events", [], |row| row
            .get::<_, i64>(0))?,
        1
    );
    Ok(())
}

#[tokio::test]
async fn agent_purge_checks_all_restrict_edges_and_resumes_after_reopen() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let db = f.open(OpenMode::Offline)?;
    let conn = &db.conn;
    let admin = f.principal.to_string();
    let steps = conn
        .prepare(&format!("EXPLAIN QUERY PLAN {CLAIM_AGENT}"))?
        .query_map([0], |row| row.get::<_, String>(3))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let joined = steps.join(" | ");
    assert!(
        joined.contains("idx_principals_disabled_agents"),
        "{joined}"
    );
    assert!(!joined.contains("TEMP B-TREE"), "{joined}");
    assert!(!joined.contains("COMPOUND"), "{joined}");
    for idx in [
        "idx_accounts_owner",
        "idx_auth_tokens_created_by",
        "idx_grants_created_by",
        "idx_node_enrollments_created_by",
        "idx_node_enrollments_managed_by",
        "idx_nodes_managed_by",
        "idx_principals_owner",
        "idx_principals_managed_by",
        "idx_profile_editions_published_by",
        "idx_tools_created_by",
        "idx_executions_caller_created",
        "idx_executions_owner_created",
    ] {
        assert!(joined.contains(idx), "missing {idx} in {joined}");
    }

    let agents: [PrincipalId; 13] = std::array::from_fn(|_| PrincipalId::new_agent());
    let [
        account,
        token,
        grant,
        enrollment_creator,
        enrollment_manager,
        node_manager,
        owner,
        manager,
        publisher,
        tool_creator,
        caller,
        owner_at_accept,
        eligible,
    ] = agents.map(|id| id.to_string());
    for id in &agents {
        let id = id.to_string();
        conn.execute(
            "INSERT INTO principals(principal_id, kind, name, managed_by_principal_id, disabled_at_ms, created_at_ms, updated_at_ms)
             VALUES (?1, 'agent', ?1, ?2, -1, 0, 0)",
            params![id, admin],
        )?;
    }
    conn.execute(
        "INSERT INTO accounts(account_id, slug, owner_principal_id, visibility, kind, sealed_secret_blob, created_at_ms, updated_at_ms)
         VALUES ('shared', 'shared', ?1, 'shared', 'secret_kv', X'01', 0, 0)",
        [&account],
    )?;
    seed_token(
        conn,
        TokenId::new_user_or_agent(),
        f.principal,
        PrincipalId::parse(&token)?,
    )?;
    conn.execute(
        "INSERT INTO grants(grant_id, principal_id, capability, created_by, created_at_ms)
         VALUES ('global', ?1, 'admin', ?2, 0)",
        params![admin, grant],
    )?;
    conn.execute(
        "INSERT INTO node_enrollments(enrollment_id, verifier_hmac, target_node_name, managed_by_principal_id,
                                      created_by, expires_at_ms, created_at_ms, history_id)
         VALUES ('enrollment', 'hmac', 'node', ?1, ?2, 300, 0, ?3)",
        params![enrollment_manager, enrollment_creator, f.history_id.to_string()],
    )?;
    conn.execute(
        "UPDATE nodes SET managed_by_principal_id = ?1",
        [&node_manager],
    )?;
    conn.execute(
        "INSERT INTO principals(principal_id, kind, name, owner_principal_id, managed_by_principal_id, created_at_ms, updated_at_ms)
         VALUES (?1, 'agent', 'dependent', ?2, ?3, 0, 0)",
        params![PrincipalId::new_agent().to_string(), owner, manager],
    )?;
    let profile = ProfileId::new().to_string();
    let edition = EditionId::new().to_string();
    conn.execute(
        "INSERT INTO profiles(profile_id, slug, last_edition_id, last_version, disabled_at_ms, created_at_ms, updated_at_ms)
         VALUES (?1, 'archived', ?2, 1, 0, 0, 0)",
        params![profile, edition],
    )?;
    conn.execute(
        "INSERT INTO profile_editions(profile_id, edition_id, history_id, version, discovery_mode,
                                      bindings_json, dependencies_json, published_by, published_at_ms)
         VALUES (?1, ?2, ?3, 1, 'full', '[]', '{}', ?4, 0)",
        params![profile, edition, f.history_id.to_string(), publisher],
    )?;
    conn.execute(
        "INSERT INTO tools(tool_id, slug, kind, created_by, last_version, created_at_ms, updated_at_ms)
         VALUES (?1, 'archived-tool', 'http', ?2, 1, 0, 0)",
        params![ToolId::new().to_string(), tool_creator],
    )?;
    let execution = seed_execution(
        conn,
        &f,
        PrincipalId::parse(&caller)?,
        "running",
        100,
        100,
        0,
    )?;
    conn.execute(
        "UPDATE executions SET owner_at_accept = ?1 WHERE execution_id = ?2",
        params![owner_at_accept, execution.to_string()],
    )?;

    let renamed = PrincipalId::parse(&eligible)?;
    for _ in 0..41 {
        seed_token(conn, TokenId::new_user_or_agent(), renamed, renamed)?;
    }
    conn.execute(
        "UPDATE principals SET disabled_at_ms = NULL WHERE principal_id = ?1",
        [&eligible],
    )?;
    assert!(!gc_transaction(conn, |tx| claim_agent(tx, 10, 0))?);
    conn.execute(
        "UPDATE principals SET disabled_at_ms = -1 WHERE principal_id = ?1",
        [&eligible],
    )?;
    let before = conn.total_changes();
    assert!(gc_transaction(conn, |tx| claim_agent(tx, 10, 0))?);
    assert_eq!(conn.total_changes() - before, 3);
    assert_eq!(purging_principal(conn)?.as_deref(), Some(eligible.as_str()));
    assert_eq!(
        principal_liveness(conn, renamed)?,
        PrincipalLiveness::Missing
    );
    conn.execute(
        "INSERT INTO principals(principal_id, kind, name, created_at_ms, updated_at_ms)
         VALUES (?1, 'member', ?2, 0, 0)",
        params![PrincipalId::new_user().to_string(), eligible],
    )?;
    let before = conn.total_changes();
    let mut catalog = CatalogUsage::read(conn)?;
    assert!(gc_transaction(conn, |tx| purge_agent_children(
        tx,
        20,
        &mut catalog
    ))?);
    assert_eq!(conn.total_changes() - before, 32);
    drop(db);

    let (handle, runtime) = f.start()?;
    let count = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let name = eligible.clone();
            let count = handle
                .read_snapshot(move |conn| {
                    let purging = purging_principal(conn)?;
                    let n = conn.query_row(
                        "SELECT count(*) FROM principals WHERE name = '~purging:' || ?1",
                        [name],
                        |r| r.get::<_, i64>(0),
                    )?;
                    Ok::<_, StorageError>((purging, n))
                })
                .await?;
            if count.0.is_none() {
                break Ok::<_, StorageError>(count.1);
            }
        }
    })
    .await??;
    assert_eq!(count, 0);
    // Claim and final removal change visibility. Token-only batches do not.
    assert_eq!(handle.status_snapshot().await?.access_revision, 2);
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    let db = f.open(OpenMode::Offline)?;
    for &id in &agents[..12] {
        assert_eq!(
            principal_liveness(&db.conn, id)?,
            PrincipalLiveness::Disabled
        );
    }
    Ok(())
}

#[test]
fn agent_gc_counts_revisions_within_each_batch_and_rolls_back_together() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let db = f.open(OpenMode::Offline)?;
    let conn = &db.conn;
    let agent = PrincipalId::new_agent();
    let principal = agent.to_string();
    let profile = ProfileId::new().to_string();
    let manager = f.principal.to_string();
    conn.execute(
        "INSERT INTO principals(principal_id, kind, name, managed_by_principal_id, disabled_at_ms, created_at_ms, updated_at_ms)
         VALUES (?1, 'agent', 'cleanup', ?2, -1, 0, 0)",
        params![principal, manager],
    )?;
    conn.execute(
        "INSERT INTO profiles(profile_id, slug, last_edition_id, last_version, disabled_at_ms, created_at_ms, updated_at_ms)
         VALUES (?1, 'archived', ?2, 1, 0, 0, 0)",
        params![profile, EditionId::new().to_string()],
    )?;
    for _ in 0..41 {
        let upstream = UpstreamId::new().to_string();
        let account = AccountId::new().to_string();
        seed_token(conn, TokenId::new_user_or_agent(), agent, agent)?;
        conn.execute(
            "INSERT INTO upstreams(upstream_id, slug, url, registration_mode, created_at_ms, updated_at_ms)
             VALUES (?1, ?1, 'https://example.test', 'streamable_http', 0, 0)",
            [&upstream],
        )?;
        conn.execute(
            "INSERT INTO grants(grant_id, principal_id, profile_id, follow, upstream_id, capability, created_by, created_at_ms)
             VALUES (?1, ?2, ?3, 1, ?4, 'invoke', ?2, 0)",
            params![GrantId::new().to_string(), principal, profile, upstream],
        )?;
        conn.execute(
            "INSERT INTO accounts(account_id, slug, owner_principal_id, visibility, kind, upstream_id,
                                  sealed_secret_blob, created_at_ms, updated_at_ms)
             VALUES (?1, ?1, ?2, 'private', 'http_auth', ?3, X'01', 0, 0)",
            params![account, manager, upstream],
        )?;
        conn.execute(
            "INSERT INTO account_bindings(principal_id, upstream_id, account_id, created_at_ms)
             VALUES (?1, ?2, ?3, 0)",
            params![principal, upstream, account],
        )?;
    }
    let snapshot = || {
        conn.query_row(
            "SELECT (SELECT count(*) FROM auth_tokens WHERE principal_id = ?1),
                    (SELECT count(*) FROM grants WHERE principal_id = ?1),
                    (SELECT count(*) FROM account_bindings WHERE principal_id = ?1),
                    (SELECT count(*) FROM principals WHERE principal_id = ?1),
                    access_revision FROM hub_meta",
            [&principal],
            |r| {
                Ok([
                    r.get::<_, i64>(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                ])
            },
        )
    };
    assert!(gc_transaction(conn, |tx| claim_agent(tx, 1, 0))?);
    assert_eq!(snapshot()?, [41, 41, 41, 1, 1]);
    let mut catalog = CatalogUsage::read(conn)?;
    // Final deletion also clears the claim marker via ON DELETE SET NULL.
    for (changes, expected) in [
        (32, [9, 41, 41, 1, 1]),
        (9, [0, 41, 41, 1, 1]),
        (32, [0, 10, 41, 1, 2]),
        (11, [0, 0, 41, 1, 3]),
        (32, [0, 0, 10, 1, 4]),
        (11, [0, 0, 0, 1, 5]),
        (3, [0, 0, 0, 0, 6]),
        (0, [0, 0, 0, 0, 6]),
    ] {
        let initial = snapshot()?;
        let failed = gc_transaction(conn, |tx| {
            let mut scratch = catalog;
            purge_agent_children(tx, 2, &mut scratch)?;
            assert_eq!(scratch, CatalogUsage::read(tx)?);
            assert_eq!(snapshot()?, expected);
            Err::<(), _>(rusqlite::Error::InvalidQuery)
        });
        assert!(failed.is_err());
        assert_eq!(snapshot()?, initial);
        let before = conn.total_changes();
        assert_eq!(catalog, CatalogUsage::read(conn)?);
        let pending = gc_transaction(conn, |tx| purge_agent_children(tx, 2, &mut catalog))?;
        assert_eq!(catalog, CatalogUsage::read(conn)?);
        assert_eq!(conn.total_changes() - before, changes);
        assert_eq!(pending, expected[3] == 1);
        assert_eq!(snapshot()?, expected);
    }
    assert!(purging_principal(conn)?.is_none());
    Ok(())
}

#[test]
fn later_ttl_passes_vacuum_an_existing_freelist_without_new_deletions() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let db = f.open(OpenMode::Offline)?;
    let conn = &db.conn;
    seed_execution(conn, &f, f.principal, "succeeded", 0, 9, 2_500_000)?;
    assert_eq!(gc_transaction(conn, |tx| expire_results(tx, 0))?, 1);
    incremental_vacuum(conn)?;
    let before = Pages::read(conn)?;
    assert!(before.free > 128);
    drop(db);

    let db = f.open(OpenMode::Offline)?;
    let mut maintenance = Maintenance::new(
        &db,
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicU64::new(0)),
    )?;
    for turn in 1..=2 {
        let now = turn * db.config.gc_interval;
        maintenance.tick(&db, now, false)?;
        for _ in 0..16 {
            if !maintenance.wait_for(&db, now).is_zero() {
                break;
            }
            maintenance.tick(&db, now, false)?;
        }
        assert!(
            !maintenance.wait_for(&db, now).is_zero(),
            "GC did not finish its bounded pass"
        );
        assert_eq!(before.free - Pages::read(&db.conn)?.free, turn * 64);
    }
    Ok(())
}

#[test]
fn periodic_token_gc_makes_progress_while_soft_pressure_remains_active() -> TestResult {
    let f = Fixture::create(StorageConfig {
        max_page_count: 256,
        soft_pressure_grace_ms: 0,
        ..StorageConfig::default()
    })?;
    let db = f.open(OpenMode::Offline)?;
    let conn = &db.conn;
    fill_pages(conn, &f, 205)?;
    conn.execute(
        "UPDATE auth_tokens SET revoked_at_ms = ?1",
        [-db.config.token_gc_grace_ms],
    )?;
    let mut maintenance = Maintenance::new(
        &db,
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicU64::new(0)),
    )?;
    assert!(matches!(maintenance.soft, SoftState::Active { .. }));
    for _ in 0..20 {
        seed_execution(conn, &f, f.principal, "succeeded", 100, 200, 1024)?;
        maintenance.after_write(&db, true, 1024, true, 0, false)?;
        maintenance.tick(&db, db.config.gc_interval, false)?;
        assert!(
            !matches!(maintenance.soft, SoftState::Idle),
            "fixture must stay under soft pressure"
        );
    }
    let revoked = conn.query_row("SELECT count(*) FROM auth_tokens", [], |row| {
        row.get::<_, u32>(0)
    })?;
    assert_eq!(
        revoked, 0,
        "periodic revocation cleanup was starved by soft result GC"
    );
    Ok(())
}

#[test]
fn failing_purge_lane_does_not_starve_other_gc_lanes() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let db = f.open(OpenMode::Offline)?;
    let conn = &db.conn;
    let stuck = PrincipalId::new_agent();
    conn.execute(
        "INSERT INTO principals(principal_id, kind, name, managed_by_principal_id, disabled_at_ms, created_at_ms, updated_at_ms)
         VALUES (?1, 'agent', '~purging:stuck', ?2, -1, 0, 0)",
        params![stuck.to_string(), f.principal.to_string()],
    )?;
    // An unexpected RESTRICT reference causes purge_agent_children's final DELETE to fail.
    conn.execute(
        "INSERT INTO accounts(account_id, slug, owner_principal_id, visibility, kind, sealed_secret_blob, created_at_ms, updated_at_ms)
         VALUES ('blocker', 'blocker', ?1, 'shared', 'secret_kv', X'01', 0, 0)",
        [stuck.to_string()],
    )?;
    conn.execute(
        "UPDATE hub_meta SET gc_purging_principal_id = ?1 WHERE id = 1",
        [stuck.to_string()],
    )?;
    let expired_token = TokenId::new_user_or_agent();
    seed_token(conn, expired_token, f.principal, f.principal)?;
    conn.execute(
        "UPDATE auth_tokens SET expires_at_ms = ?1 WHERE token_id = ?2",
        params![-db.config.token_gc_grace_ms, expired_token.to_string()],
    )?;

    let gc_errors = Arc::new(AtomicU64::new(0));
    let mut maintenance =
        Maintenance::new(&db, Arc::new(AtomicUsize::new(0)), Arc::clone(&gc_errors))?;
    let now = db.config.gc_interval;
    for _ in 0..16 {
        maintenance.tick(&db, now, false)?;
    }
    assert_eq!(gc_errors.load(Ordering::Relaxed), 1);
    assert!(maintenance.held_lanes[GcLane::Purge as usize]);
    assert!(!maintenance.held_lanes[GcLane::Scheduled as usize]);
    let remaining: i64 = conn.query_row(
        "SELECT COUNT(*) FROM auth_tokens WHERE token_id = ?1",
        [expired_token.to_string()],
        |row| row.get(0),
    )?;
    assert_eq!(
        remaining, 0,
        "expired token GC was blocked by failing Purge lane"
    );
    Ok(())
}

#[test]
fn soft_pressure_clears_latch_in_normal_band_and_respects_recency_grace_until_hard() -> TestResult {
    // Part 1: Normal-band latch clearing (65..74% permanent data must not wipe later results).
    let f = Fixture::create(StorageConfig {
        max_page_count: 300,
        soft_pressure_grace_ms: 0,
        ..StorageConfig::default()
    })?;
    let db = f.open(OpenMode::Offline)?;
    let conn = &db.conn;
    fill_pages(conn, &f, 210)?;
    let old = seed_execution(conn, &f, f.principal, "succeeded", 100, 200, 140_000)?;
    let mut maintenance = Maintenance::new(
        &db,
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicU64::new(0)),
    )?;
    assert!(
        maintenance.used_percent >= 75,
        "{}",
        maintenance.used_percent
    );
    assert!(matches!(maintenance.soft, SoftState::Active { .. }));
    // First soft pass reclaims `old`, dropping usage into 65..74%.
    maintenance.run_lane(&db, GcLane::Soft)?;
    assert!(
        (65..75).contains(&maintenance.used_percent),
        "{}",
        maintenance.used_percent
    );
    assert!(!conn.query_row(
        "SELECT sealed_result_blob IS NOT NULL FROM executions WHERE execution_id = ?1",
        [old.to_string()],
        |row| row.get::<_, bool>(0),
    )?);
    // Second soft pass finds nothing else reclaimable while < 75% and clears to Idle.
    maintenance.run_lane(&db, GcLane::Soft)?;
    assert_eq!(maintenance.soft, SoftState::Idle);
    // A subsequent normal-pressure result write must NOT reactivate soft eviction.
    let newer = seed_execution(conn, &f, f.principal, "succeeded", 500, 600, 8_192)?;
    maintenance.after_write(&db, true, 8_192, true, 0, false)?;
    assert!(
        maintenance.used_percent < 75,
        "{}",
        maintenance.used_percent
    );
    assert_eq!(maintenance.soft, SoftState::Idle);
    assert!(conn.query_row(
        "SELECT sealed_result_blob IS NOT NULL FROM executions WHERE execution_id = ?1",
        [newer.to_string()],
        |row| row.get::<_, bool>(0),
    )?);

    // Part 2: 60s recency grace protects fresh receipts at 75..84% and is bypassed at >= 85%.
    let f2 = Fixture::create(StorageConfig {
        max_page_count: 300,
        soft_pressure_grace_ms: 60_000,
        ..StorageConfig::default()
    })?;
    f2.set_wall_ms(100_000);
    let db2 = f2.open(OpenMode::Offline)?;
    let conn2 = &db2.conn;
    fill_pages(conn2, &f2, 210)?;
    let aged = seed_execution(
        conn2,
        &f2,
        f2.principal,
        "succeeded",
        500_000,
        600_000,
        60_000,
    )?;
    conn2.execute(
        "UPDATE executions SET finished_at_ms = 10000 WHERE execution_id = ?1",
        [aged.to_string()],
    )?;
    let fresh = seed_execution(
        conn2,
        &f2,
        f2.principal,
        "succeeded",
        500_000,
        600_000,
        100_000,
    )?;
    conn2.execute(
        "UPDATE executions SET finished_at_ms = 90000 WHERE execution_id = ?1",
        [fresh.to_string()],
    )?;
    let has_blob2 = |id: ExecutionId| {
        conn2.query_row(
            "SELECT sealed_result_blob IS NOT NULL FROM executions WHERE execution_id = ?1",
            [id.to_string()],
            |row| row.get::<_, bool>(0),
        )
    };
    let mut m2 = Maintenance::new(
        &db2,
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicU64::new(0)),
    )?;
    assert!((75..85).contains(&m2.used_percent), "{}", m2.used_percent);
    m2.run_lane(&db2, GcLane::Soft)?;
    assert!(
        !has_blob2(aged)?,
        "aged result should be evicted under soft pressure"
    );
    assert!(
        has_blob2(fresh)?,
        "fresh result within 60s grace must be preserved at 75..84%"
    );
    assert!((75..85).contains(&m2.used_percent), "{}", m2.used_percent);
    m2.run_lane(&db2, GcLane::Soft)?;
    assert!(
        has_blob2(fresh)?,
        "second soft pass must still respect 60s grace"
    );
    assert_eq!(m2.soft, SoftState::Exhausted { at_hard: false });

    // Writing another small result blob while still in 75..84% must NOT re-arm
    // SoftState::Exhausted { at_hard: false } (it waits for periodic GC or >= 85% hard crossing).
    let fresh_two = seed_execution(
        conn2,
        &f2,
        f2.principal,
        "succeeded",
        500_000,
        600_000,
        4_096,
    )?;
    conn2.execute(
        "UPDATE executions SET finished_at_ms = 95000 WHERE execution_id = ?1",
        [fresh_two.to_string()],
    )?;
    m2.after_write(&db2, true, 4_096, true, 0, false)?;
    assert!((75..85).contains(&m2.used_percent), "{}", m2.used_percent);
    assert_eq!(m2.soft, SoftState::Exhausted { at_hard: false });

    // Crossing >= 85% Hard pressure wakes Soft and bypasses recency grace immediately.
    conn2.execute(
        "INSERT INTO accounts(account_id, slug, owner_principal_id, visibility, kind, sealed_secret_blob, created_at_ms, updated_at_ms)
         VALUES ('push', 'push', ?1, 'private', 'secret_kv', zeroblob(180000), 0, 0)",
        [f2.principal.to_string()],
    )?;
    m2.after_write(&db2, true, 180_000, false, 0, false)?;
    assert!(m2.used_percent >= 85, "{}", m2.used_percent);
    assert!(matches!(
        m2.soft,
        SoftState::Active {
            defer_next_work: true,
            ..
        }
    ));
    m2.run_lane(&db2, GcLane::Soft)?;
    assert!(
        !has_blob2(fresh)?,
        "hard pressure (>= 85%) must bypass 60s recency grace"
    );
    Ok(())
}

#[test]
fn reactive_vacuum_batches_small_freelists_and_wal_truncate_clears_cooldown() -> TestResult {
    let f = Fixture::create(StorageConfig {
        journal_size_limit_bytes: 4096,
        ..StorageConfig::default()
    })?;
    let db = f.open(OpenMode::Offline)?;
    let conn = &db.conn;
    // Free ~10 pages (< 64): reactive vacuum skips, periodic vacuum drains.
    seed_execution(conn, &f, f.principal, "succeeded", 0, 9, 40_960)?;
    assert_eq!(gc_transaction(conn, |tx| expire_results(tx, 0))?, 1);
    let free_small = Pages::read(conn)?.free;
    assert!(
        (1..REACTIVE_VACUUM_MIN_FREE_PAGES).contains(&free_small),
        "{free_small}"
    );

    let mut maintenance = Maintenance::new(
        &db,
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicU64::new(0)),
    )?;
    maintenance.reactive_vacuum_pending = true;
    maintenance.run_lane(&db, GcLane::Vacuum)?;
    assert_eq!(
        Pages::read(conn)?.free,
        free_small,
        "reactive vacuum should skip < 64 free pages"
    );

    maintenance.periodic_vacuum_pending = true;
    maintenance.run_lane(&db, GcLane::Vacuum)?;
    assert_eq!(
        Pages::read(conn)?.free,
        0,
        "periodic vacuum should drain small freelist"
    );

    // WAL cooldown is cleared immediately when a TRUNCATE succeeds.
    maintenance.next_wal_truncate = Some(Duration::from_secs(10));
    for i in 1..=6 {
        conn.execute("UPDATE hub_meta SET updated_at_ms = ?1", [i])?;
    }
    assert!(wal_bytes(&maintenance.wal_path)? > 8192);
    maintenance.checkpoint_wal(&db, Duration::from_secs(10))?;
    assert_eq!(maintenance.next_wal_truncate, None);
    assert_eq!(wal_bytes(&maintenance.wal_path)?, 0);
    Ok(())
}

#[test]
fn all_gc_and_waiter_queries_use_indexes_without_temp_btree() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let db = f.open(OpenMode::Offline)?;
    let conn = &db.conn;

    let explain = |sql: &str, expected_index: &str| -> TestResult {
        let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
        let args = rusqlite::params_from_iter(std::iter::repeat_n(0, stmt.parameter_count()));
        let rows = stmt
            .query_map(args, |row| row.get::<_, String>(3))?
            .collect::<rusqlite::Result<Vec<_>>>()?
            .join(" | ");
        assert!(rows.contains(expected_index), "{sql} -> {rows}");
        assert!(!rows.contains("TEMP B-TREE"), "{sql} -> {rows}");
        Ok(())
    };

    explain(
        super::super::actor::RESTORE_WAITERS,
        "idx_executions_active_deadline",
    )?;
    explain(SELECT_RESULT_BYTES, "idx_executions_result_expires")?;
    explain(SELECT_RESULT_BYTES_GRACE, "idx_executions_result_expires")?;
    explain(SELECT_EXECUTION_BYTES, "idx_executions_expires")?;
    explain(
        "SELECT token_id FROM auth_tokens WHERE expires_at_ms <= 0 ORDER BY expires_at_ms LIMIT 32",
        "idx_auth_tokens_expires",
    )?;
    explain(
        "SELECT token_id FROM auth_tokens WHERE revoked_at_ms <= 0 ORDER BY revoked_at_ms LIMIT 32",
        "idx_auth_tokens_revoked",
    )?;
    explain(
        "SELECT enrollment_id FROM node_enrollments WHERE expires_at_ms <= 0 ORDER BY expires_at_ms LIMIT 32",
        "idx_node_enrollments_expires",
    )?;
    // Keyset pagination queries use composite indexes without TEMP B-TREE.
    explain(
        "SELECT principal_id FROM principals WHERE owner_principal_id = 'usr_1' AND principal_id > '' ORDER BY principal_id LIMIT 51",
        "idx_principals_owner",
    )?;
    explain(
        "SELECT principal_id FROM principals WHERE managed_by_principal_id = 'svc_1' AND principal_id > '' ORDER BY principal_id LIMIT 51",
        "idx_principals_managed_by",
    )?;
    explain(
        "SELECT token_id FROM auth_tokens WHERE principal_id = 'usr_1' AND token_id > '' ORDER BY token_id LIMIT 51",
        "idx_auth_tokens_principal",
    )?;
    explain(
        "SELECT g.capability, g.profile_id, g.edition_id, g.follow, g.node_id, g.upstream_id
         FROM grants g JOIN hub_meta h ON h.id = 1
         WHERE g.principal_id = 'usr_1' AND g.principal_id IS NOT h.gc_purging_principal_id",
        "idx_grants_principal",
    )?;
    explain(
        "SELECT node_id FROM nodes WHERE managed_by_principal_id = 'svc_1' AND node_id > '' ORDER BY node_id LIMIT 51",
        "idx_nodes_managed_by",
    )?;
    Ok(())
}

#[test]
fn soft_state_handles_stale_hard_crossing_external_drop_and_held_scheduled_vacuum() -> TestResult {
    // 1. Stale used_percent = 84% when actual DB already crossed >= 85% must NOT
    // latch Exhausted { at_hard: false }; it must stay Active so the next pass
    // bypasses the 60s grace and evicts fresh blobs.
    let f = Fixture::create(StorageConfig {
        max_page_count: 300,
        soft_pressure_grace_ms: 60_000,
        ..StorageConfig::default()
    })?;
    f.set_wall_ms(100_000);
    let db = f.open(OpenMode::Offline)?;
    let conn = &db.conn;
    fill_pages(conn, &f, 237)?;
    let fresh = seed_execution(
        conn,
        &f,
        f.principal,
        "succeeded",
        500_000,
        600_000,
        100_000,
    )?;
    conn.execute(
        "UPDATE executions SET finished_at_ms = 90000 WHERE execution_id = ?1",
        [fresh.to_string()],
    )?;
    let mut m = Maintenance::new(
        &db,
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicU64::new(0)),
    )?;
    assert!(m.used_percent >= 85, "{}", m.used_percent);
    // Simulate a cached 84% reading before an unsampled write pushed into >= 85%.
    m.used_percent = 84;
    m.soft = SoftState::Active {
        defer_next_work: false,
        force_hard: false,
    };
    m.run_lane(&db, GcLane::Soft)?;
    assert!(m.used_percent >= 85, "{}", m.used_percent);
    assert_eq!(
        m.soft,
        SoftState::Active {
            defer_next_work: true,
            force_hard: false,
        },
        "crossing >= 85% during graced soft pass must stay Active for immediate hard retry"
    );
    m.run_lane(&db, GcLane::Soft)?;
    assert!(!conn.query_row(
        "SELECT sealed_result_blob IS NOT NULL FROM executions WHERE execution_id = ?1",
        [fresh.to_string()],
        |row| row.get::<_, bool>(0),
    )?);

    // 2. Non-Soft deletion dropping usage from Exhausted (>= 75%) into Normal (65..74%)
    // must clear SoftState::Exhausted -> Idle both on sample() and on periodic_due.
    let f2 = Fixture::create(StorageConfig {
        max_page_count: 300,
        soft_pressure_grace_ms: 60_000,
        ..StorageConfig::default()
    })?;
    f2.set_wall_ms(100_000);
    let db2 = f2.open(OpenMode::Offline)?;
    let conn2 = &db2.conn;
    fill_pages(conn2, &f2, 210)?;
    conn2.execute(
        "INSERT INTO accounts(account_id, slug, owner_principal_id, visibility, kind, sealed_secret_blob, created_at_ms, updated_at_ms)
         VALUES ('temp', 'temp', ?1, 'private', 'secret_kv', zeroblob(140000), 0, 0)",
        [f2.principal.to_string()],
    )?;
    let mut m2 = Maintenance::new(
        &db2,
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicU64::new(0)),
    )?;
    assert!((75..85).contains(&m2.used_percent), "{}", m2.used_percent);
    m2.run_lane(&db2, GcLane::Soft)?;
    assert_eq!(m2.soft, SoftState::Exhausted { at_hard: false });
    // External delete returns usage to Normal 65..74%: an intervening
    // wrote_result_blob commit before periodic_due must sample first, clear
    // Exhausted -> Idle, and leave the new result untouched.
    conn2.execute("DELETE FROM accounts WHERE account_id = 'temp'", [])?;
    let normal_result = seed_execution(
        conn2,
        &f2,
        f2.principal,
        "succeeded",
        500_000,
        600_000,
        1024,
    )?;
    m2.after_write(&db2, true, 1024, true, 0, false)?;
    assert!((65..75).contains(&m2.used_percent), "{}", m2.used_percent);
    assert_eq!(m2.soft, SoftState::Idle);
    assert!(conn2.query_row(
        "SELECT sealed_result_blob IS NOT NULL FROM executions WHERE execution_id = ?1",
        [normal_result.to_string()],
        |row| row.get::<_, bool>(0),
    )?);

    // Same drop into Normal 65..74% before periodic_due must also sample first
    // and clear Exhausted -> Idle rather than waking Soft in Normal.
    m2.soft = SoftState::Exhausted { at_hard: false };
    let due = m2.next_gc;
    m2.tick(&db2, due, false)?;
    assert!((65..75).contains(&m2.used_percent), "{}", m2.used_percent);
    assert_eq!(m2.soft, SoftState::Idle);

    // 3. A held Scheduled lane with remaining steps must NOT block Vacuum.
    m2.held_lanes[GcLane::Scheduled as usize] = true;
    m2.scheduled_steps.push_back(GcStep::Results);
    m2.periodic_vacuum_pending = true;
    assert!(Pages::read(conn2)?.free > 0);
    let ready = m2.ready_lane(&db2);
    assert!(matches!(ready, Some((_, GcLane::Vacuum))), "{ready:?}");
    m2.run_lane(&db2, GcLane::Vacuum)?;
    assert_eq!(Pages::read(conn2)?.free, 0);
    Ok(())
}

#[test]
fn catalog_reclamation_wakes_scheduled_steps_without_retriggering_exhausted_soft_lane() -> TestResult
{
    let f = Fixture::create(StorageConfig {
        max_page_count: 300,
        soft_pressure_grace_ms: 60_000,
        ..StorageConfig::default()
    })?;
    f.set_wall_ms(30_000);
    let db = f.open(OpenMode::Offline)?;
    let conn = &db.conn;
    fill_pages(conn, &f, 200)?;
    // Seed a terminal execution (`finished_at_ms = 0`) with a large sealed
    // result so usage sits inside the real 75..85% soft band while the result
    // is still protected by grace (`30_000 - 60_000 < 0`).
    let protected = seed_execution(
        conn,
        &f,
        f.principal,
        "succeeded",
        500_000,
        900_000,
        140_000,
    )?;
    let mut m = Maintenance::new(
        &db,
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicU64::new(0)),
    )?;
    assert!((75..85).contains(&m.used_percent), "{}", m.used_percent);
    m.run_lane(&db, GcLane::Soft)?;
    assert_eq!(m.soft, SoftState::Exhausted { at_hard: false });
    let has_blob = |conn: &Connection| -> rusqlite::Result<bool> {
        conn.query_row(
            "SELECT sealed_result_blob IS NOT NULL FROM executions WHERE execution_id = ?1",
            [protected.to_string()],
            |row| row.get(0),
        )
    };
    assert!(has_blob(conn)?);

    // Advance wall time past `soft_pressure_grace_ms` (`100_000 - 60_000 > 0`)
    // so the blob is now eligible once soft GC wakes, while staying before
    // `m.next_gc`. Repeated catalog rejections (`request_reclamation`) must
    // enqueue only indexed `GcStep::SCHEDULED` steps and leave
    // `SoftState::Exhausted` asleep (preserving the blob) instead of running
    // full-index soft scans on every writer turn.
    f.set_wall_ms(100_000);
    m.scheduled_steps.clear();
    let mut wake = m.catalog_wake.subscribe();
    m.request_reclamation();
    for step in GcStep::SCHEDULED {
        assert!(m.scheduled_steps.contains(&step), "missing scheduled step");
    }
    assert_eq!(m.soft, SoftState::Exhausted { at_hard: false });
    for _ in GcStep::SCHEDULED {
        m.tick(&db, Duration::ZERO, false)?;
    }
    assert!(wake.has_changed()?);
    assert_eq!(*wake.borrow_and_update(), 100_000);
    // A repeat rejection alone must not start another full binding scan.
    m.request_reclamation();
    for _ in GcStep::SCHEDULED {
        m.tick(&db, Duration::ZERO, false)?;
    }
    assert!(!wake.has_changed()?);
    assert_eq!(m.soft, SoftState::Exhausted { at_hard: false });
    assert!(has_blob(conn)?);

    // Once periodic GC fires (`due = m.next_gc`), `tick` must genuinely wake
    // `SoftState::Exhausted` (on-disk usage is still in `75..85%` and the blob
    // is still intact) and reclaim the now-eligible blob.
    assert!(
        (75..85).contains(&Pages::read(conn)?.percent(300)),
        "expected real soft band on disk before periodic tick"
    );
    let due = m.next_gc;
    m.tick(&db, due, false)?;
    assert!(
        !has_blob(conn)?,
        "periodic GC tick must wake SoftState::Exhausted and reclaim eligible blob"
    );
    assert!(
        !matches!(m.soft, SoftState::Exhausted { .. }),
        "periodic GC tick must leave SoftState woken or idle, got {:?}",
        m.soft
    );
    Ok(())
}

#[test]
fn projected_hard_pressure_wakes_grace_bypassing_gc_and_latches_without_spinning() -> TestResult {
    let f = Fixture::create(StorageConfig {
        max_page_count: 300,
        soft_pressure_grace_ms: 60_000,
        ..StorageConfig::default()
    })?;
    f.set_wall_ms(30_000);
    let db = f.open(OpenMode::Offline)?;
    let conn = &db.conn;
    fill_pages(conn, &f, 200)?;
    // Recent blob (`finished_at_ms = 0`, wall `30_000` < 60s grace) in the
    // 75..85% soft band: normal soft GC respects grace and latches Exhausted.
    let recent = seed_execution(
        conn,
        &f,
        f.principal,
        "succeeded",
        500_000,
        900_000,
        140_000,
    )?;
    let has_blob = |conn: &Connection| -> rusqlite::Result<bool> {
        conn.query_row(
            "SELECT sealed_result_blob IS NOT NULL FROM executions WHERE execution_id = ?1",
            [recent.to_string()],
            |row| row.get(0),
        )
    };
    let mut m = Maintenance::new(
        &db,
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicU64::new(0)),
    )?;
    assert!((75..85).contains(&m.used_percent), "{}", m.used_percent);
    m.run_lane(&db, GcLane::Soft)?;
    assert_eq!(m.soft, SoftState::Exhausted { at_hard: false });
    assert!(has_blob(conn)?);

    // Projected hard rejection (`actual < 85%`, `projected >= 85%`) must wake
    // Soft with grace bypassed (`force_hard: true`) and reclaim the fresh blob
    // immediately without waiting 60s.
    m.request_hard_reclamation();
    assert_eq!(
        m.soft,
        SoftState::Active {
            defer_next_work: true,
            force_hard: true,
        }
    );
    m.run_lane(&db, GcLane::Soft)?;
    assert!(!has_blob(conn)?);

    // With zero reclaimable blobs left while projected usage remains >= 85%,
    // another projected-hard sweep must latch `Exhausted { at_hard: true }` so
    // repeated 503 rejections do not re-wake Soft or re-enqueue scheduled
    // sweeps on every turn.
    let active_waiters = Arc::new(AtomicUsize::new(60));
    m.active_waiters = Arc::clone(&active_waiters);
    m.request_hard_reclamation();
    m.scheduled_steps.clear();
    m.run_lane(&db, GcLane::Soft)?;
    assert_eq!(m.soft, SoftState::Exhausted { at_hard: true });
    m.request_hard_reclamation();
    assert_eq!(m.soft, SoftState::Exhausted { at_hard: true });
    assert!(
        m.scheduled_steps.is_empty(),
        "Exhausted(at_hard=true) must not re-enqueue scheduled steps on 503 storms"
    );
    Ok(())
}

#[test]
fn projected_hard_sample_and_multibatch_state_transitions_are_exact() -> TestResult {
    // 1. `sample()` below 65% must NOT cancel an armed `Active { force_hard: true }`
    //    before `GcLane::Soft` runs, and an interleaved `wrote_result_blob`
    //    must preserve `force_hard: true`.
    let f_low = Fixture::create(StorageConfig {
        max_page_count: 400,
        soft_pressure_grace_ms: 60_000,
        ..StorageConfig::default()
    })?;
    f_low.set_wall_ms(100_000);
    let db_low = f_low.open(OpenMode::Offline)?;
    let active_low = Arc::new(AtomicUsize::new(220));
    let mut m_low = Maintenance::new(
        &db_low,
        Arc::clone(&active_low),
        Arc::new(AtomicU64::new(0)),
    )?;
    assert!(m_low.used_percent < 65, "{}", m_low.used_percent);
    m_low.request_hard_reclamation();
    m_low.sample(&db_low)?;
    assert_eq!(
        m_low.soft,
        SoftState::Active {
            defer_next_work: true,
            force_hard: true,
        }
    );
    m_low.after_write(&db_low, true, 4_096, true, 0, false)?;
    assert_eq!(
        m_low.soft,
        SoftState::Active {
            defer_next_work: true,
            force_hard: true,
        }
    );

    // 2. Multi-batch `force_hard` continuation:
    //    - stops at `Idle` in 65..74% once projected hard pressure clears (does
    //      not evict remaining Normal-band blobs);
    //    - keeps `force_hard: true` below 75% while projected hard persists.
    let f_mid = Fixture::create(StorageConfig {
        max_page_count: 600,
        soft_pressure_grace_ms: 60_000,
        ..StorageConfig::default()
    })?;
    f_mid.set_wall_ms(200_000);
    let db_mid = f_mid.open(OpenMode::Offline)?;
    fill_pages(&db_mid.conn, &f_mid, 385)?;
    for _ in 0..35 {
        seed_execution(
            &db_mid.conn,
            &f_mid,
            f_mid.principal,
            "succeeded",
            500_000,
            900_000,
            4_500,
        )?;
    }
    let active_mid = Arc::new(AtomicUsize::new(10));
    let mut m_mid = Maintenance::new(
        &db_mid,
        Arc::clone(&active_mid),
        Arc::new(AtomicU64::new(0)),
    )?;
    assert!(
        (68..75).contains(&m_mid.used_percent),
        "expected 68..75% before batch 1, got {}%",
        m_mid.used_percent
    );
    active_mid.store(10, Ordering::Release);
    m_mid.request_hard_reclamation();
    m_mid.run_lane(&db_mid, GcLane::Soft)?;
    assert!(
        (65..75).contains(&m_mid.used_percent),
        "expected 65..74% after batch 1, got {}%",
        m_mid.used_percent
    );
    assert_eq!(
        m_mid.soft,
        SoftState::Idle,
        "after projected hard clears in 65..74%, Soft must transition to Idle (used={}%)",
        m_mid.used_percent
    );
    let remaining: i64 = db_mid.conn.query_row(
        "SELECT COUNT(*) FROM executions WHERE sealed_result_blob IS NOT NULL",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(
        remaining, 3,
        "remaining Normal-band blobs must be preserved"
    );

    // When `active_waiters` still projects >= 85% below 75% after batch 1,
    // `force_hard` must remain `true` for batch 2.
    for _ in 0..33 {
        seed_execution(
            &db_mid.conn,
            &f_mid,
            f_mid.principal,
            "succeeded",
            500_000,
            900_000,
            100,
        )?;
    }
    m_mid.sample(&db_mid)?;
    assert!(m_mid.used_percent < 75, "{}", m_mid.used_percent);
    active_mid.store(500, Ordering::Release);
    m_mid.request_hard_reclamation();
    m_mid.run_lane(&db_mid, GcLane::Soft)?;
    assert_eq!(
        m_mid.soft,
        SoftState::Active {
            defer_next_work: false,
            force_hard: true,
        },
        "multi-batch projected-hard must keep force_hard=true below 75% while still projected hard"
    );

    // 3. In Soft band (75..84%) once projected hard clears after batch 1,
    //    `force_hard` must drop to `false` so remaining fresh blobs keep 60s grace.
    let f_soft = Fixture::create(StorageConfig {
        max_page_count: 600,
        soft_pressure_grace_ms: 60_000,
        ..StorageConfig::default()
    })?;
    f_soft.set_wall_ms(200_000);
    let db_soft = f_soft.open(OpenMode::Offline)?;
    fill_pages(&db_soft.conn, &f_soft, 455)?;
    for _ in 0..35 {
        seed_execution(
            &db_soft.conn,
            &f_soft,
            f_soft.principal,
            "succeeded",
            500_000,
            900_000,
            4_500,
        )?;
    }
    let active_soft = Arc::new(AtomicUsize::new(10));
    let mut m_soft = Maintenance::new(
        &db_soft,
        Arc::clone(&active_soft),
        Arc::new(AtomicU64::new(0)),
    )?;
    assert!(
        (80..85).contains(&m_soft.used_percent),
        "expected 80..85% before batch 1, got {}%",
        m_soft.used_percent
    );
    active_soft.store(10, Ordering::Release);
    m_soft.request_hard_reclamation();
    m_soft.run_lane(&db_soft, GcLane::Soft)?;
    assert!(
        (75..85).contains(&m_soft.used_percent),
        "expected 75..84% after batch 1, got {}%",
        m_soft.used_percent
    );
    assert_eq!(
        m_soft.soft,
        SoftState::Active {
            defer_next_work: false,
            force_hard: false,
        },
        "projected-hard cleared in Soft band must restore recency grace"
    );
    // 4. When a post-write savepoint B-tree split rolls back below 75% (leaving
    //    committed usage + active_waiters < 85%) with zero reclaimable blobs,
    //    `GcLane::Soft` must still latch `Exhausted { at_hard: true }` so
    //    repeated 503s do not spin GC, and a later `wrote_result_blob` below
    //    75% must clear that latch back to `Idle`.
    let f_split = Fixture::create(StorageConfig {
        max_page_count: 300,
        soft_pressure_grace_ms: 60_000,
        ..StorageConfig::default()
    })?;
    f_split.set_wall_ms(200_000);
    let db_split = f_split.open(OpenMode::Offline)?;
    fill_pages(&db_split.conn, &f_split, 210)?;
    let active_split = Arc::new(AtomicUsize::new(30));
    let mut m_split = Maintenance::new(
        &db_split,
        Arc::clone(&active_split),
        Arc::new(AtomicU64::new(0)),
    )?;
    assert!(
        (65..75).contains(&m_split.used_percent),
        "{}",
        m_split.used_percent
    );
    m_split.request_hard_reclamation();
    m_split.scheduled_steps.clear();
    m_split.run_lane(&db_split, GcLane::Soft)?;
    assert_eq!(m_split.soft, SoftState::Exhausted { at_hard: true });
    m_split.request_hard_reclamation();
    assert_eq!(m_split.soft, SoftState::Exhausted { at_hard: true });
    assert!(m_split.scheduled_steps.is_empty());
    m_split.after_write(&db_split, true, 4_096, true, 0, false)?;
    assert_eq!(m_split.soft, SoftState::Idle);

    // 5. During an active 75% -> 65% soft hysteresis sweep (`65..74%`,
    //    `force_hard: false`), an interleaved `wrote_result_blob` must preserve
    //    `Active { defer_next_work: true, force_hard: false }` rather than
    //    resetting prematurely to `Idle`.
    m_split.soft = SoftState::Active {
        defer_next_work: false,
        force_hard: false,
    };
    m_split.after_write(&db_split, true, 4_096, true, 0, false)?;
    assert_eq!(
        m_split.soft,
        SoftState::Active {
            defer_next_work: true,
            force_hard: false,
        }
    );

    // 6. Multi-batch `force_hard` starting above 85% with active waiters still
    //    projecting >= 85% after batch 1 (`>= 85%`) and batch 2 (`< 85%`) must
    //    keep `force_hard: true` across batch 1 so batch 3 continues ungraced
    //    eviction until projected hard clears.
    let f_multi = Fixture::create(StorageConfig {
        max_page_count: 600,
        soft_pressure_grace_ms: 60_000,
        ..StorageConfig::default()
    })?;
    f_multi.set_wall_ms(200_000);
    let db_multi = f_multi.open(OpenMode::Offline)?;
    fill_pages(&db_multi.conn, &f_multi, 480)?;
    for _ in 0..70 {
        seed_execution(
            &db_multi.conn,
            &f_multi,
            f_multi.principal,
            "succeeded",
            500_000,
            900_000,
            4_500,
        )?;
    }
    // Keep all 70 executions inside the 60 s recency grace window (age = 1 s)
    // so ordinary soft GC cannot reclaim them and batch 3 strictly proves
    // `force_hard` stayed enabled across batches 1 and 2.
    db_multi
        .conn
        .execute("UPDATE executions SET finished_at_ms = 199_000", [])?;
    let active_multi = Arc::new(AtomicUsize::new(26));
    let mut m_multi = Maintenance::new(
        &db_multi,
        Arc::clone(&active_multi),
        Arc::new(AtomicU64::new(0)),
    )?;
    assert!(m_multi.used_percent >= 85, "{}", m_multi.used_percent);
    m_multi.request_hard_reclamation();
    m_multi.run_lane(&db_multi, GcLane::Soft)?;
    assert!(
        m_multi.used_percent >= 85,
        "expected >= 85% after batch 1, got {}%",
        m_multi.used_percent
    );
    assert_eq!(
        m_multi.soft,
        SoftState::Active {
            defer_next_work: false,
            force_hard: true,
        },
        "batch 1 staying >= 85% must preserve force_hard=true for subsequent batches"
    );
    m_multi.run_lane(&db_multi, GcLane::Soft)?;
    assert!(
        m_multi.used_percent < 85,
        "expected < 85% after batch 2, got {}%",
        m_multi.used_percent
    );
    assert_eq!(
        m_multi.soft,
        SoftState::Active {
            defer_next_work: false,
            force_hard: true,
        },
        "batch 2 crossing < 85% while still projected hard must keep force_hard=true"
    );
    m_multi.run_lane(&db_multi, GcLane::Soft)?;
    let remaining_multi: i64 = db_multi.conn.query_row(
        "SELECT COUNT(*) FROM executions WHERE sealed_result_blob IS NOT NULL",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(
        remaining_multi, 0,
        "batch 3 must reclaim remaining ungraced blobs without latching Exhausted"
    );
    assert!(
        !matches!(m_multi.soft, SoftState::Exhausted { .. }),
        "unexpected Exhausted state after reclaiming ungraced blobs: {:?}",
        m_multi.soft
    );
    Ok(())
}

#[tokio::test]
async fn active_execution_reserve_keeps_node_revocation_within_page_budget() -> TestResult {
    let f = Fixture::create(StorageConfig {
        max_page_count: 300,
        ..StorageConfig::default()
    })?;
    let (handle, runtime) = f.start()?;
    let mut admitted = 0usize;
    let mut stopped_on_pressure = false;
    for _ in 0..512 {
        match handle.invoke(f.request(RequestId::new())).await {
            Ok(_) => admitted += 1,
            Err(WriteError::Storage(StorageError::StoragePressure)) => {
                stopped_on_pressure = true;
                break;
            }
            Err(other) => return Err(format!("unexpected invoke error: {other}").into()),
        }
    }
    assert!(admitted > 0, "expected at least one admitted execution");
    assert!(
        stopped_on_pressure,
        "admission must stop with StoragePressure before active settlements can exhaust max_page_count"
    );

    let revoked = handle
        .revoke_node(efferian_protocol::ActorId::Principal(f.principal), f.node)
        .await?;
    assert!(
        revoked.is_some(),
        "revoke_node must succeed using reserved headroom"
    );

    let active: i64 = handle
        .read_snapshot(|conn| {
            Ok::<_, StorageError>(conn.query_row(
                "SELECT COUNT(*) FROM executions WHERE state IN ('accepted', 'running')",
                [],
                |row| row.get(0),
            )?)
        })
        .await?;
    assert_eq!(active, 0, "no active executions may remain stranded");
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn rejected_storage_pressure_batch_leaves_wal_and_data_version_unchanged() -> TestResult {
    let f = Fixture::create(StorageConfig {
        max_page_count: 300,
        ..StorageConfig::default()
    })?;
    let db = f.open(OpenMode::Serve)?;
    fill_pages(&db.conn, &f, 190)?;
    let (handle, runtime) = db.start_runtime()?;
    let ro = Connection::open_with_flags(
        f.dir.join("hub.sqlite3"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let wal_path = f.dir.join("hub.sqlite3-wal");
    let wal_len = || -> u64 { std::fs::metadata(&wal_path).map_or(0, |m| m.len()) };
    let data_version = || -> Result<i64, rusqlite::Error> {
        ro.query_row("PRAGMA data_version", [], |row| row.get(0))
    };

    let wal_before = wal_len();
    let ver_before = data_version()?;
    // Each call enters the savepoint, dirties ~45 SQLite pages via INSERT, and
    // then fails the post-write page-budget check with StoragePressure. Rolling
    // back the outer transaction must leave both the WAL and PRAGMA data_version
    // untouched.
    for _ in 0..8 {
        let (entered, observed) = tokio::sync::oneshot::channel();
        let denied = handle
            .execute_work(45 * PAGE_SIZE as usize, move |tx| {
                tx.write_catalog(
                    CatalogWrite::Revision {
                        definition_bytes: 2,
                        new_tool: true,
                    },
                    |tx| {
                        tx.conn().execute(
                            "INSERT INTO accounts(account_id, slug, owner_principal_id, visibility, kind,
                                                  sealed_secret_blob, created_at_ms, updated_at_ms)
                             SELECT 'extra', 'extra', owner_principal_id, 'shared', 'secret_kv',
                                    zeroblob(?1), 0, 0 FROM accounts WHERE slug = 'pressure'",
                            [45 * PAGE_SIZE],
                        )?;
                        let _ = entered.send(());
                        Ok(())
                    },
                )?;
                Ok::<_, WriteTxError<std::convert::Infallible>>(())
            })
            .await;
        assert!(matches!(
            denied,
            Err(WriteError::Storage(StorageError::StoragePressure))
        ));
        observed
            .await
            .map_err(|_| "expected savepoint write before StoragePressure rollback")?;
    }
    assert_eq!(
        wal_len(),
        wal_before,
        "post-write savepoint rollbacks under StoragePressure must not append pages to WAL"
    );
    assert_eq!(
        data_version()?,
        ver_before,
        "post-write savepoint rollbacks under StoragePressure must not bump PRAGMA data_version"
    );
    drop(ro);
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn reclamation_request_latches_scheduled_gc_and_slug_only_overflow_does_not_wake_gc()
-> TestResult {
    let f = Fixture::create(StorageConfig {
        max_catalog_slugs: 1, // Fixture already has 1 tool slug ('example').
        ..StorageConfig::default()
    })?;
    let db = f.open(OpenMode::Offline)?;
    let mut maintenance = Maintenance::new(
        &db,
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicU64::new(0)),
    )?;
    // First request_reclamation enqueues scheduled GC; a repeat while latched must NOT
    // re-enqueue another 7 IMMEDIATE transactions until pressure clears or hard-escalates.
    maintenance.request_reclamation();
    let queued_first = maintenance.scheduled_steps.len();
    assert!(queued_first > 0);
    maintenance.scheduled_steps.clear();
    maintenance.request_reclamation();
    assert_eq!(
        maintenance.scheduled_steps.len(),
        0,
        "repeated request_reclamation must stay latched until reclamation progresses"
    );
    // Escalating via request_hard_reclamation DOES enqueue scheduled reclamation even when latched.
    maintenance.request_hard_reclamation();
    assert!(!maintenance.scheduled_steps.is_empty());
    drop(db);

    // Slug-only overflow must NOT trigger catalog_wake (reclamation cannot free slugs).
    let (handle, runtime) = f.start()?;
    assert!(!handle.catalog_wake.has_changed()?);
    let denied = handle
        .execute_work(64, |tx| {
            tx.write_catalog(
                CatalogWrite::Revision {
                    definition_bytes: 10,
                    new_tool: true,
                },
                |_| Ok(()),
            )?;
            Ok::<_, WriteTxError<std::convert::Infallible>>(())
        })
        .await;
    assert!(matches!(
        denied,
        Err(WriteError::Storage(StorageError::StoragePressure))
    ));
    assert!(
        !handle.catalog_wake.has_changed()?,
        "slug-only overflow must not wake catalog GC"
    );
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[test]
fn purge_lane_reclaiming_grants_clears_pressure_latch_and_wakes_catalog_gc() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let db = f.open(OpenMode::Serve)?;
    let conn = &db.conn;
    let agent = PrincipalId::new_agent();
    let principal = agent.to_string();
    let profile = ProfileId::new().to_string();
    let upstream = UpstreamId::new().to_string();
    conn.execute(
        "INSERT INTO principals(principal_id, kind, name, managed_by_principal_id, disabled_at_ms, created_at_ms, updated_at_ms)
         VALUES (?1, 'agent', '~purging:agent', ?2, -1, 0, 0)",
        params![principal, f.principal.to_string()],
    )?;
    conn.execute(
        "INSERT INTO profiles(profile_id, slug, last_edition_id, last_version, disabled_at_ms, created_at_ms, updated_at_ms)
         VALUES (?1, 'archived-purge', ?2, 1, 0, 0, 0)",
        params![profile, EditionId::new().to_string()],
    )?;
    conn.execute(
        "INSERT INTO upstreams(upstream_id, slug, url, registration_mode, created_at_ms, updated_at_ms)
         VALUES (?1, 'purge-up', 'https://example.test', 'streamable_http', 0, 0)",
        [&upstream],
    )?;
    conn.execute(
        "INSERT INTO grants(grant_id, principal_id, profile_id, follow, upstream_id, capability, created_by, created_at_ms)
         VALUES (?1, ?2, ?3, 1, ?4, 'invoke', ?2, 0)",
        params![GrantId::new().to_string(), principal, profile, upstream],
    )?;
    conn.execute(
        "UPDATE hub_meta SET gc_purging_principal_id = ?1 WHERE id = 1",
        [&principal],
    )?;

    let mut maintenance = Maintenance::new(
        &db,
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicU64::new(0)),
    )?;
    let mut wake = maintenance.catalog_wake.subscribe();
    let bytes_before = maintenance.catalog.bytes;

    // Latch `catalog_pressure_seen` and clear pending flags so only GcLane::Purge
    // reclaiming the grant can clear the latch and wake catalog GC.
    maintenance.request_reclamation();
    maintenance.scheduled_steps.clear();
    maintenance.catalog_pending = false;
    let _ = wake.borrow_and_update();
    maintenance.request_reclamation();
    assert!(
        maintenance.scheduled_steps.is_empty(),
        "pressure latch must remain active before Purge reclaims bytes"
    );
    assert!(!wake.has_changed()?);

    maintenance.tick(&db, Duration::ZERO, false)?;
    assert!(
        maintenance.catalog.bytes < bytes_before,
        "GcLane::Purge must reduce catalog bytes when deleting grants"
    );
    assert!(
        !maintenance.catalog_pressure_seen,
        "GcLane::Purge must clear catalog_pressure_seen after reclaiming grant bytes"
    );
    assert!(
        wake.has_changed()?,
        "GcLane::Purge must wake catalog GC when grant bytes are reclaimed"
    );
    maintenance.request_reclamation();
    assert!(
        !maintenance.scheduled_steps.is_empty(),
        "cleared pressure latch must allow subsequent reclamation requests"
    );
    Ok(())
}
