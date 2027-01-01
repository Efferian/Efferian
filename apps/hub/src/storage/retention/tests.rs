use std::time::Duration;

use efferian_protocol::{EditionId, ExecutionId, ProfileId, RequestId};
use rusqlite::{Connection, params};
use serde_json::json;

use super::*;
use crate::storage::{
    CatalogWrite, DAY_MS, OpenMode, ShutdownReport, StorageConfig,
    catalog::CatalogUsage,
    tests::{Fixture, TestResult, command, seed_revision},
};

pub(super) fn revisions(conn: &Connection, f: &Fixture, count: u64) -> TestResult {
    for version in 2..=count {
        seed_revision(conn, f.tool, version, command(vec![f.node], None))?;
    }
    conn.execute("UPDATE tools SET last_version = ?1", [count])?;
    conn.execute(
        "UPDATE tool_revisions SET stage_expires_at_ms = ?1",
        [DAY_MS],
    )?;
    Ok(())
}

pub(super) fn edition(
    conn: &Connection,
    f: &Fixture,
    slug: &str,
    versions: &[u64],
    expiry: Option<i64>,
) -> TestResult<(ProfileId, EditionId)> {
    let profile = ProfileId::new();
    let edition = EditionId::new();
    let bindings: Vec<_> = versions.iter().map(|version| json!({
        "tool_id": f.tool, "tool_version": version, "definition_digest": f.definition_digest,
        "public_name": format!("example_{version}"), "execution_mode": "auto",
        "inline_wait_ms": 15000, "curated_featured": false,
        "description_override": "café"
    })).collect();
    conn.execute(
        "INSERT INTO profiles(profile_id, slug, active_edition_id, last_edition_id, last_version,
                               disabled_at_ms, created_at_ms, updated_at_ms)
         VALUES (?1, ?2, CASE WHEN ?4 THEN NULL ELSE ?3 END, ?3, 1, CASE WHEN ?4 THEN 0 END, 0, 0)",
        params![
            profile.to_string(),
            slug,
            edition.to_string(),
            expiry.is_some()
        ],
    )?;
    conn.execute(
        r#"INSERT INTO profile_editions(edition_id, profile_id, history_id, version, discovery_mode,
                 published_by, published_at_ms, archive_expires_at_ms, bindings_json, dependencies_json)
           VALUES (?1, ?2, ?3, 1, 'full', ?4, 0, ?5, ?6, '{"static_accounts":[],"selected_upstreams":[]}')"#,
        params![edition.to_string(), profile.to_string(), f.history_id.to_string(),
                f.principal.to_string(), expiry, serde_json::to_string(&bindings)?],
    )?;
    Ok((profile, edition))
}

pub(super) fn execution(
    conn: &Connection,
    f: &Fixture,
    version: u64,
    pair: Option<(ProfileId, EditionId)>,
) -> TestResult<ExecutionId> {
    let id = ExecutionId::new();
    conn.execute(
        "INSERT INTO executions(execution_id, invoke_kind, origin_history_id, request_id, request_digest,
            caller_principal_id, caller_token_id, tool_id, tool_version, public_name, executor_kind, node_id,
            node_session_epoch, state, deadline_at_ms, created_at_ms, finished_at_ms, result_expires_at_ms,
            expires_at_ms, profile_id, edition_id)
         VALUES (?1, ?2, ?3, ?4, 'digest', ?5, ?6, ?7, ?8, 'example', 'node', ?9,
                 1, 'failed', 0, 0, 0, 0, ?10, ?11, ?12)",
        params![id.to_string(), if pair.is_some() { "profile" } else { "tool_test" },
            f.history_id.to_string(), RequestId::new().to_string(), f.principal.to_string(),
            f.token.to_string(), f.tool.to_string(), version, f.node.to_string(), i64::MAX,
            pair.map(|(p,_)| p.to_string()), pair.map(|(_,e)| e.to_string())],
    )?;
    Ok(id)
}

pub(super) async fn check(
    storage: &StorageHandle,
    versions: &[u64],
    editions: &[EditionId],
) -> TestResult {
    let (bodies, mut ids) = storage
        .read_snapshot(|conn| {
            let versions = conn
                .prepare("SELECT version FROM tool_revisions ORDER BY version")?
                .query_map([], |row| row.get::<_, u64>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let ids = conn
                .prepare("SELECT edition_id FROM profile_editions")?
                .query_map([], |row| crate::storage::id::<EditionId>(row, 0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, StorageError>((versions, ids))
        })
        .await?;
    assert_eq!(bodies, versions);
    ids.sort_unstable();
    let mut expected = editions.to_vec();
    expected.sort_unstable();
    assert_eq!(ids, expected);
    storage
        .gc_work(0, |tx| {
            assert_eq!(tx.catalog, CatalogUsage::read(tx.conn())?);
            Ok(())
        })
        .await?;
    Ok(())
}

#[tokio::test]
async fn expiry_is_inclusive_but_all_editions_and_terminal_work_hold_revisions() -> TestResult {
    let f = Fixture::create(StorageConfig {
        event_ttl_ms: 40 * DAY_MS,
        ..StorageConfig::default()
    })?;
    let db = f.open(OpenMode::Serve)?;
    let tx = db.conn.unchecked_transaction()?;
    revisions(&tx, &f, 4)?;
    let archived = edition(&tx, &f, "archived", &[1], Some(30 * DAY_MS))?;
    let active = edition(&tx, &f, "active", &[1], None)?;
    let reached = edition(&tx, &f, "reached", &[4], None)?;
    let call = execution(&tx, &f, 1, Some(archived))?;
    let test = execution(&tx, &f, 3, None)?;
    tx.commit()?;
    let (storage, runtime) = db.start_runtime()?;
    let publisher = f.principal;
    storage
        .gc_work(0, move |tx| {
            tx.append_event(
                efferian_protocol::ActorId::Principal(publisher),
                efferian_protocol::Event::ProfilePublished(reached.0),
            )?;
            tx.conn().execute(
                "UPDATE profile_editions SET archive_expires_at_ms = ?1 WHERE edition_id = ?2",
                params![30 * DAY_MS, reached.1.to_string()],
            )?;
            tx.conn().execute(
                "UPDATE profiles SET active_edition_id = NULL, disabled_at_ms = 0 WHERE profile_id = ?1",
                [reached.0.to_string()],
            )?;
            Ok(())
        })
        .await?;
    let both = [archived.1, active.1, reached.1];
    let remaining = [1, 3, 4];
    for (time, versions) in [
        (DAY_MS - 1, [1, 2, 3, 4].as_slice()),
        (DAY_MS, remaining.as_slice()),
        (DAY_MS + 1, &remaining),
        (30 * DAY_MS - 1, &remaining),
    ] {
        f.set_wall_ms(time);
        storage.collect_catalog(time).await?;
        check(&storage, versions, &both).await?;
    }
    f.set_wall_ms(30 * DAY_MS);
    storage.collect_catalog(30 * DAY_MS).await?;
    check(&storage, &[1, 3], &[archived.1, active.1]).await?;
    let events = storage.read_events(None, None, 10).await?;
    assert_eq!(events.items.len(), 1);
    assert_eq!(events.items[0].auth.edition_id, Some(reached.1));

    // A terminal row protects both the edition and its revision. Dropping
    // metadata frees the edition, but a second profile still needs the code.
    storage
        .gc_work(0, move |tx| {
            for id in [call, test] {
                tx.conn().execute(
                    "DELETE FROM executions WHERE execution_id = ?1",
                    [id.to_string()],
                )?;
            }
            Ok(())
        })
        .await?;
    f.set_wall_ms(30 * DAY_MS + 1);
    storage.collect_catalog(30 * DAY_MS + 1).await?;
    check(&storage, &[1], &[active.1]).await?;
    assert_eq!(storage.status_snapshot().await?.access_revision, 0);
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));

    let db = f.open(OpenMode::Serve)?;
    assert_eq!(
        db.conn.query_row(
            "SELECT last_version FROM tools WHERE slug = 'example'",
            [],
            |r| r.get::<_, u64>(0)
        )?,
        4
    );
    assert_eq!(
        db.conn.query_row(
            "SELECT last_edition_id FROM profiles WHERE slug = 'archived'",
            [],
            |r| r.get::<_, String>(0)
        )?,
        archived.1.to_string()
    );
    let (storage, runtime) = db.start_runtime()?;
    check(&storage, &[1], &[active.1]).await?;
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn recovery_keeps_expired_catalog_bodies() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let db = f.open(OpenMode::Serve)?;
    revisions(&db.conn, &f, 2)?;
    let (_, old) = edition(&db.conn, &f, "archived", &[1], Some(DAY_MS))?;
    db.conn
        .execute("UPDATE hub_meta SET mode = 'recovery'", [])?;
    drop(db);
    f.set_wall_ms(DAY_MS);
    let (storage, runtime) = f.start()?;
    assert_eq!(storage.hub_mode(), HubMode::Recovery);
    storage.collect_catalog(DAY_MS).await?;
    check(&storage, &[1, 2], &[old]).await?;
    assert!(!storage.catalog_wake.has_changed()?);
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn startup_pressure_and_periodic_wakes_advance_beyond_a_full_protected_page() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let db = f.open(OpenMode::Serve)?;
    let tx = db.conn.unchecked_transaction()?;
    revisions(&tx, &f, 34)?;
    let versions: Vec<_> = (1..=32).collect();
    let active = edition(&tx, &f, "holds", &versions, None)?;
    let test = execution(&tx, &f, 34, None)?;
    let good: String = tx.query_row("SELECT bindings_json FROM profile_editions", [], |row| {
        row.get(0)
    })?;
    tx.execute(
        "UPDATE profile_editions SET bindings_json = '[{\"tool_id\":null}]'",
        [],
    )?;
    tx.commit()?;
    f.set_wall_ms(DAY_MS);
    let (storage, runtime) = db.start_runtime()?;
    let gc = storage.clone();
    let worker = tokio::spawn(async move { gc.run_catalog_gc().await });
    tokio::time::timeout(Duration::from_secs(5), async {
        while storage.gc_error_count() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    check(&storage, &(1..=34).collect::<Vec<_>>(), &[active.1]).await?;

    storage
        .gc_work(0, move |tx| {
            tx.conn()
                .execute("UPDATE profile_editions SET bindings_json = ?1", [good])?;
            tx.reload_catalog_usage()?;
            Ok(())
        })
        .await?;
    // The logical quota, long before physical pressure, must wake the worker.
    let result = storage
        .gc_work(0, |tx| {
            tx.write_catalog(
                CatalogWrite::Revision {
                    definition_bytes: tx.config.max_catalog_bytes as usize,
                    new_tool: false,
                },
                |_| {
                    Err(StorageError::InvalidDatabase(
                        "growth beyond the byte quota",
                    ))
                },
            )
        })
        .await;
    assert!(matches!(
        result,
        Err(WriteError::Storage(StorageError::StoragePressure))
    ));
    async fn wait_until_missing(storage: &StorageHandle, version: u64) -> TestResult {
        tokio::time::timeout(Duration::from_secs(5), async {
            while storage
                .read_snapshot(move |conn| {
                    Ok::<_, StorageError>(conn.query_row(
                        "SELECT EXISTS(SELECT 1 FROM tool_revisions WHERE version = ?1)",
                        [version],
                        |r| r.get::<_, bool>(0),
                    )?)
                })
                .await?
            {}
            Ok::<_, StorageError>(())
        })
        .await??;
        Ok(())
    }
    wait_until_missing(&storage, 33).await?;
    check(
        &storage,
        &[versions.as_slice(), &[34]].concat(),
        &[active.1],
    )
    .await?;

    f.set_wall_ms(DAY_MS + 60_000);
    storage
        .gc_work(0, move |tx| {
            tx.conn().execute(
                "DELETE FROM executions WHERE execution_id = ?1",
                [test.to_string()],
            )?;
            Ok(())
        })
        .await?;
    wait_until_missing(&storage, 34).await?;
    check(&storage, &versions, &[active.1]).await?;
    assert_eq!(storage.gc_error_count(), 1);
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    worker.await?;
    Ok(())
}

#[tokio::test]
async fn corrupt_token_limits_json_is_isolated_from_revision_gc_and_candidates_uses_index()
-> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let db = f.open(OpenMode::Serve)?;
    let tx = db.conn.unchecked_transaction()?;
    revisions(&tx, &f, 3)?;
    let (_, active) = edition(&tx, &f, "active", &[1], None)?;
    let (_, archived) = edition(&tx, &f, "archived", &[2], Some(DAY_MS))?;
    tx.commit()?;

    // Verify CANDIDATES query uses idx_tool_revisions_stage.
    let mut stmt = db.conn.prepare(
        "EXPLAIN QUERY PLAN
         SELECT tool_id, version, stage_expires_at_ms, octet_length(definition_json)
         FROM tool_revisions
         WHERE stage_expires_at_ms <= ?1
           AND (stage_expires_at_ms > ?2
                OR (stage_expires_at_ms = ?2 AND (tool_id > ?3 OR (tool_id = ?3 AND version > ?4))))
         ORDER BY stage_expires_at_ms, tool_id, version LIMIT 32",
    )?;
    let steps: Vec<String> = stmt
        .query_map(params![DAY_MS, i64::MIN, "", 0i64], |r| r.get(3))?
        .collect::<rusqlite::Result<_>>()?;
    assert!(
        steps.join(" | ").contains("idx_tool_revisions_stage"),
        "{steps:?}"
    );
    drop(stmt);

    // Corrupt auth_tokens.limits_json (valid JSON array passing SQLite CHECK, invalid
    // TokenLimit schema) so archive limit reduction fails, and confirm unreferenced
    // revision 3 is still collected cleanly while archived edition 2 stays held.
    db.conn
        .execute("UPDATE auth_tokens SET limits_json = '[123]'", [])?;
    f.set_wall_ms(DAY_MS);
    let (storage, runtime) = db.start_runtime()?;
    let gc_err = storage.collect_catalog(DAY_MS).await;
    assert!(gc_err.is_err());
    // Revision 3 had no edition or execution reference and MUST still be reclaimed.
    check(&storage, &[1, 2], &[active, archived]).await?;
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}
