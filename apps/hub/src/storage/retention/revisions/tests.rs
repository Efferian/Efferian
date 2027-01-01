use std::time::Duration;

use efferian_protocol::EditionId;
use futures_util::poll;
use tokio::sync::oneshot;

use super::*;
use crate::storage::{
    DAY_MS, OpenMode, ShutdownReport, StorageConfig, WriteError, WriteTxError,
    retention::tests::{check, edition, execution, revisions},
    tests::{Fixture, TestResult, pause_writer},
};

fn referenced(conn: &Connection, keys: &[Revision]) -> Result<u32, StorageError> {
    let mut after = 0;
    let mut refs = HashSet::new();
    let mut held = 0;
    loop {
        let page = pre_scan_page(conn, after)?;
        if page.rows.is_empty() {
            return Ok(held);
        }
        held |= scan_page_rows(page.rows, &mut refs, Some(keys))?;
        after = page.last_rowid;
        if !page.has_more {
            return Ok(held);
        }
    }
}

type Gate = (oneshot::Sender<()>, oneshot::Receiver<()>);

impl StorageHandle {
    /// Pause a real collection pass on both sides of the snapshot so tests
    /// can race a publication with registration and finalization separately.
    pub(crate) async fn gated_revision_sweep(
        &self,
        cutoff: i64,
        (registered, start_read): Gate,
        (ready, release): Gate,
    ) -> TestResult {
        let page = self
            .read_snapshot(move |conn| {
                candidates(conn, cutoff, (i64::MIN, String::new(), 0), &HashSet::new())
            })
            .await?
            .ok_or("no revision candidates")?;
        assert_eq!(page.keys.len(), 2);
        let ticket = self
            .gc_work(page.keys.len() * size_of::<Revision>(), move |tx| {
                tx.register_revisions(page.keys)
            })
            .await?;
        registered.send(()).map_err(|()| "sweep caller stopped")?;
        start_read.await?;
        let keys = Arc::clone(&ticket.keys);
        let held = self
            .read_snapshot(move |conn| referenced(conn, &keys))
            .await?;
        assert_eq!(held, 0);
        ready.send(()).map_err(|()| "sweep caller stopped")?;
        release.await?;
        let page_bytes: usize = page.costs.iter().sum();
        self.gc_work(page_bytes, move |tx| tx.remove_revisions(ticket, held))
            .await?;
        Ok(())
    }
}

#[tokio::test]
async fn stale_completions_dropped_scans_and_rolled_back_marks_cannot_control_a_sweep() -> TestResult
{
    let f = Fixture::create(StorageConfig::default())?;
    let db = f.open(OpenMode::Serve)?;
    revisions(&db.conn, &f, 3)?;
    f.set_wall_ms(DAY_MS);
    let (storage, runtime) = db.start_runtime()?;
    let keys = [0, 1, 2].map(|offset| (f.tool, NonZeroU64::MIN.saturating_add(offset)));
    let start = || storage.gc_work(128, move |tx| tx.register_revisions(keys.to_vec()));
    let abandoned = start().await?;
    let weak = Arc::downgrade(&abandoned.keys);
    drop(abandoned);
    assert!(weak.upgrade().is_none());
    let old = start().await?;
    let fresh = start().await?;
    assert!(fresh.number > old.number);
    storage
        .gc_work(0, move |tx| tx.remove_revisions(old, 0))
        .await?;
    check(&storage, &[1, 2, 3], &[]).await?;

    // A fatal neighbor must discard every mark from the aborted batch.
    let (release, anchor) = pause_writer(&storage).await?;
    let mut rolled_back = std::pin::pin!(storage.gc_work(0, move |tx| {
        tx.mark_published([keys[0]]);
        Ok(())
    }));
    let mut fatal = std::pin::pin!(storage.gc_work(0, |tx| {
        tx.conn()
            .execute_batch("INSERT INTO missing_table VALUES(1)")?;
        Ok(())
    }));
    assert!(poll!(rolled_back.as_mut()).is_pending());
    assert!(poll!(fatal.as_mut()).is_pending());
    release.send(()).map_err(|()| "writer stopped")?;
    anchor.await?;
    assert!(matches!(
        rolled_back.await,
        Err(WriteError::PreCommitAborted)
    ));
    assert!(matches!(fatal.await, Err(WriteError::PreCommitAborted)));

    // A local failure discards only its own marks, even with a later
    // successful publication in the very same writer batch.
    let (release, anchor) = pause_writer(&storage).await?;
    let mut local = std::pin::pin!(storage.execute_work(0, move |tx| {
        tx.mark_published([keys[1]]);
        Err::<(), _>(WriteTxError::Domain("rollback"))
    }));
    let mut commit = std::pin::pin!(storage.gc_work(0, move |tx| {
        tx.mark_published([keys[2]]);
        Ok(())
    }));
    let mut finish = std::pin::pin!(storage.gc_work(0, move |tx| tx.remove_revisions(fresh, 0)));
    assert!(poll!(local.as_mut()).is_pending());
    assert!(poll!(commit.as_mut()).is_pending());
    assert!(poll!(finish.as_mut()).is_pending());
    release.send(()).map_err(|()| "writer stopped")?;
    anchor.await?;
    assert!(matches!(local.await, Err(WriteError::Domain("rollback"))));
    commit.await?;
    finish.await?;
    check(&storage, &[3], &[]).await?;
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn overflow_bodies_bound_the_page_and_new_execution_holds_its_exact_version() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let db = f.open(OpenMode::Serve)?;
    revisions(&db.conn, &f, 20)?;
    let raw: String = db.conn.query_row(
        "SELECT definition_json FROM tool_revisions WHERE version = 1",
        [],
        |row| row.get(0),
    )?;
    let mut definition: serde_json::Value = serde_json::from_str(&raw)?;
    definition["description"] = "x".repeat(250_000).into();
    let body = String::from_utf8(efferian_protocol::canonical_json_bytes(&definition)?)?;
    assert!(body.len() < MAX_API_BODY_BYTES);
    db.conn.execute(
        "UPDATE tool_revisions SET definition_json = ?1, definition_digest = ?2 WHERE version > 1",
        params![body, efferian_protocol::sha256_hex(body.as_bytes())],
    )?;
    let page = candidates(
        &db.conn,
        DAY_MS,
        (i64::MIN, String::new(), 0),
        &HashSet::new(),
    )?
    .ok_or("missing first candidate page")?;
    let page_bytes: usize = page.costs.iter().sum();
    assert!(page_bytes <= MAX_WORK_BYTES && page_bytes + body.len() > MAX_WORK_BYTES);
    assert!(page.keys.len() < 20);
    assert_eq!(page.cursor.2 as usize, page.keys.len());
    let last = candidates(&db.conn, DAY_MS, page.cursor, &HashSet::new())?
        .ok_or("missing remaining candidate page")?;
    assert_eq!(last.keys.len() + page.keys.len(), 20);
    f.set_wall_ms(DAY_MS);
    let (storage, runtime) = db.start_runtime()?;
    let ticket = storage
        .gc_work(4096, move |tx| tx.register_revisions(page.keys))
        .await?;
    let keys = Arc::clone(&ticket.keys);
    let held = storage
        .read_snapshot(move |conn| referenced(conn, &keys))
        .await?;
    assert_eq!(held, 0);
    let mut request = f.request(efferian_protocol::RequestId::new());
    request.deadline_at_ms += DAY_MS;
    storage.invoke(request).await?;
    storage
        .gc_work(page_bytes, move |tx| tx.remove_revisions(ticket, held))
        .await?;
    let expected = [
        vec![1],
        last.keys.iter().map(|(_, version)| version.get()).collect(),
    ]
    .concat();
    check(&storage, &expected, &[]).await?;
    storage.collect_catalog(DAY_MS).await?;
    check(&storage, &[1], &[]).await?;
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn published_revisions_are_skipped_by_prescan_without_writer_noop_turns() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let db = f.open(OpenMode::Serve)?;
    let tx = db.conn.unchecked_transaction()?;
    revisions(&tx, &f, 8)?;
    let (_, active) = edition(&tx, &f, "active", &[1, 2, 3, 4, 5, 6, 7, 8], None)?;
    tx.commit()?;
    f.set_wall_ms(DAY_MS);
    let (storage, runtime) = db.start_runtime()?;
    // Pause the writer BEFORE calling collect_catalog: completing Ok(()) while
    // the writer is blocked strictly proves zero gc_work turns were submitted.
    let (release, anchor) = pause_writer(&storage).await?;
    tokio::time::timeout(Duration::from_secs(5), storage.collect_catalog(DAY_MS)).await??;
    release.send(()).map_err(|_| "writer stopped")?;
    anchor.await?;
    check(&storage, &[1, 2, 3, 4, 5, 6, 7, 8], &[active]).await?;
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn incremental_prescan_protects_newly_published_edition_across_batches() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let db = f.open(OpenMode::Serve)?;
    let tx = db.conn.unchecked_transaction()?;
    revisions(&tx, &f, 4)?;
    let (_, _ed1) = edition(&tx, &f, "first", &[1], None)?;
    tx.commit()?;
    let (storage, runtime) = db.start_runtime()?;

    let (last_rowid, known_refs, held0) = storage
        .scan_editions_since(0, Arc::new(HashSet::new()), None)
        .await?;
    assert!(last_rowid > 0);
    assert_eq!(known_refs.len(), 1);
    assert_eq!(held0, 0);

    // Publish a second edition AFTER the initial pre-scan: `scan_editions_since`
    // must scan only `rowid > last_rowid` and mark revision 3 held.
    let tool = f.tool;
    let principal = f.principal;
    let history = f.history_id;
    storage
        .execute_work(4096, move |tx| {
            let pid = efferian_protocol::ProfileId::new();
            let ed2 = EditionId::new();
            let bindings = serde_json::to_string(&[serde_json::json!({
                "public_name": "t3",
                "execution_mode": "auto",
                "tool_id": tool,
                "tool_version": 3,
                "definition_digest": "a".repeat(64),
            })])
            .map_err(|_| StorageError::InvalidDatabase("json"))?;
            tx.conn().execute(
                "INSERT INTO profiles(profile_id, slug, active_edition_id, last_edition_id, last_version, created_at_ms, updated_at_ms)
                 VALUES (?1, 'second', ?2, ?2, 1, 0, 0)",
                params![pid.to_string(), ed2.to_string()],
            )?;
            tx.conn().execute(
                "INSERT INTO profile_editions(edition_id, profile_id, history_id, version, discovery_mode, published_by, published_at_ms, bindings_json, dependencies_json)
                 VALUES (?1, ?2, ?3, 1, 'full', ?4, 0, ?5, '{\"static_accounts\":[],\"selected_upstreams\":[]}')",
                params![
                    ed2.to_string(),
                    pid.to_string(),
                    history.to_string(),
                    principal.to_string(),
                    bindings,
                ],
            )?;
            Ok::<_, WriteTxError<std::convert::Infallible>>(())
        })
        .await?;

    let keys = Arc::new(
        [1, 2, 3]
            .map(|offset| (f.tool, NonZeroU64::MIN.saturating_add(offset)))
            .to_vec(),
    );
    let (next_rowid, known_refs, held) = storage
        .scan_editions_since(last_rowid, known_refs, Some(Arc::clone(&keys)))
        .await?;
    assert!(next_rowid > last_rowid);
    assert_eq!(held, 1 << 1);
    assert!(known_refs.contains(&keys[1]));

    // Next batch with no new editions is an O(1) seek returning 0 rows and held = 0.
    let (final_rowid, _, held_again) = storage
        .scan_editions_since(next_rowid, known_refs, Some(keys))
        .await?;
    assert_eq!(final_rowid, next_rowid);
    assert_eq!(held_again, 0);
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn prescan_paginates_by_rows_and_bytes_checks_plans_and_fails_closed() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let db = f.open(OpenMode::Serve)?;

    // Verify EXPLAIN QUERY PLAN for HAS_EXPIRED_CANDIDATES and PRE_SCAN_PAGE:
    // uses target indexes/PK with zero TEMP B-TREE.
    let plan_of = |sql: &str, params: &[&dyn rusqlite::ToSql]| -> Result<String, rusqlite::Error> {
        let mut stmt = db.conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
        let steps: Vec<String> = stmt
            .query_map(params, |row| row.get(3))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(steps.join(" | "))
    };
    let fast_plan = plan_of(HAS_EXPIRED_CANDIDATES, &[&DAY_MS])?;
    assert!(
        fast_plan.contains("idx_tool_revisions_stage") && fast_plan.contains("idx_executions_tool"),
        "{fast_plan}"
    );
    assert!(!fast_plan.contains("TEMP B-TREE"), "{fast_plan}");
    let page_plan = plan_of(
        PRE_SCAN_PAGE,
        &[&0_i64, &(GC_ROWS as i64), &(MAX_API_BODY_BYTES as i64)],
    )?;
    assert!(
        page_plan.contains("INTEGER PRIMARY KEY") || page_plan.contains("rowid"),
        "{page_plan}"
    );
    assert!(!page_plan.contains("TEMP B-TREE"), "{page_plan}");

    // `has_expired_candidates`: false when unexpired or execution-held, true when eligible.
    db.conn.execute(
        "UPDATE tool_revisions SET stage_expires_at_ms = ?1",
        [DAY_MS],
    )?;
    assert!(!has_expired_candidates(&db.conn, DAY_MS - 1)?);
    let exec_id = execution(&db.conn, &f, 1, None)?;
    assert!(!has_expired_candidates(&db.conn, DAY_MS)?);
    db.conn.execute(
        "DELETE FROM executions WHERE execution_id = ?1",
        [exec_id.to_string()],
    )?;
    revisions(&db.conn, &f, 5)?;
    assert!(has_expired_candidates(&db.conn, DAY_MS)?);

    // Row-count pagination (> GC_ROWS = 32): 35 editions split into 32 + 3 with
    // exact has_more flags (zero wasted trailing snapshot).
    let tx = db.conn.unchecked_transaction()?;
    for idx in 0..(GC_ROWS + 3) {
        let slug = format!("row-page-{idx}");
        let version = if idx == GC_ROWS + 2 { 2 } else { 1 };
        edition(&tx, &f, &slug, &[version], None)?;
    }
    tx.commit()?;
    let page1 = pre_scan_page(&db.conn, 0)?;
    assert_eq!(page1.rows.len(), GC_ROWS);
    assert!(page1.has_more);
    let page2 = pre_scan_page(&db.conn, page1.last_rowid)?;
    assert_eq!(page2.rows.len(), 3);
    assert!(!page2.has_more);

    // Byte-budget split (> PRE_SCAN_PAGE_BYTES = 512 KiB): 3 editions with ~210 KiB
    // bindings_json split into 2 + 1 without skipping or duplicating any row, and
    // `collect_revisions` keeps revision 3 referenced on page 2 while reclaiming 4 & 5.
    let big_start = page2.last_rowid;
    let pad_name = |v: u64, count: usize| -> Result<String, serde_json::Error> {
        let items: Vec<_> = (0..count)
            .map(|i| {
                serde_json::json!({
                    "public_name": format!("tool_{i:04}_{}", "a".repeat(48)),
                    "execution_mode": "auto",
                    "tool_id": f.tool,
                    "tool_version": v,
                    "definition_digest": "b".repeat(64),
                })
            })
            .collect();
        serde_json::to_string(&items)
    };
    let big_a = pad_name(1, 950)?;
    let big_b = pad_name(2, 950)?;
    let big_c = pad_name(3, 950)?;
    assert!(big_a.len() > 180 * 1024 && big_a.len() < MAX_API_BODY_BYTES);
    assert!(big_a.len() + big_b.len() <= PRE_SCAN_PAGE_BYTES);
    assert!(big_a.len() + big_b.len() + big_c.len() > PRE_SCAN_PAGE_BYTES);
    let tx = db.conn.unchecked_transaction()?;
    for (slug, body) in [("big-a", &big_a), ("big-b", &big_b), ("big-c", &big_c)] {
        let (_, ed) = edition(&tx, &f, slug, &[1], None)?;
        tx.execute(
            "UPDATE profile_editions SET bindings_json = ?1 WHERE edition_id = ?2",
            params![body, ed.to_string()],
        )?;
    }
    tx.commit()?;
    let bp1 = pre_scan_page(&db.conn, big_start)?;
    assert_eq!(bp1.rows.len(), 2);
    assert!(bp1.has_more);
    let bp2 = pre_scan_page(&db.conn, bp1.last_rowid)?;
    assert_eq!(bp2.rows.len(), 1);
    assert!(!bp2.has_more);

    f.set_wall_ms(DAY_MS);
    let (storage, runtime) = db.start_runtime()?;
    storage.collect_catalog(DAY_MS).await?;
    let remaining: Vec<u64> = storage
        .read_snapshot(|conn| {
            let mut stmt = conn.prepare("SELECT version FROM tool_revisions ORDER BY version")?;
            let rows = stmt
                .query_map([], |row| row.get(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, StorageError>(rows)
        })
        .await?;
    assert_eq!(remaining, vec![1, 2, 3]);
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));

    // Oversized bindings_json on a later page fails closed end-to-end in
    // `collect_catalog` without deleting an eligible unreferenced revision.
    let db = f.open(OpenMode::Serve)?;
    crate::storage::tests::seed_revision(
        &db.conn,
        f.tool,
        6,
        crate::storage::tests::command(vec![f.node], None),
    )?;
    db.conn.execute("UPDATE tools SET last_version = 6", [])?;
    db.conn.execute(
        "UPDATE tool_revisions SET stage_expires_at_ms = ?1 WHERE version = 6",
        [DAY_MS],
    )?;
    let oversized = "x".repeat(MAX_API_BODY_BYTES + 1);
    db.conn.execute(
        "UPDATE profile_editions SET bindings_json = ?1 WHERE rowid = ?2",
        params![oversized, bp2.last_rowid],
    )?;
    assert!(matches!(
        pre_scan_page(&db.conn, bp1.last_rowid),
        Err(StorageError::InvalidDatabase("oversized edition bindings"))
    ));
    let (storage, runtime) = db.start_runtime()?;
    assert!(matches!(
        storage.collect_catalog(DAY_MS).await,
        Err(WriteError::Storage(StorageError::InvalidDatabase(
            "oversized edition bindings"
        )))
    ));
    let preserved: Vec<u64> = storage
        .read_snapshot(|conn| {
            let mut stmt = conn.prepare("SELECT version FROM tool_revisions ORDER BY version")?;
            let rows = stmt
                .query_map([], |row| row.get(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, StorageError>(rows)
        })
        .await?;
    assert_eq!(preserved, vec![1, 2, 3, 6]);
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));

    // Positional JSON arrays inside `bindings_json` must fail closed just like `RawEdition::decode`.
    let positional = serde_json::to_vec(&serde_json::json!([[
        "p",
        null,
        false,
        "auto",
        15000,
        f.tool,
        1,
        "0".repeat(64)
    ]]))?;
    assert!(matches!(
        scan_edition_bindings(&positional, |_| {}),
        Err(StorageError::InvalidDatabase("invalid edition bindings"))
    ));
    Ok(())
}
