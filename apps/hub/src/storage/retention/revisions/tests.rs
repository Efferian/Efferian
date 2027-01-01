use std::time::Duration;

use futures_util::poll;
use tokio::sync::oneshot;

use super::*;
use crate::storage::{
    DAY_MS, OpenMode, ShutdownReport, StorageConfig, WriteError, WriteTxError,
    retention::tests::{check, edition, revisions},
    tests::{Fixture, TestResult, pause_writer},
};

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
        self.gc_work(page.bytes, move |tx| tx.remove_revisions(ticket, held))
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
    assert!(page.bytes <= MAX_WORK_BYTES && page.bytes + body.len() > MAX_WORK_BYTES);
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
        .gc_work(page.bytes, move |tx| tx.remove_revisions(ticket, held))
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
    let (_, ed1) = edition(&tx, &f, "first", &[1], None)?;
    tx.commit()?;

    let (mut known_editions, mut known_refs) = pre_scan_referenced(&db.conn)?;
    assert_eq!(known_editions.len(), 1);
    assert!(known_editions.contains(&ed1));
    assert_eq!(known_refs.len(), 1);

    // Publish a second edition AFTER pre_scan_referenced: referenced_new must
    // parse only the new edition and mark revision 3 held without touching ed1.
    let tx = db.conn.unchecked_transaction()?;
    let (_, ed2) = edition(&tx, &f, "second", &[3], None)?;
    tx.commit()?;
    let keys = [1, 2, 3].map(|offset| (f.tool, NonZeroU64::MIN.saturating_add(offset)));
    let (held, new_editions, new_refs) = referenced_new(&db.conn, &keys, &known_editions)?;
    assert_eq!(held, 1 << 1);
    assert_eq!(new_editions, vec![ed2]);
    assert_eq!(new_refs, vec![keys[1]]);

    // Folding new_editions into known_editions means the next batch skips ed2 too.
    known_editions.extend(new_editions);
    known_refs.extend(new_refs);
    let (held_again, extra_editions, extra_refs) =
        referenced_new(&db.conn, &keys, &known_editions)?;
    assert_eq!(held_again, 0);
    assert!(extra_editions.is_empty());
    assert!(extra_refs.is_empty());
    assert!(known_refs.contains(&keys[1]));
    Ok(())
}
