use std::convert::Infallible;

use efferian_protocol::{AccessCapability, GrantId, PrincipalId, Target};
use tokio::sync::broadcast::error::TryRecvError;

use super::*;
use crate::storage::{
    DAY_MS, OpenMode, ShutdownReport, StorageConfig, WriteError, WriteTxError,
    retention::tests::{check, edition, execution, revisions},
    tests::{Fixture, TestResult, seed_token},
};

fn filter(f: &Fixture, profile: ProfileId, edition: Option<EditionId>) -> Limit {
    Limit {
        profile_id: profile,
        edition: match edition {
            Some(edition_id) => EditionSelector::Edition { edition_id },
            None => EditionSelector::Follow,
        },
        target: Target::Node { node_id: f.node },
        capability: AccessCapability::Invoke,
    }
}

fn grant(conn: &Connection, f: &Fixture, principal: PrincipalId, limit: Limit) -> TestResult {
    let edition = match limit.edition {
        EditionSelector::Follow => None,
        EditionSelector::Edition { edition_id } => Some(edition_id.to_string()),
    };
    conn.execute(
        "INSERT INTO grants(grant_id, principal_id, profile_id, edition_id, follow, node_id,
                            capability, created_by, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'invoke', ?7, 0)",
        params![
            GrantId::new().to_string(),
            principal.to_string(),
            limit.profile_id.to_string(),
            edition,
            edition.is_none(),
            f.node.to_string(),
            f.principal.to_string()
        ],
    )?;
    Ok(())
}

#[tokio::test]
async fn restart_after_partial_reduction_keeps_follow_other_editions_and_deny_all() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let db = f.open(OpenMode::Serve)?;
    let tx = db.conn.unchecked_transaction()?;
    revisions(&tx, &f, 2)?;
    let (a, old) = edition(&tx, &f, "a", &[1], Some(30 * DAY_MS))?;
    let (b, current) = edition(&tx, &f, "b", &[2], None)?;
    let expired = filter(&f, a, Some(old));
    let follow = filter(&f, a, None);
    let unaffected = filter(&f, b, Some(current));
    grant(&tx, &f, f.principal, follow)?;
    grant(&tx, &f, f.principal, unaffected)?;
    for index in 0..34 {
        let principal = PrincipalId::new_user();
        tx.execute(
            "INSERT INTO principals(principal_id, kind, name, created_at_ms, updated_at_ms)
             VALUES (?1, 'member', ?1, 0, 0)",
            [principal.to_string()],
        )?;
        let token = TokenId::new_user_or_agent();
        seed_token(&tx, token, principal, f.principal)?;
        let limits = if index == 0 {
            vec![follow, expired, unaffected]
        } else {
            vec![expired]
        };
        tx.execute(
            "UPDATE auth_tokens SET limits_json = ?1 WHERE token_id = ?2",
            params![serde_json::to_string(&limits)?, token.to_string()],
        )?;
        grant(&tx, &f, principal, expired)?;
    }
    tx.commit()?;
    let (_, candidate) = archives(&db.conn, 30 * DAY_MS, (i64::MIN, String::new()))?.remove(0);
    let first = candidate.limit_edits(&db.conn, String::new())?;
    assert_eq!(first.entries.len(), GC_ROWS - 1);
    let (storage, runtime) = db.start_runtime()?;
    let mut watch = storage.subscribe_revocations()?;
    f.set_wall_ms(30 * DAY_MS);
    let rolled_back = storage
        .execute_work(first.bytes, move |tx| {
            assert!(candidate.apply(tx, String::new(), first)?.is_some());
            Err::<(), _>(WriteTxError::Domain("rollback"))
        })
        .await;
    assert!(matches!(rolled_back, Err(WriteError::Domain("rollback"))));
    assert!(matches!(watch.try_recv(), Err(TryRecvError::Empty)));
    assert_eq!(storage.status_snapshot().await?.access_revision, 0);

    let batch = storage
        .read_snapshot(move |conn| candidate.limit_edits(conn, String::new()))
        .await?;
    assert_eq!(batch.entries.len(), GC_ROWS - 1);
    storage
        .gc_work(batch.bytes, move |tx| {
            let before = tx.conn().total_changes();
            assert!(candidate.apply(tx, String::new(), batch)?.is_some());
            assert_eq!(tx.conn().total_changes() - before, GC_ROWS as u64);
            Ok(())
        })
        .await?;
    assert_eq!(
        watch.try_recv()?.reason,
        RevocationReason::EditionExpired(a, old)
    );
    assert_eq!(storage.status_snapshot().await?.access_revision, 1);
    check(&storage, &[1, 2], &[old, current]).await?;
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));

    let (storage, runtime) = f.start()?;
    let mut watch = storage.subscribe_revocations()?;
    storage.collect_catalog(30 * DAY_MS).await?;
    check(&storage, &[2], &[current]).await?;
    // One remaining token batch and two grant batches. Pure body reclamation
    // issues neither a revocation nor an access revision.
    assert_eq!(storage.status_snapshot().await?.access_revision, 4);
    for _ in 0..3 {
        assert_eq!(
            watch.try_recv()?.reason,
            RevocationReason::EditionExpired(a, old)
        );
    }
    assert!(matches!(watch.try_recv(), Err(TryRecvError::Empty)));
    let mixed = serde_json::to_string(&[follow, unaffected])?;
    storage
        .read_snapshot(move |conn| {
            let counts = conn.query_row(
                "SELECT count(*) FILTER(WHERE limits_json IS NULL),
                    count(*) FILTER(WHERE limits_json = '[]'),
                    count(*) FILTER(WHERE limits_json = ?1) FROM auth_tokens",
                [mixed],
                |r| Ok([r.get::<_, usize>(0)?, r.get(1)?, r.get(2)?]),
            )?;
            assert_eq!(counts, [1, 33, 1]);
            let grants = conn.query_row(
                "SELECT count(*), count(*) FILTER(WHERE follow = 1 AND profile_id = ?1),
                    count(*) FILTER(WHERE edition_id = ?2) FROM grants",
                params![a.to_string(), current.to_string()],
                |r| Ok([r.get::<_, usize>(0)?, r.get(1)?, r.get(2)?]),
            )?;
            assert_eq!(grants, [2, 1, 1]);
            Ok::<_, StorageError>(())
        })
        .await?;
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn execution_or_changed_filter_after_the_read_never_loses_other_limits() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let db = f.open(OpenMode::Serve)?;
    let (p, old) = edition(&db.conn, &f, "a", &[1], Some(1))?;
    let expired = filter(&f, p, Some(old));
    let follow = filter(&f, p, None);
    grant(&db.conn, &f, f.principal, expired)?;
    db.conn.execute(
        "UPDATE auth_tokens SET limits_json = ?1",
        [serde_json::to_string(&[expired])?],
    )?;
    let (_, candidate) = archives(&db.conn, 1, (i64::MIN, String::new()))?.remove(0);
    let edits = candidate.limit_edits(&db.conn, String::new())?;
    let id = execution(&db.conn, &f, 1, Some((p, old)))?;
    f.set_wall_ms(1);
    let (storage, runtime) = db.start_runtime()?;
    storage
        .gc_work(0, move |tx| {
            assert!(candidate.apply(tx, String::new(), edits)?.is_none());
            assert!(!candidate.remove(tx)?);
            assert_eq!(
                tx.conn()
                    .query_row("SELECT count(*) FROM grants", [], |row| row
                        .get::<_, usize>(0))?,
                1
            );
            Ok(())
        })
        .await?;
    let stale = storage
        .read_snapshot(move |conn| candidate.limit_edits(conn, String::new()))
        .await?;
    let updated = serde_json::to_string(&[follow, expired])?;
    storage
        .execute_work(stale.bytes, move |tx| {
            tx.conn().execute(
                "DELETE FROM executions WHERE execution_id = ?1",
                [id.to_string()],
            )?;
            tx.conn()
                .execute("UPDATE auth_tokens SET limits_json = ?1", [&updated])?;
            assert_eq!(
                candidate.apply(tx, String::new(), stale)?.as_deref(),
                Some("")
            );
            Ok::<_, WriteTxError<Infallible>>(())
        })
        .await?;
    assert_eq!(storage.status_snapshot().await?.access_revision, 0);
    storage.collect_catalog(1).await?;
    check(&storage, &[1], &[]).await?;
    assert_eq!(storage.status_snapshot().await?.access_revision, 2);
    let limits = storage
        .read_snapshot(|conn| {
            Ok::<_, StorageError>(conn.query_row(
                "SELECT limits_json FROM auth_tokens",
                [],
                |row| row.get::<_, String>(0),
            )?)
        })
        .await?;
    assert_eq!(serde_json::from_str::<Vec<Limit>>(&limits)?, [follow]);
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn apply_preserves_nonzero_cursor_on_first_token_cas_miss_and_uses_indexes() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let db = f.open(OpenMode::Serve)?;
    let (p, old) = edition(&db.conn, &f, "a", &[1], Some(1))?;
    let expired = filter(&f, p, Some(old));
    let follow = filter(&f, p, None);
    let raw_expired = serde_json::to_string(&[expired])?;
    let raw_updated = serde_json::to_string(&[follow, expired])?;

    // Verify EXPLAIN QUERY PLAN uses idx_profile_editions_archive and idx_auth_tokens_limits.
    let mut plan_archive = db.conn.prepare(
        "EXPLAIN QUERY PLAN
         SELECT profile_id, edition_id, archive_expires_at_ms
         FROM profile_editions
         WHERE archive_expires_at_ms IS NOT NULL AND archive_expires_at_ms <= ?1
           AND (archive_expires_at_ms > ?2 OR (archive_expires_at_ms = ?2 AND edition_id > ?3))
         ORDER BY archive_expires_at_ms, edition_id LIMIT 32",
    )?;
    let archive_steps: Vec<String> = plan_archive
        .query_map(params![10, i64::MIN, ""], |r| r.get(3))?
        .collect::<rusqlite::Result<_>>()?;
    assert!(
        archive_steps
            .join(" | ")
            .contains("idx_profile_editions_archive"),
        "{archive_steps:?}"
    );
    drop(plan_archive);

    let mut plan_limits = db.conn.prepare(
        "EXPLAIN QUERY PLAN
         SELECT token_id, limits_json FROM auth_tokens
         WHERE limits_json IS NOT NULL AND limits_json != '[]' AND token_id > ?1
         ORDER BY token_id LIMIT 32",
    )?;
    let limits_steps: Vec<String> = plan_limits
        .query_map([""], |r| r.get(3))?
        .collect::<rusqlite::Result<_>>()?;
    assert!(
        limits_steps.join(" | ").contains("idx_auth_tokens_limits"),
        "{limits_steps:?}"
    );
    drop(plan_limits);

    // Seed two tokens; start a second-batch cursor right after token 1, then
    // mutate token 2's limits_json before apply() so CAS misses on entry 0.
    let t1 = TokenId::new_user_or_agent();
    let t2 = TokenId::new_user_or_agent();
    let (first_tok, second_tok) = if t1 < t2 { (t1, t2) } else { (t2, t1) };
    seed_token(&db.conn, first_tok, f.principal, f.principal)?;
    seed_token(&db.conn, second_tok, f.principal, f.principal)?;
    for tok in [first_tok, second_tok] {
        db.conn.execute(
            "UPDATE auth_tokens SET limits_json = ?1 WHERE token_id = ?2",
            params![raw_expired, tok.to_string()],
        )?;
    }
    let (_, candidate) = archives(&db.conn, 1, (i64::MIN, String::new()))?.remove(0);
    let cursor = first_tok.to_string();
    let stale_second_batch = candidate.limit_edits(&db.conn, cursor.clone())?;
    assert_eq!(stale_second_batch.entries.len(), 1);
    f.set_wall_ms(1);
    let (storage, runtime) = db.start_runtime()?;
    let expected_cursor = cursor.clone();
    storage
        .execute_work(stale_second_batch.bytes, move |tx| {
            tx.conn().execute(
                "UPDATE auth_tokens SET limits_json = ?1 WHERE token_id = ?2",
                params![raw_updated, second_tok.to_string()],
            )?;
            // Must preserve `cursor` (not reset to `""`) on first-entry CAS miss!
            assert_eq!(
                candidate.apply(tx, cursor, stale_second_batch)?.as_deref(),
                Some(expected_cursor.as_str())
            );
            Ok::<_, WriteTxError<Infallible>>(())
        })
        .await?;
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}
