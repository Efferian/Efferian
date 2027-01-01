use efferian_protocol::{
    EditionId, EditionSelector, Limit, MAX_API_BODY_BYTES, ProfileId, TokenId,
};
use rusqlite::{Connection, params};

use super::SweepResult;
use crate::storage::{
    MAX_WORK_BYTES, RevocationReason, RevocationSignal, StorageError, StorageHandle, WriteTx,
    catalog::grant_bytes, id, maintenance::GC_ROWS,
};

#[derive(Clone, Copy)]
struct Archive {
    profile: ProfileId,
    edition: EditionId,
    bytes: usize,
}

type Cursor = (i64, String);

pub(super) const ARCHIVES: &str = "SELECT archive_expires_at_ms, e.edition_id, e.profile_id,
                octet_length(bindings_json) + octet_length(dependencies_json)
         FROM profile_editions e INDEXED BY idx_profile_editions_archive
         WHERE (archive_expires_at_ms, e.edition_id) > (?1, ?2)
           AND archive_expires_at_ms <= ?3
           AND NOT EXISTS (SELECT 1 FROM executions x
                           WHERE x.profile_id = e.profile_id AND x.edition_id = e.edition_id)
         ORDER BY archive_expires_at_ms, e.edition_id LIMIT ?4";

pub(super) const HAS_FILTERS: &str = "SELECT EXISTS(SELECT 1 FROM auth_tokens WHERE limits_json IS NOT NULL AND limits_json != '[]')";

const LIMIT_PAGE_BYTES: usize = 512 * 1024;

pub(super) const LIMIT_EDITS: &str = "SELECT token_id, octet_length(limits_json),
            CASE WHEN octet_length(limits_json) <= ?2 THEN limits_json END
     FROM auth_tokens
     WHERE token_id > ?1 AND limits_json IS NOT NULL AND limits_json != '[]'
     ORDER BY token_id
     LIMIT ?3";

fn archives(
    conn: &Connection,
    cutoff: i64,
    cursor: Cursor,
) -> Result<Vec<(Cursor, Archive)>, StorageError> {
    let mut statement = conn.prepare_cached(ARCHIVES)?;
    let rows = statement.query_map(params![cursor.0, cursor.1, cutoff, GC_ROWS], |row| {
        let edition = id::<EditionId>(row, 1)?;
        let archive = Archive {
            profile: id(row, 2)?,
            edition,
            bytes: row.get(3)?,
        };
        Ok(((row.get(0)?, edition.to_string()), archive))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

struct LimitEdit {
    token: TokenId,
    before: String,
    after: String,
}

struct Edits {
    entries: Vec<LimitEdit>,
    bytes: usize,
}

// All current issuance accepts only SQL NULL or []. No writer adds a pending
// pin, and one sweep runs at a time. If issuance starts accepting non-empty
// limits, final deletion will need a fence against newly added token references.
fn has_filters(conn: &Connection) -> Result<bool, StorageError> {
    Ok(conn.query_row(HAS_FILTERS, [], |row| row.get(0))?)
}

struct LimitPage {
    rows: Vec<(TokenId, String)>,
    last_cursor: Option<String>,
    has_more: bool,
}

fn read_limit_page(conn: &Connection, after: &str) -> Result<LimitPage, StorageError> {
    let mut stmt = conn.prepare_cached(LIMIT_EDITS)?;
    let mut rows = stmt.query(params![after, MAX_API_BODY_BYTES, GC_ROWS])?;
    let mut page = Vec::new();
    let mut bytes = 0usize;
    let mut last_cursor = None;
    let mut fetched = 0usize;
    let mut broke_on_bytes = false;
    while let Some(row) = rows.next()? {
        let len: usize = row.get(1)?;
        if len > MAX_API_BODY_BYTES {
            return Err(StorageError::InvalidDatabase("oversized token limits"));
        }
        if !page.is_empty() && bytes.saturating_add(len) > LIMIT_PAGE_BYTES {
            broke_on_bytes = true;
            break;
        }
        let token: TokenId = id(row, 0)?;
        let cursor: String = row.get(0)?;
        let before: String = row
            .get::<_, Option<String>>(2)?
            .ok_or(StorageError::InvalidDatabase("oversized token limits"))?;
        bytes = bytes.saturating_add(before.len());
        last_cursor = Some(cursor);
        fetched += 1;
        page.push((token, before));
    }
    Ok(LimitPage {
        rows: page,
        last_cursor,
        has_more: broke_on_bytes || fetched == GC_ROWS,
    })
}

impl Archive {
    fn filter_limit_page(self, rows: Vec<(TokenId, String)>) -> Result<Edits, StorageError> {
        #[derive(serde::Deserialize)]
        struct Filters(#[serde(with = "efferian_protocol::token_limits")] Option<Vec<Limit>>);

        let mut entries = Vec::new();
        let mut bytes = 0;
        for (token, before) in rows {
            let Ok(Filters(Some(mut limits))) = serde_json::from_str(&before) else {
                return Err(StorageError::InvalidDatabase("invalid token limits"));
            };
            let count = limits.len();
            limits.retain(|limit| {
                limit.profile_id != self.profile
                    || limit.edition
                        != EditionSelector::Edition {
                            edition_id: self.edition,
                        }
            });
            if limits.len() != count {
                // In particular, never turn an empty list into SQL NULL.
                let after = serde_json::to_string(&limits)
                    .map_err(|_| StorageError::InvalidDatabase("invalid token limits"))?;
                let cost = before.len() + after.len() + size_of::<LimitEdit>();
                if !entries.is_empty() && bytes + cost > MAX_WORK_BYTES {
                    break;
                }
                entries.push(LimitEdit {
                    token,
                    before,
                    after,
                });
                bytes += cost;
                // Leave room for hub_meta.access_revision.
                if entries.len() == GC_ROWS - 1 {
                    break;
                }
            }
        }
        Ok(Edits { entries, bytes })
    }

    fn eligible(self, tx: &WriteTx<'_>) -> rusqlite::Result<bool> {
        tx.conn()
            .prepare_cached(
                "SELECT EXISTS(
                SELECT 1 FROM profile_editions e JOIN profiles p USING (profile_id)
                WHERE e.profile_id = ?1 AND e.edition_id = ?2
                  AND p.active_edition_id IS NOT ?2 AND e.archive_expires_at_ms <= ?3
                  AND NOT EXISTS (SELECT 1 FROM executions
                                  WHERE profile_id = ?1 AND edition_id = ?2))",
            )?
            .query_row(
                params![
                    self.profile.to_string(),
                    self.edition.to_string(),
                    tx.now_ms()
                ],
                |row| row.get(0),
            )
    }

    fn invalidate(self, tx: &mut WriteTx<'_>) -> Result<(), StorageError> {
        tx.bump_access_revision()?;
        tx.stage_revocation(RevocationSignal {
            reason: RevocationReason::EditionExpired(self.profile, self.edition),
            affected_principals: Vec::new(),
            affected_nodes: Vec::new(),
        });
        Ok(())
    }

    fn apply(
        self,
        tx: &mut WriteTx<'_>,
        cursor: String,
        edits: Edits,
    ) -> Result<Option<String>, StorageError> {
        if !self.eligible(tx)? {
            return Ok(None);
        }
        let mut changed = false;
        let mut after = cursor;
        {
            let mut update = tx.conn().prepare_cached(
                "UPDATE auth_tokens SET limits_json = ?1 WHERE token_id = ?2 AND limits_json = ?3",
            )?;
            for edit in edits.entries {
                let key = edit.token.to_string();
                if update.execute(params![edit.after, key, edit.before])? == 0 {
                    // A concurrent token purge or changed row invalidated this
                    // part of the proof. Re-read starting at the last success.
                    break;
                }
                after = key;
                changed = true;
            }
        }
        if changed {
            self.invalidate(tx)?;
            // Token filters occupy pages outside the logical catalog quota.
            tx.note_reclamation();
        }
        Ok(Some(after))
    }

    /// Return true if we need another bounded turn for the same archive.
    fn remove(self, tx: &mut WriteTx<'_>) -> Result<bool, StorageError> {
        if !self.eligible(tx)? {
            return Ok(false);
        }
        let mut grant_cost = 0;
        {
            let mut grants = tx.conn().prepare_cached(concat!(
                "DELETE FROM grants WHERE rowid IN (
                    SELECT rowid FROM grants WHERE profile_id = ?1 AND edition_id = ?2 LIMIT ?3)
                 RETURNING ",
                grant_bytes!()
            ))?;
            let mut rows = grants.query(params![
                self.profile.to_string(),
                self.edition.to_string(),
                GC_ROWS - 1
            ])?;
            while let Some(row) = rows.next()? {
                grant_cost += row.get::<_, u64>(0)?;
            }
        }
        if grant_cost != 0 {
            tx.catalog.release(grant_cost)?;
            self.invalidate(tx)?;
            return Ok(true);
        }

        // No limits remain and the FK protects against any grant or execution
        // still holding this pair. Keep profiles and last_edition_id intact.
        let bytes = tx
            .conn()
            .prepare_cached(
                "DELETE FROM profile_editions WHERE profile_id = ?1 AND edition_id = ?2
             RETURNING octet_length(bindings_json) + octet_length(dependencies_json)",
            )?
            .query_row(
                params![self.profile.to_string(), self.edition.to_string()],
                |row| row.get::<_, u64>(0),
            )?;
        tx.catalog.release(bytes)?;
        Ok(false)
    }

    async fn collect(self, storage: &StorageHandle) -> SweepResult<()> {
        if storage.read_snapshot(has_filters).await? {
            let mut cursor = String::new();
            loop {
                let query_cursor = cursor.clone();
                let page = storage
                    .read_snapshot(move |conn| read_limit_page(conn, &query_cursor))
                    .await?;
                if page.rows.is_empty() {
                    break;
                }
                let page_rows = page.rows;
                let edits = tokio::task::spawn_blocking(move || self.filter_limit_page(page_rows))
                    .await
                    .map_err(StorageError::from)??;
                if edits.entries.is_empty() {
                    if !page.has_more {
                        break;
                    }
                    let Some(next) = page.last_cursor else {
                        break;
                    };
                    cursor = next;
                    continue;
                }
                let next = storage
                    .gc_work(edits.bytes, move |tx| self.apply(tx, cursor, edits))
                    .await?;
                let Some(next) = next else { return Ok(()) };
                cursor = next;
            }
        }
        // A grant only contains fixed-size IDs, a capability and two integers.
        let budget = self.bytes.max(GC_ROWS * 512);
        while storage.gc_work(budget, move |tx| self.remove(tx)).await? {}
        Ok(())
    }
}

impl StorageHandle {
    pub(super) async fn collect_archives(&self, cutoff: i64) -> SweepResult<()> {
        let mut cursor = (i64::MIN, String::new());
        loop {
            let page = self
                .read_snapshot(move |conn| archives(conn, cutoff, cursor))
                .await?;
            let Some((last, _)) = page.last() else {
                return Ok(());
            };
            cursor = last.clone();
            for (_, entry) in page {
                entry.collect(self).await?;
            }
        }
    }
}

#[cfg(test)]
mod tests;
