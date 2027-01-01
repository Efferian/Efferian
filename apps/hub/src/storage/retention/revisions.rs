use std::{
    collections::HashSet,
    num::NonZeroU64,
    sync::{Arc, Weak},
};

use efferian_protocol::{
    HistoryId, MAX_API_BODY_BYTES, MAX_PROFILE_BINDINGS, ToolId, deserialize_version,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::de::IgnoredAny;

use super::SweepResult;
use crate::storage::{
    MAX_WORK_BYTES, StorageError, StorageHandle, WriteTx, id, maintenance::GC_ROWS,
};

type Revision = (ToolId, NonZeroU64);
type Cursor = (i64, String, u64);
const _: () = assert!(GC_ROWS <= u32::BITS as usize);

/// The scan owns the keys. A dropped or failed scan releases the registration
/// even if the command's reply never reaches its caller. The writer only copies
/// a weak handle and a bit set when staging each batch and savepoint.
#[derive(Clone, Default)]
pub(in crate::storage) struct RevisionPass {
    number: u64,
    keys: Weak<Vec<Revision>>,
    published: u32,
}

struct Ticket {
    number: u64,
    history: HistoryId,
    keys: Arc<Vec<Revision>>,
}

struct Candidates {
    cursor: Cursor,
    keys: Vec<Revision>,
    costs: Vec<usize>,
}

// Advance past execution-held rows and full pages of edition-held revisions.
// The expiry order and the full cursor use the same index.
pub(super) const CANDIDATES: &str =
    "SELECT stage_expires_at_ms, tool_id, version, octet_length(definition_json),
            EXISTS(SELECT 1 FROM executions e
                   WHERE e.tool_id = r.tool_id AND e.tool_version = r.version)
     FROM tool_revisions r INDEXED BY idx_tool_revisions_stage
     WHERE (stage_expires_at_ms, tool_id, version) > (?1, ?2, ?3)
       AND stage_expires_at_ms <= ?4
     ORDER BY stage_expires_at_ms, tool_id, version LIMIT ?5";

fn candidates(
    conn: &Connection,
    cutoff: i64,
    mut cursor: Cursor,
    known_referenced: &HashSet<Revision>,
) -> Result<Option<Candidates>, StorageError> {
    let mut statement = conn.prepare_cached(CANDIDATES)?;
    let mut rows = statement.query(params![cursor.0, cursor.1, cursor.2, cutoff, GC_ROWS])?;
    let mut entries = Vec::new();
    let mut bytes = 0;
    let mut visited = false;
    while let Some(row) = rows.next()? {
        let tool = id::<ToolId>(row, 1)?;
        let version = NonZeroU64::new(row.get(2)?)
            .ok_or(StorageError::InvalidDatabase("invalid revision number"))?;
        let key = (tool, version);
        if !row.get::<_, bool>(4)? && !known_referenced.contains(&key) {
            let cost = row
                .get::<_, usize>(3)?
                .saturating_add(size_of::<Revision>());
            if cost > MAX_WORK_BYTES {
                return Err(StorageError::InvalidDatabase("oversized tool revision"));
            }
            if bytes + cost > MAX_WORK_BYTES {
                break;
            }
            entries.push((key, cost));
            bytes += cost;
        }
        visited = true;
        cursor = (row.get(0)?, tool.to_string(), version.get());
    }
    entries.sort_unstable_by_key(|&(key, _)| key);
    let (keys, costs): (Vec<_>, Vec<_>) = entries.into_iter().unzip();
    Ok(visited.then_some(Candidates {
        cursor,
        keys,
        costs,
    }))
}

// Fail closed on corrupted or oversized edition bindings while extracting only
// `(tool_id, tool_version)` without allocating per-binding strings or sets.
fn scan_edition_bindings(
    bytes: &[u8],
    mut visit: impl FnMut(Revision),
) -> Result<(), StorageError> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct BindingKey {
        #[serde(rename = "public_name")]
        _public_name: IgnoredAny,
        #[serde(default, rename = "description_override")]
        _description_override: IgnoredAny,
        #[serde(default, rename = "curated_featured")]
        _curated_featured: IgnoredAny,
        #[serde(rename = "execution_mode")]
        _execution_mode: IgnoredAny,
        #[serde(default, rename = "inline_wait_ms")]
        _inline_wait_ms: IgnoredAny,
        tool_id: ToolId,
        #[serde(deserialize_with = "deserialize_version")]
        tool_version: NonZeroU64,
        #[serde(rename = "definition_digest")]
        _definition_digest: IgnoredAny,
    }

    struct BindingKeyObject(BindingKey);

    impl<'de> serde::Deserialize<'de> for BindingKeyObject {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            efferian_protocol::deserialize_object(deserializer).map(Self)
        }
    }

    struct BindingsVisitor<F>(F);

    impl<'de, F: FnMut(Revision)> serde::de::Visitor<'de> for BindingsVisitor<F> {
        type Value = usize;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a binding array")
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            mut self,
            mut seq: A,
        ) -> Result<usize, A::Error> {
            let mut count = 0usize;
            while let Some(BindingKeyObject(item)) = seq.next_element::<BindingKeyObject>()? {
                count += 1;
                if count > MAX_PROFILE_BINDINGS {
                    return Err(serde::de::Error::custom("too many bindings"));
                }
                (self.0)((item.tool_id, item.tool_version));
            }
            if count == 0 {
                return Err(serde::de::Error::custom("empty bindings"));
            }
            Ok(count)
        }
    }

    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    serde::Deserializer::deserialize_seq(&mut decoder, BindingsVisitor(&mut visit))
        .map_err(|_| StorageError::InvalidDatabase("invalid edition bindings"))?;
    decoder
        .end()
        .map_err(|_| StorageError::InvalidDatabase("invalid edition bindings"))?;
    Ok(())
}

const PRE_SCAN_PAGE_BYTES: usize = 512 * 1024;

const HAS_EXPIRED_CANDIDATES: &str = "SELECT EXISTS(
    SELECT 1 FROM tool_revisions INDEXED BY idx_tool_revisions_stage
    WHERE stage_expires_at_ms <= ?1
      AND NOT EXISTS (
          SELECT 1 FROM executions e
          WHERE e.tool_id = tool_revisions.tool_id
            AND e.tool_version = tool_revisions.version
      )
)";

const PRE_SCAN_PAGE: &str = "SELECT rowid, octet_length(bindings_json),
        CASE WHEN octet_length(bindings_json) <= ?3 THEN bindings_json END
    FROM profile_editions
    WHERE rowid > ?1
    ORDER BY rowid
    LIMIT ?2";

fn has_expired_candidates(conn: &Connection, cutoff: i64) -> Result<bool, StorageError> {
    Ok(conn
        .prepare_cached(HAS_EXPIRED_CANDIDATES)?
        .query_row([cutoff], |row| row.get(0))?)
}

struct PreScanPage {
    rows: Vec<Vec<u8>>,
    last_rowid: i64,
    has_more: bool,
}

/// Read one bounded page of immutable `profile_editions.bindings_json` rows
/// ordered by `rowid` so the RO snapshot and WAL read-mark stay short and
/// JSON scanning happens off `ReadPool` and off Tokio async workers.
///
/// `collect_archives` runs strictly before `collect_revisions` in the single
/// catalog-GC consumer, so `profile_editions` is append-only during a revision
/// sweep and every concurrently published edition receives `rowid > last_rowid`.
fn pre_scan_page(conn: &Connection, after_rowid: i64) -> Result<PreScanPage, StorageError> {
    let mut stmt = conn.prepare_cached(PRE_SCAN_PAGE)?;
    let mut rows = stmt.query(params![after_rowid, GC_ROWS, MAX_API_BODY_BYTES])?;
    let mut page = Vec::new();
    let mut bytes = 0usize;
    let mut last_rowid = after_rowid;
    let mut fetched = 0usize;
    let mut broke_on_bytes = false;
    while let Some(row) = rows.next()? {
        let rowid: i64 = row.get(0)?;
        if rowid == i64::MAX {
            return Err(StorageError::InvalidDatabase("edition rowid overflow"));
        }
        let len: usize = row.get(1)?;
        if len > MAX_API_BODY_BYTES {
            return Err(StorageError::InvalidDatabase("oversized edition bindings"));
        }
        if !page.is_empty() && bytes.saturating_add(len) > PRE_SCAN_PAGE_BYTES {
            broke_on_bytes = true;
            break;
        }
        let raw: Option<String> = row.get(2)?;
        let raw = raw
            .ok_or(StorageError::InvalidDatabase("oversized edition bindings"))?
            .into_bytes();
        bytes = bytes.saturating_add(raw.len());
        last_rowid = rowid;
        fetched += 1;
        page.push(raw);
    }
    Ok(PreScanPage {
        rows: page,
        last_rowid,
        has_more: broke_on_bytes || fetched == GC_ROWS,
    })
}

fn scan_page_rows(
    rows: Vec<Vec<u8>>,
    known_referenced: &mut HashSet<Revision>,
    keys: Option<&[Revision]>,
) -> Result<u32, StorageError> {
    let mut held = 0_u32;
    for raw in rows {
        scan_edition_bindings(&raw, |key| {
            known_referenced.insert(key);
            if let Some(keys) = keys
                && let Ok(index) = keys.binary_search(&key)
            {
                held |= 1 << index;
            }
        })?;
    }
    Ok(held)
}

impl WriteTx<'_> {
    fn register_revisions(&mut self, keys: Vec<Revision>) -> Result<Ticket, StorageError> {
        let number = self
            .revisions
            .number
            .checked_add(1)
            .ok_or(StorageError::InvalidDatabase("revision scan overflow"))?;
        let keys = Arc::new(keys);
        self.revisions = RevisionPass {
            number,
            keys: Arc::downgrade(&keys),
            published: 0,
        };
        Ok(Ticket {
            number,
            history: self.history_id,
            keys,
        })
    }

    /// Called in the same savepoint as insertion of an edition. A publication
    /// preceding registration is already visible to the subsequent snapshot.
    pub(crate) fn mark_published(&mut self, bindings: impl IntoIterator<Item = Revision>) {
        if let Some(keys) = self.revisions.keys.upgrade() {
            for binding in bindings {
                if let Ok(index) = keys.binary_search(&binding) {
                    self.revisions.published |= 1 << index;
                }
            }
        }
    }

    fn remove_revisions(&mut self, ticket: Ticket, snapshot: u32) -> Result<(), StorageError> {
        if self.history_id != ticket.history
            || self.revisions.number != ticket.number
            || !self.revisions.keys.ptr_eq(&Arc::downgrade(&ticket.keys))
        {
            // An obsolete completion cannot clear the current registration.
            return Ok(());
        }
        let held = snapshot | self.revisions.published;
        self.revisions.keys = Weak::new();
        let mut freed = 0;
        {
            let mut delete = self.conn().prepare_cached(
                "DELETE FROM tool_revisions
                 WHERE tool_id = ?1 AND version = ?2 AND stage_expires_at_ms <= ?3
                   AND NOT EXISTS (SELECT 1 FROM executions WHERE tool_id = ?1 AND tool_version = ?2)
                 RETURNING octet_length(definition_json)",
            )?;
            for (index, (tool, version)) in ticket.keys.iter().enumerate() {
                if held & (1 << index) == 0 {
                    freed += delete
                        .query_row(
                            params![tool.to_string(), version.get(), self.now_ms()],
                            |row| row.get::<_, u64>(0),
                        )
                        .optional()?
                        .unwrap_or(0);
                }
            }
        }
        self.catalog.release(freed)?;
        Ok(())
    }
}

impl StorageHandle {
    /// Scan all `profile_editions` with `rowid > after_rowid` in bounded
    /// paginated RO snapshots, offloading JSON decoding and set updates to
    /// `spawn_blocking` so neither `ReadPool` nor Tokio async workers run
    /// `scan_edition_bindings`.
    async fn scan_editions_since(
        &self,
        mut after_rowid: i64,
        mut known_referenced: Arc<HashSet<Revision>>,
        keys: Option<Arc<Vec<Revision>>>,
    ) -> SweepResult<(i64, Arc<HashSet<Revision>>, u32)> {
        let mut held = 0_u32;
        loop {
            let page = self
                .read_snapshot(move |conn| pre_scan_page(conn, after_rowid))
                .await?;
            if page.rows.is_empty() {
                return Ok((after_rowid, known_referenced, held));
            }
            let has_more = page.has_more;
            after_rowid = page.last_rowid;
            let page_rows = page.rows;
            let batch_keys = keys.clone();
            let (updated_refs, page_held) = tokio::task::spawn_blocking(move || {
                let mut set = Arc::unwrap_or_clone(known_referenced);
                let page_held = scan_page_rows(
                    page_rows,
                    &mut set,
                    batch_keys.as_deref().map(Vec::as_slice),
                )?;
                Ok::<_, StorageError>((Arc::new(set), page_held))
            })
            .await
            .map_err(StorageError::from)??;
            known_referenced = updated_refs;
            held |= page_held;
            if !has_more {
                return Ok((after_rowid, known_referenced, held));
            }
        }
    }

    pub(super) async fn collect_revisions(&self, cutoff: i64) -> SweepResult<()> {
        // Fast indexed check before scanning profile_editions on ticks with no
        // expired unreferenced candidates.
        if !self
            .read_snapshot(move |conn| has_expired_candidates(conn, cutoff))
            .await?
        {
            return Ok(());
        }
        // Scan retained profile editions in short paginated RO snapshots so
        // ReadPool slots and WAL read-marks are released between pages and JSON
        // parsing runs in `spawn_blocking`. Any newly published edition during
        // the sweep receives `rowid > last_rowid` and is fenced by
        // `register_revisions -> scan_editions_since -> remove_revisions`.
        let (mut last_rowid, mut known_referenced, _) = self
            .scan_editions_since(0, Arc::new(HashSet::new()), None)
            .await?;
        let mut cursor = (i64::MIN, String::new(), 0);
        loop {
            let referenced_set = Arc::clone(&known_referenced);
            let page = self
                .read_snapshot(move |conn| candidates(conn, cutoff, cursor, &referenced_set))
                .await?;
            let Some(Candidates {
                cursor: next,
                keys,
                costs,
                ..
            }) = page
            else {
                return Ok(());
            };
            cursor = next;
            if keys.is_empty() {
                continue;
            }

            // Registration is visible only after the writer replies. Open a
            // NEW snapshot then, never reuse the candidate lookup snapshot.
            let ticket = self
                .gc_work(keys.len() * size_of::<Revision>(), move |tx| {
                    tx.register_revisions(keys)
                })
                .await?;
            let (next_rowid, next_refs, held) = self
                .scan_editions_since(last_rowid, known_referenced, Some(Arc::clone(&ticket.keys)))
                .await?;
            last_rowid = next_rowid;
            known_referenced = next_refs;
            if held.count_ones() as usize == ticket.keys.len() {
                // Dropping ticket releases the Weak registration without a
                // no-op writer transaction or queue budget charge.
                drop(ticket);
                continue;
            }
            let removable_bytes: usize = costs
                .iter()
                .enumerate()
                .filter(|&(index, _)| held & (1 << index) == 0)
                .map(|(_, &cost)| cost)
                .sum();
            self.gc_work(removable_bytes, move |tx| tx.remove_revisions(ticket, held))
                .await?;
        }
    }
}

#[cfg(test)]
mod tests;
