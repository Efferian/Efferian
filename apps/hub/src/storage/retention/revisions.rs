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
    #[cfg(test)]
    bytes: usize,
}

// Advance past execution-held rows and full pages of edition-held revisions.
// The expiry order and the full cursor use the same index.
const CANDIDATES: &str =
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
        #[cfg(test)]
        bytes,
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
            while let Some(item) = seq.next_element::<BindingKey>()? {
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

fn pre_scan_referenced(conn: &Connection) -> Result<HashSet<Revision>, StorageError> {
    let mut editions = conn.prepare_cached(
        "SELECT octet_length(bindings_json), bindings_json FROM profile_editions",
    )?;
    let mut rows = editions.query([])?;
    let mut seen = HashSet::new();
    while let Some(row) = rows.next()? {
        if row.get::<_, usize>(0)? > MAX_API_BODY_BYTES {
            return Err(StorageError::InvalidDatabase("oversized edition bindings"));
        }
        let raw = row
            .get_ref(1)?
            .as_bytes()
            .map_err(|_| StorageError::InvalidDatabase("invalid edition bindings"))?;
        scan_edition_bindings(raw, |key| {
            seen.insert(key);
        })?;
    }
    Ok(seen)
}

fn referenced(conn: &Connection, keys: &[Revision]) -> Result<u32, StorageError> {
    let mut editions = conn.prepare_cached(
        "SELECT octet_length(bindings_json), bindings_json FROM profile_editions",
    )?;
    let mut rows = editions.query([])?;
    let mut held = 0_u32;
    while let Some(row) = rows.next()? {
        if row.get::<_, usize>(0)? > MAX_API_BODY_BYTES {
            return Err(StorageError::InvalidDatabase("oversized edition bindings"));
        }
        let raw = row
            .get_ref(1)?
            .as_bytes()
            .map_err(|_| StorageError::InvalidDatabase("invalid edition bindings"))?;
        scan_edition_bindings(raw, |key| {
            if let Ok(index) = keys.binary_search(&key) {
                held |= 1 << index;
            }
        })?;
        if held.count_ones() as usize == keys.len() {
            break;
        }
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
    pub(super) async fn collect_revisions(&self, cutoff: i64) -> SweepResult<()> {
        // Scan retained profile editions once up front so already-published
        // revisions older than 24h are skipped without per-batch full scans or
        // writer no-op turns. Any newly published edition during the sweep is
        // still fenced by register_revisions -> new RO referenced -> remove.
        let known_referenced = Arc::new(self.read_snapshot(pre_scan_referenced).await?);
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
            let keys = Arc::clone(&ticket.keys);
            let held = self
                .read_snapshot(move |conn| referenced(conn, &keys))
                .await?;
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
