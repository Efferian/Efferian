use std::{
    num::NonZeroU64,
    sync::{Arc, Weak},
};

use efferian_protocol::{
    HistoryId, MAX_API_BODY_BYTES, PublicationBinding, ToolId, validate_publication_bindings,
};
use rusqlite::{Connection, OptionalExtension, params};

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
) -> Result<Option<Candidates>, StorageError> {
    let mut statement = conn.prepare_cached(CANDIDATES)?;
    let mut rows = statement.query(params![cursor.0, cursor.1, cursor.2, cutoff, GC_ROWS])?;
    let mut keys = Vec::new();
    let mut bytes = 0;
    let mut visited = false;
    while let Some(row) = rows.next()? {
        let tool = id::<ToolId>(row, 1)?;
        let version = NonZeroU64::new(row.get(2)?)
            .ok_or(StorageError::InvalidDatabase("invalid revision number"))?;
        if !row.get::<_, bool>(4)? {
            let cost = row
                .get::<_, usize>(3)?
                .saturating_add(size_of::<Revision>());
            if cost > MAX_WORK_BYTES {
                return Err(StorageError::InvalidDatabase("oversized tool revision"));
            }
            if bytes + cost > MAX_WORK_BYTES {
                break;
            }
            keys.push((tool, version));
            bytes += cost;
        }
        visited = true;
        cursor = (row.get(0)?, tool.to_string(), version.get());
    }
    keys.sort_unstable();
    Ok(visited.then_some(Candidates {
        cursor,
        keys,
        bytes,
    }))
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
        let bindings: Vec<PublicationBinding> = serde_json::from_slice(
            row.get_ref(1)?
                .as_bytes()
                .map_err(|_| StorageError::InvalidDatabase("invalid edition bindings"))?,
        )
        .map_err(|_| StorageError::InvalidDatabase("invalid edition bindings"))?;
        validate_publication_bindings(&bindings)
            .map_err(|_| StorageError::InvalidDatabase("invalid edition bindings"))?;
        for binding in bindings {
            if let Ok(index) = keys.binary_search(&(binding.tool_id, binding.tool_version)) {
                held |= 1 << index;
            }
        }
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
        let mut cursor = (i64::MIN, String::new(), 0);
        loop {
            let page = self
                .read_snapshot(move |conn| candidates(conn, cutoff, cursor))
                .await?;
            let Some(Candidates {
                cursor: next,
                keys,
                bytes,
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
            self.gc_work(bytes, move |tx| tx.remove_revisions(ticket, held))
                .await?;
        }
    }
}

#[cfg(test)]
mod tests;
