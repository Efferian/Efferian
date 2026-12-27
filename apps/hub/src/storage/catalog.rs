use rusqlite::Connection;

use super::{PAGE_SIZE, StorageError, WriteTx};

#[cfg(test)]
mod tests;

/// One copy per writer, batch and savepoint. Only a successful commit
/// promotes the corresponding copy. Startup reconstructs it from SQLite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CatalogUsage {
    bytes: u64,
    slugs: u64,
}

impl CatalogUsage {
    pub(super) fn read(conn: &Connection) -> rusqlite::Result<Self> {
        conn.query_row(
            "SELECT (SELECT coalesce(sum(octet_length(definition_json)), 0) FROM tool_revisions)
                  + (SELECT coalesce(sum(length(sealed_secret_blob)), 0) FROM accounts),
                    (SELECT count(*) FROM tools) + (SELECT count(*) FROM accounts)",
            [],
            |row| {
                Ok(Self {
                    bytes: row.get(0)?,
                    slugs: row.get(1)?,
                })
            },
        )
    }
}

pub(crate) enum CatalogWrite {
    Revision {
        definition_bytes: usize,
        new_tool: bool,
    },
    Account {
        sealed_bytes: usize,
        previous_bytes: Option<usize>,
    },
}

impl WriteTx<'_> {
    /// Call after checking the base, dependencies and unchanged case.
    /// Propagate errors to roll back the command's savepoint.
    pub(crate) fn write_catalog(
        &mut self,
        change: CatalogWrite,
        write: impl FnOnce(&Connection) -> rusqlite::Result<()>,
    ) -> Result<(), StorageError> {
        // Forecast one page per affected B-tree in addition to overflow
        // pages. SQLite may split more pages, so check the real count too.
        let (bytes, replaced, new_slug, trees) = match change {
            CatalogWrite::Revision {
                definition_bytes,
                new_tool,
            } => {
                // Revision + four indexes, tool + three indexes on creation.
                (definition_bytes, 0, new_tool, if new_tool { 9 } else { 6 })
            }
            CatalogWrite::Account {
                sealed_bytes,
                previous_bytes,
            } => {
                // Account + primary key, shared slug, owner and upstream indexes.
                let new = previous_bytes.is_none();
                (
                    sealed_bytes,
                    previous_bytes.unwrap_or(0),
                    new,
                    if new { 5 } else { 1 },
                )
            }
        };
        let next = CatalogUsage {
            bytes: self
                .catalog
                .bytes
                .checked_sub(replaced as u64)
                .ok_or(StorageError::InvalidDatabase(
                    "catalog byte count underflow",
                ))?
                .checked_add(bytes as u64)
                .ok_or(StorageError::StoragePressure)?,
            slugs: self.catalog.slugs + u64::from(new_slug),
        };
        if next.bytes > self.config.max_catalog_bytes || next.slugs > self.config.max_catalog_slugs
        {
            self.note_catalog_pressure();
            return Err(StorageError::StoragePressure);
        }

        // Rotation can allocate the replacement before releasing the old blob.
        let overflow = (bytes as u64).div_ceil(u64::from(PAGE_SIZE - 4));
        self.check_catalog_pressure(overflow + trees)?;
        write(self.conn())?;
        self.check_catalog_pressure(0)?;
        self.catalog = next;
        Ok(())
    }
}
