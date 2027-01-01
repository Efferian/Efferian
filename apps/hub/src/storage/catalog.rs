use rusqlite::Connection;

use super::{PAGE_SIZE, StorageError, WriteTx};

#[cfg(test)]
mod tests;

// Global administrator grants do not consume catalog space. Keep startup,
// explicit revocation, principal cascades and retention on one definition.
macro_rules! grant_bytes {
    () => {
        "CASE WHEN profile_id IS NULL THEN 0 ELSE
            octet_length(grant_id) + octet_length(principal_id) + octet_length(profile_id)
            + coalesce(octet_length(edition_id), 0) + coalesce(octet_length(node_id), 0)
            + coalesce(octet_length(upstream_id), 0) + octet_length(capability)
            + octet_length(created_by) + 16 END"
    };
}
pub(super) use grant_bytes;

/// One copy per writer, batch and savepoint. Only a successful commit
/// promotes the corresponding copy. Startup reconstructs it from SQLite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CatalogUsage {
    pub(super) bytes: u64,
    slugs: u64,
}

impl CatalogUsage {
    pub(super) fn read(conn: &Connection) -> rusqlite::Result<Self> {
        conn.query_row(
            concat!(
                "SELECT (SELECT coalesce(sum(octet_length(definition_json)), 0) FROM tool_revisions)
                  + (SELECT coalesce(sum(length(sealed_secret_blob)), 0) FROM accounts)
                  + (SELECT coalesce(sum(octet_length(bindings_json)
                                       + octet_length(dependencies_json)), 0) FROM profile_editions)
                  + (SELECT coalesce(sum(octet_length(url) + octet_length(registration_mode)
                                       + octet_length(headers_template_json)
                                       + octet_length(discovered_tools_json)), 0) FROM upstreams)
                  + (SELECT coalesce(sum(", grant_bytes!(), "), 0) FROM grants),
                    (SELECT count(*) FROM tools) + (SELECT count(*) FROM accounts)
                  + (SELECT count(*) FROM profiles) + (SELECT count(*) FROM upstreams)"
            ),
            [],
            |row| {
                Ok(Self {
                    bytes: row.get(0)?,
                    slugs: row.get(1)?,
                })
            },
        )
    }

    pub(super) fn release(&mut self, bytes: u64) -> rusqlite::Result<()> {
        self.bytes = self.bytes.checked_sub(bytes).ok_or_else(|| {
            rusqlite::Error::ToSqlConversionFailure("catalog byte count underflow".into())
        })?;
        Ok(())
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
    Edition {
        bindings_bytes: usize,
        dependencies_bytes: usize,
        archived_bytes: usize,
        new_profile: bool,
    },
    Upstream {
        bytes: usize,
    },
    Approval {
        row_bytes: usize,
    },
    Discovery {
        bytes: usize,
        previous_bytes: usize,
        registration_bytes: usize,
    },
}

#[derive(Default)]
struct Forecast {
    added: usize,
    replaced: usize,
    new_slug: bool,
    // SQLite can allocate the entire replacement before freeing overflow
    // pages of the old row, even when only a timestamp or flag changes.
    rewritten: usize,
    trees: u64,
}

impl CatalogWrite {
    fn forecast(self) -> Forecast {
        match self {
            Self::Revision {
                definition_bytes,
                new_tool,
            } => Forecast {
                added: definition_bytes,
                new_slug: new_tool,
                // Revision + four indexes, tool + three indexes on creation.
                trees: if new_tool { 9 } else { 6 },
                ..Default::default()
            },
            Self::Account {
                sealed_bytes,
                previous_bytes,
            } => Forecast {
                added: sealed_bytes,
                replaced: previous_bytes.unwrap_or(0),
                new_slug: previous_bytes.is_none(),
                // Account + primary key, shared slug, owner and upstream indexes.
                trees: if previous_bytes.is_none() { 5 } else { 1 },
                ..Default::default()
            },
            Self::Edition {
                bindings_bytes,
                dependencies_bytes,
                archived_bytes,
                new_profile,
            } => Forecast {
                added: bindings_bytes.saturating_add(dependencies_bytes),
                new_slug: new_profile,
                rewritten: archived_bytes,
                // Edition + four indexes, event + unique ID, sqlite_sequence
                // and journal head. Add profile + two indexes, or the pointer
                // update, archived row and its expiry index entry.
                trees: 12,
                ..Default::default()
            },
            Self::Upstream { bytes } => Forecast {
                added: bytes,
                new_slug: true,
                // Table + two unique indexes + hub_meta.access_revision.
                trees: 4,
                ..Default::default()
            },
            Self::Approval { row_bytes } => Forecast {
                rewritten: row_bytes,
                trees: 2,
                ..Default::default()
            },
            Self::Discovery {
                bytes,
                previous_bytes,
                registration_bytes,
            } => Forecast {
                added: bytes,
                replaced: previous_bytes,
                rewritten: registration_bytes,
                trees: 1,
                ..Default::default()
            },
        }
    }
}

impl WriteTx<'_> {
    /// Call after checking the base, dependencies and unchanged case.
    /// Include the complete transition (including its event) in the closure.
    /// Propagate errors to roll back the command's savepoint and effects.
    pub(crate) fn write_catalog(
        &mut self,
        change: CatalogWrite,
        write: impl FnOnce(&mut Self) -> Result<(), StorageError>,
    ) -> Result<(), StorageError> {
        let forecast = change.forecast();
        let mut next = self.catalog;
        next.release(forecast.replaced as u64)?;
        let bytes = next.bytes.checked_add(forecast.added as u64);
        let slugs = next.slugs.checked_add(u64::from(forecast.new_slug));
        match (bytes, slugs) {
            (Some(bytes), Some(slugs))
                if bytes <= self.config.max_catalog_bytes
                    && slugs <= self.config.max_catalog_slugs =>
            {
                next = CatalogUsage { bytes, slugs };
            }
            (bytes, _) => {
                // Catalog registry slugs are retained permanently; only byte
                // quota exhaustion can be relieved by waking retention GC.
                if bytes.is_none_or(|b| b > self.config.max_catalog_bytes) {
                    self.note_catalog_pressure();
                }
                return Err(StorageError::StoragePressure);
            }
        }

        // Forecast one page per affected B-tree in addition to overflow
        // pages. SQLite may split more pages, so check the real count too.
        let overflow = |bytes: usize| (bytes as u64).div_ceil(u64::from(PAGE_SIZE - 4));
        self.check_catalog_pressure(
            overflow(forecast.added) + overflow(forecast.rewritten) + forecast.trees,
        )?;
        write(self)?;
        self.check_catalog_pressure(0)?;
        self.catalog = next;
        Ok(())
    }

    /// The FK cascade on an explicitly deleted agent also removes its grants.
    pub(crate) fn delete_principal_row(&mut self, principal: &str) -> rusqlite::Result<usize> {
        let bytes = self
            .conn()
            .prepare_cached(concat!(
                "SELECT coalesce(sum(",
                grant_bytes!(),
                "), 0) FROM grants WHERE principal_id = ?1"
            ))?
            .query_row([principal], |row| row.get::<_, u64>(0))?;
        let deleted = self
            .conn()
            .prepare_cached("DELETE FROM principals WHERE principal_id = ?1")?
            .execute([principal])?;
        if deleted != 0 {
            self.catalog.release(bytes)?;
        }
        Ok(deleted)
    }

    #[cfg(test)]
    pub(crate) fn reload_catalog_usage(&mut self) -> rusqlite::Result<()> {
        self.catalog = CatalogUsage::read(self.conn())?;
        Ok(())
    }
}
