//! Online copies read the active WAL. Restores work exclusively on a private
//! staging copy and never open the original snapshot through SQLite.

use std::fs::File;
use std::io;
use std::path::Path;

use efferian_platform::PrivateFs;
use efferian_protocol::{HistoryId, HubMode};
use rusqlite::config::DbConfig;
use rusqlite::{Connection, Transaction, TransactionBehavior};

use super::{
    BUSY_TIMEOUT, DATABASE, DatabaseIdentity, ExpectedHubIdentity, LockedStateDir,
    RESTORE_STAGING_DIR, RO, RW, SqliteSynchronous, StorageConfig, StorageError, WriteError,
    configure_writer, create_database_file, ensure_unpublished, inspect_files, publish_staged,
    read_header, read_identity,
};

pub(crate) struct SnapshotSource {
    conn: Connection,
    identity: DatabaseIdentity,
}

pub(crate) fn snapshot_source(state_dir: &Path) -> Result<SnapshotSource, StorageError> {
    let files = inspect_files(state_dir)?;
    if files.rollback && (files.wal || files.shm) {
        return Err(StorageError::SidecarConflict(super::SIDECARS[2]));
    }
    let conn = Connection::open_with_flags(state_dir.join(DATABASE), RO)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    // VACUUM INTO needs to write to the destination, so query_only must
    // remain off. The source file itself is open read-only.
    let identity = read_identity(&conn, u32::MAX)?;
    identity.require_installation()?;
    Ok(SnapshotSource { conn, identity })
}

impl SnapshotSource {
    pub(crate) fn write(self, target: &str) -> Result<(), StorageError> {
        self.conn.execute("VACUUM INTO ?1", [target])?;
        self.conn.close().map_err(|(_, error)| error)?;
        let (mut copy, identity) = open_copy(Path::new(target), u32::MAX)?;
        if self.identity != identity {
            return Err(StorageError::InvalidDatabase("snapshot identity changed"));
        }
        copy.pragma_update(None, "query_only", false)?;
        copy.pragma_update(None, "foreign_keys", true)?;
        copy.pragma_update(None, "synchronous", "FULL")?;
        let tx = copy.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if tx.execute("UPDATE hub_meta SET mode = 'snapshot' WHERE id = 1", [])? != 1 {
            return Err(StorageError::InvalidDatabase("snapshot marker"));
        }
        tx.commit()?;
        check_integrity(&copy)?;
        check_delete_journal(&copy)?;
        let expected = DatabaseIdentity {
            mode: HubMode::Snapshot,
            ..self.identity
        };
        if read_identity(&copy, u32::MAX)? != expected {
            return Err(StorageError::InvalidDatabase("invalid snapshot identity"));
        }
        copy.close().map_err(|(_, error)| error)?;
        Ok(())
    }
}

fn open_copy(
    path: &Path,
    max_page_count: u32,
) -> Result<(Connection, DatabaseIdentity), StorageError> {
    if read_header(path)?.wal {
        return Err(StorageError::InvalidDatabase(
            "expected a standalone snapshot",
        ));
    }
    let conn = Connection::open_with_flags(path, RW)?;
    conn.pragma_update(None, "query_only", true)?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    let identity = read_identity(&conn, max_page_count)?;
    check_delete_journal(&conn)?;
    Ok((conn, identity))
}

fn check_delete_journal(conn: &Connection) -> Result<(), StorageError> {
    let mode: String = conn.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
    if mode != "delete" {
        return Err(StorageError::InvalidDatabase(
            "expected delete journal mode",
        ));
    }
    Ok(())
}

fn check_integrity(conn: &Connection) -> Result<(), StorageError> {
    let mut statement = conn.prepare("PRAGMA integrity_check")?;
    let mut rows = statement.query([])?;
    let ok = match rows.next()? {
        Some(row) => row.get::<_, String>(0)? == "ok",
        None => false,
    };
    if !ok || rows.next()?.is_some() {
        return Err(StorageError::InvalidDatabase(
            "SQLite integrity check failed",
        ));
    }
    if conn.prepare("PRAGMA foreign_key_check")?.exists([])? {
        return Err(StorageError::InvalidDatabase(
            "SQLite foreign key check failed",
        ));
    }
    Ok(())
}

/// Copy from a verified file descriptor. The caller owns the recovery policy
/// and key publication, while staging, checkpoints and installation stay here.
pub(crate) fn restore_staged<T, E>(
    lock: &mut LockedStateDir,
    mut snapshot: File,
    expected: ExpectedHubIdentity,
    config: &StorageConfig,
    preflight: impl FnOnce(&Connection, HubMode) -> Result<(), E>,
    seed: impl FnOnce(&Transaction<'_>, HistoryId) -> Result<T, E>,
    publish_key: impl FnOnce() -> Result<(), E>,
) -> Result<T, WriteError<E>> {
    let path = lock.path();
    config.validate()?;
    ensure_unpublished(path)?;
    let staging =
        PrivateFs::create_ephemeral_dir(path, RESTORE_STAGING_DIR).map_err(StorageError::from)?;
    let source = staging.path().join(DATABASE);
    let mut file = create_database_file(&source)?;
    io::copy(&mut snapshot, &mut file).map_err(StorageError::from)?;
    let (mut conn, identity) = open_copy(&source, config.max_page_count)?;
    identity.check_key(&expected)?;
    check_integrity(&conn)?;
    preflight(&conn, identity.mode).map_err(WriteError::Domain)?;

    conn.pragma_update(None, "query_only", false)
        .map_err(StorageError::from)?;
    configure_writer(
        &conn,
        &StorageConfig {
            synchronous: SqliteSynchronous::Full,
            ..config.clone()
        },
    )?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(StorageError::from)?;
    let value = seed(&tx, identity.history_id).map_err(WriteError::Domain)?;
    tx.commit().map_err(StorageError::from)?;
    check_integrity(&conn)?;
    let restored = read_identity(&conn, config.max_page_count)?;
    restored.check_key(&expected)?;
    if restored.hub_id != identity.hub_id
        || restored.history_id == identity.history_id
        || restored.mode != HubMode::Recovery
    {
        return Err(StorageError::InvalidDatabase("invalid recovery identity").into());
    }
    publish_staged(conn, file, &source, path, publish_key)?;
    Ok(value)
}
