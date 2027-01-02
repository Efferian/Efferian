mod snapshot;
pub(crate) use snapshot::{restore_staged, snapshot_source};

use std::fs::{self, File, Metadata, OpenOptions, Permissions};
use std::io;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use efferian_platform::{FileLock, PlatformError, PrivateFs};
use efferian_protocol::{HistoryId, HubId, HubMode, local::HubPins};
use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior, params};

use super::{
    BUSY_TIMEOUT, CURRENT_SCHEMA_VERSION, PAGE_SIZE, SqliteSynchronous, StorageClock,
    StorageConfig, StorageError, WriteError,
};

pub(crate) const DATABASE: &str = "hub.sqlite3";
pub(crate) const SIDECARS: [&str; 3] =
    ["hub.sqlite3-wal", "hub.sqlite3-shm", "hub.sqlite3-journal"];
pub(crate) const RESTORE_STAGING_DIR: &str = ".staging-hub-restore";
pub(crate) const STAGING_DIR: &str = ".staging-hub-init";
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const SQLITE_HEADER_LEN: usize = 64;
const STATEMENT_CACHE_CAPACITY: usize = 256;
pub(super) const WAL_FILE: &str = SIDECARS[0];
const SHM_FILE: &str = SIDECARS[1];

const NOFOLLOW: OpenFlags = OpenFlags::SQLITE_OPEN_NO_MUTEX.union(OpenFlags::SQLITE_OPEN_NOFOLLOW);
const RW: OpenFlags = NOFOLLOW.union(OpenFlags::SQLITE_OPEN_READ_WRITE);
const RO: OpenFlags = NOFOLLOW.union(OpenFlags::SQLITE_OPEN_READ_ONLY);

#[derive(Debug)]
pub struct LockedStateDir {
    path: PathBuf,
    _lock: FileLock,
    pins: Option<HubPins>,
}

impl LockedStateDir {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn lock_inode(&self) -> Result<(u64, u64), StorageError> {
        Ok(self._lock.inode()?)
    }

    /// The coordinator created this sidecar before authorizing a launch.
    /// Never replace a missing lock while claiming a managed installation.
    pub(crate) fn managed(path: PathBuf, pins: Option<HubPins>) -> Result<Self, StorageError> {
        let lock = FileLock::acquire_existing_within(
            &path.join("hub.lock"),
            std::time::Duration::from_millis(250),
        )?;
        Ok(Self {
            path,
            _lock: lock,
            pins,
        })
    }

    /// Verify a fully published bootstrap without starting a writer.
    pub(crate) fn bootstrap_reader(
        &self,
        expected: &ExpectedHubIdentity,
        pins: HubPins,
        config: &StorageConfig,
    ) -> Result<Connection, StorageError> {
        let files = inspect_files(&self.path)?;
        let conn = open_reader(&self.path.join(DATABASE))?;
        validate_identity(&conn, expected, config, files.wal, Some(pins))?;
        Ok(conn)
    }
}

pub fn acquire_state_lock(state_dir: &Path) -> Result<LockedStateDir, StorageError> {
    let path = PrivateFs::ensure_private_dir(state_dir)?;
    let lock = FileLock::acquire_exclusive(&path.join("hub.lock"))?;
    Ok(LockedStateDir {
        path,
        _lock: lock,
        pins: None,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenMode {
    Offline,
    Serve,
}

pub struct ExpectedHubIdentity {
    pub active_key_id: i64,
    pub master_key_fingerprint: String,
}

pub struct NewHubIdentity {
    pub hub_id: HubId,
    pub history_id: HistoryId,
    pub mode: HubMode,
    pub active_key_id: i64,
    pub master_key_fingerprint: String,
}

pub struct OpenedDb {
    // Field order keeps the instance lock held until the connection closes.
    pub(super) conn: Connection,
    pub(super) config: StorageConfig,
    pub(super) clock: Arc<dyn StorageClock>,
    pub(super) hub_id: HubId,
    pub(super) history_id: HistoryId,
    pub(super) hub_mode: HubMode,
    pub(super) mode: OpenMode,
    pub(super) lock: LockedStateDir,
}

impl OpenedDb {
    pub fn hub_id(&self) -> &HubId {
        &self.hub_id
    }

    pub fn history_id(&self) -> &HistoryId {
        &self.history_id
    }

    pub fn hub_mode(&self) -> HubMode {
        self.hub_mode
    }

    pub fn run_offline_tx<T, E>(
        mut self,
        op: impl FnOnce(&Transaction<'_>) -> Result<T, E>,
    ) -> Result<OfflineTxOutcome<T>, WriteError<E>> {
        if self.mode != OpenMode::Offline {
            return Err(
                StorageError::InvalidConfig("offline transaction requires offline mode").into(),
            );
        }
        let value = immediate(&mut self.conn, op)?;
        let Self {
            conn, lock, config, ..
        } = self;
        let checkpoint = truncate_checkpoint(&conn, config.shutdown_checkpoint_timeout)
            .unwrap_or_else(WalCheckpointOutcome::Failed);
        let close = close_writer(conn);
        drop(lock);
        Ok(OfflineTxOutcome {
            value,
            checkpoint: close.map_or_else(WalCheckpointOutcome::Failed, |()| checkpoint),
        })
    }
}

#[derive(Debug)]
pub enum WalCheckpointOutcome {
    Truncated,
    Incomplete {
        busy: i32,
        log: i32,
        checkpointed: i32,
    },
    Failed(StorageError),
}

#[derive(Debug)]
pub struct OfflineTxOutcome<T> {
    pub value: T,
    pub checkpoint: WalCheckpointOutcome,
}

/// Seed a fresh installation. The key is published only after SQLite has
/// closed a durable, complete database, just before installing its final name.
pub fn create_staged<T, E>(
    lock: &mut LockedStateDir,
    identity: NewHubIdentity,
    config: &StorageConfig,
    clock: &dyn StorageClock,
    seed: impl FnOnce(&Transaction<'_>) -> Result<T, E>,
    publish_key: impl FnOnce() -> Result<(), E>,
) -> Result<T, WriteError<E>> {
    let path = lock.path();
    config.validate()?;
    ensure_unpublished(path)?;
    clean_staging(path)?;
    let staging = PrivateFs::create_ephemeral_dir(path, STAGING_DIR).map_err(StorageError::from)?;
    let source = staging.path().join(DATABASE);
    let file = create_database_file(&source)?;
    let mut conn = Connection::open_with_flags(&source, RW).map_err(StorageError::from)?;
    conn.pragma_update(None, "page_size", PAGE_SIZE)
        .map_err(StorageError::from)?;
    conn.pragma_update(None, "auto_vacuum", "INCREMENTAL")
        .map_err(StorageError::from)?;
    configure_writer(&conn, config)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(StorageError::from)?;
    tx.execute_batch(include_str!("v2.sql"))
        .map_err(StorageError::from)?;
    tx.execute(
        "INSERT INTO hub_meta(id, hub_id, history_id, mode, active_key_id, master_key_fingerprint,
                              created_at_ms, updated_at_ms)
         VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?6)",
        params![
            identity.hub_id.to_string(),
            identity.history_id.to_string(),
            identity.mode.as_str(),
            identity.active_key_id,
            identity.master_key_fingerprint,
            clock.wall_now_ms(),
        ],
    )
    .map_err(StorageError::from)?;
    tx.pragma_update(None, "user_version", CURRENT_SCHEMA_VERSION)
        .map_err(StorageError::from)?;
    let value = seed(&tx).map_err(WriteError::Domain)?;
    #[cfg(test)]
    super::tests::stage_point("pre-commit");
    tx.commit().map_err(StorageError::from)?;
    publish_staged(conn, file, &source, path, publish_key)?;
    Ok(value)
}

fn create_database_file(path: &Path) -> Result<File, StorageError> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.set_permissions(Permissions::from_mode(0o600))?;
    Ok(file)
}

fn publish_staged<E>(
    conn: Connection,
    file: File,
    source: &Path,
    path: &Path,
    publish_key: impl FnOnce() -> Result<(), E>,
) -> Result<(), WriteError<E>> {
    if !matches!(
        truncate_checkpoint(&conn, BUSY_TIMEOUT)?,
        WalCheckpointOutcome::Truncated
    ) {
        return Err(StorageError::InvalidDatabase("staged WAL was not truncated").into());
    }
    close_writer(conn)?;
    file.sync_all().map_err(StorageError::from)?;
    let source_dir = source.parent().ok_or(StorageError::InvalidDatabase(
        "staged database has no parent directory",
    ))?;
    let staging = File::open(source_dir).map_err(StorageError::from)?;
    let parent = File::open(path).map_err(StorageError::from)?;
    ensure_unpublished(path)?;
    #[cfg(test)]
    super::tests::stage_point("pre-key");
    publish_key().map_err(WriteError::Domain)?;
    ensure_unpublished(path)?;
    #[cfg(test)]
    super::tests::stage_point("pre-link");
    fs::hard_link(source, path.join(DATABASE)).map_err(StorageError::from)?;
    #[cfg(test)]
    super::tests::stage_point("post-link");

    // From here on the published name can already be durable. Sync both the
    // staging directory (for the unlink) and the state directory (for the link).
    fs::remove_file(source)
        .and_then(|()| staging.sync_all())
        .and_then(|()| parent.sync_all())
        .map_err(StorageError::PublishedDurabilityUnknown)?;
    #[cfg(test)]
    super::tests::stage_point("post-sync");
    Ok(())
}

pub fn open_existing(
    lock: LockedStateDir,
    mode: OpenMode,
    expected: ExpectedHubIdentity,
    config: &StorageConfig,
    clock: Arc<dyn StorageClock>,
) -> Result<OpenedDb, StorageError> {
    config.validate()?;
    let path = lock.path();
    clean_staging(path)?;
    let database = path.join(DATABASE);
    let files = inspect_files(path)?;
    // `is_readonly("main")` checks only the main file; verify existing sidecars
    // are writable before SQLite opens them or attempts WAL recovery.
    for (present, name) in [
        (files.wal, WAL_FILE),
        (files.shm, SHM_FILE),
        (files.rollback, SIDECARS[2]),
    ] {
        if present {
            check_private_writable(&path.join(name))?;
        }
    }

    let conn = Connection::open_with_flags(&database, RW)?;
    if files.wal {
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    }
    // SQLite can satisfy a read-write open by falling back to read-only.
    // Check before any read so WAL recovery never surfaces as a raw SQLite error.
    if conn.is_readonly("main")? {
        return Err(StorageError::ReadOnlyDatabase);
    }
    if files.rollback {
        preflight_rollback_journal(path, &expected, config, &files, lock.pins)?;
    }
    let identity = validate_identity(&conn, &expected, config, files.wal, lock.pins)?;
    conn.pragma_update(None, "query_only", false)?;
    configure_writer(&conn, config)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, false)?;

    Ok(OpenedDb {
        conn,
        config: config.clone(),
        clock,
        hub_id: identity.hub_id,
        history_id: identity.history_id,
        hub_mode: identity.mode,
        mode,
        lock,
    })
}

struct DatabaseHeader {
    wal: bool,
    user_version: i64,
}

// Read the file header before SQLite touches any journal. Both on-disk read
// and write versions must describe the same format.
fn read_header(database: &Path) -> Result<DatabaseHeader, StorageError> {
    let mut header = [0; SQLITE_HEADER_LEN];
    let db_len = match PrivateFs::read_private_file_header(database, &mut header) {
        Ok(len) => len,
        Err(PlatformError::Io { source, .. }) if source.kind() == io::ErrorKind::UnexpectedEof => {
            return Err(StorageError::InvalidDatabase(
                "expected a SQLite database file",
            ));
        }
        Err(error) => return Err(error.into()),
    };
    if db_len < 100 {
        return Err(StorageError::InvalidDatabase(
            "expected a SQLite database file",
        ));
    }
    if &header[..SQLITE_MAGIC.len()] != SQLITE_MAGIC {
        return Err(StorageError::InvalidDatabase("invalid SQLite header"));
    }
    if u32::from(u16::from_be_bytes([header[16], header[17]])) != PAGE_SIZE {
        return Err(StorageError::InvalidDatabase("page_size"));
    }
    let wal = match &header[18..20] {
        [1, 1] => false,
        [2, 2] => true,
        _ => return Err(StorageError::InvalidDatabase("SQLite read/write format")),
    };
    let version = i32::from_be_bytes([header[60], header[61], header[62], header[63]]);
    Ok(DatabaseHeader {
        wal,
        user_version: i64::from(version),
    })
}

#[derive(Default)]
struct DatabaseFiles {
    wal_format: bool,
    wal: bool,
    shm: bool,
    rollback: bool,
}

fn inspect_files(path: &Path) -> Result<DatabaseFiles, StorageError> {
    let header = read_header(&path.join(DATABASE))?;
    let mut files = DatabaseFiles {
        wal_format: header.wal,
        ..DatabaseFiles::default()
    };
    for name in SIDECARS {
        let sidecar = path.join(name);
        if let Some(metadata) = entry_metadata(&sidecar)? {
            if !metadata.is_file() {
                return Err(StorageError::SidecarConflict(name));
            }
            PrivateFs::verify_private_file(&sidecar)?;
            files.wal |= name == WAL_FILE;
            files.shm |= name == SHM_FILE;
            files.rollback |= name == SIDECARS[2];
        }
    }
    // Reject leftover WAL sidecars beside a non-WAL database (such as a restored
    // VACUUM INTO snapshot) before SQLite can replay mismatched pages into it.
    if !header.wal && (files.wal || files.shm) {
        return Err(StorageError::SidecarConflict(if files.wal {
            WAL_FILE
        } else {
            SHM_FILE
        }));
    }

    // Even a read-only SQLite connection may create an empty WAL. Reject
    // incompatible standalone files first. An existing journal can supersede
    // page one, so only SQLite can determine the version in that case.
    if !files.wal && !files.rollback {
        check_version(header.user_version)?;
    }
    Ok(files)
}

// The first read on an RW connection can recover a hot journal even under
// query_only. Check the recovered state on a copy before reading the original.
fn preflight_rollback_journal(
    path: &Path,
    expected: &ExpectedHubIdentity,
    config: &StorageConfig,
    files: &DatabaseFiles,
    pins: Option<HubPins>,
) -> Result<(), StorageError> {
    // A cold journal in rollback mode can be validated in place. In WAL
    // format even a read-only probe can create missing WAL and SHM files.
    if !files.wal_format {
        let reader = Connection::open_with_flags(path.join(DATABASE), RO)?;
        match validate_identity(&reader, expected, config, false, pins) {
            Ok(_) => return Ok(()),
            Err(StorageError::Sqlite(rusqlite::Error::SqliteFailure(code, _)))
                if code.extended_code == rusqlite::ffi::SQLITE_READONLY_ROLLBACK => {}
            Err(error) => return Err(error),
        }
    }

    let scratch = PrivateFs::create_ephemeral_dir(path, STAGING_DIR)?;
    let sources = [DATABASE, SIDECARS[2]]
        .into_iter()
        .chain(files.wal.then_some(WAL_FILE));
    for name in sources {
        let dest = scratch.path().join(name);
        fs::copy(path.join(name), &dest)?;
        fs::set_permissions(&dest, Permissions::from_mode(0o600))?;
    }
    let copy = Connection::open_with_flags(scratch.path().join(DATABASE), RW)?;
    validate_identity(&copy, expected, config, files.wal, pins)?;
    Ok(())
}

#[derive(PartialEq, Eq)]
struct DatabaseIdentity {
    hub_id: HubId,
    history_id: HistoryId,
    mode: HubMode,
    active_key_id: i64,
    master_key_fingerprint: String,
}

impl DatabaseIdentity {
    fn check_key(&self, expected: &ExpectedHubIdentity) -> Result<(), StorageError> {
        if self.active_key_id != expected.active_key_id
            || self.master_key_fingerprint != expected.master_key_fingerprint
        {
            return Err(StorageError::IdentityMismatch);
        }
        Ok(())
    }

    fn require_installation(&self) -> Result<(), StorageError> {
        if self.mode == HubMode::Snapshot {
            return Err(StorageError::SnapshotCannotServe);
        }
        Ok(())
    }
}

fn validate_identity(
    conn: &Connection,
    expected: &ExpectedHubIdentity,
    config: &StorageConfig,
    wal_existed: bool,
    pins: Option<HubPins>,
) -> Result<DatabaseIdentity, StorageError> {
    if wal_existed {
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    }
    conn.busy_timeout(BUSY_TIMEOUT)?;
    conn.pragma_update(None, "query_only", true)?;
    let identity = read_identity(conn, config.max_page_count)?;
    identity.check_key(expected)?;
    identity.require_installation()?;
    if let Some(pins) = pins
        && (identity.mode != HubMode::Live
            || identity.hub_id != pins.hub_id
            || identity.history_id != pins.history_id)
    {
        return Err(StorageError::IdentityMismatch);
    }
    Ok(identity)
}

fn check_version(found: i64) -> Result<(), StorageError> {
    if found != i64::from(CURRENT_SCHEMA_VERSION) {
        return Err(StorageError::UnsupportedSchemaVersion {
            found,
            supported: CURRENT_SCHEMA_VERSION,
        });
    }
    Ok(())
}

fn read_identity(conn: &Connection, max_page_count: u32) -> Result<DatabaseIdentity, StorageError> {
    check_version(conn.pragma_query_value(None, "user_version", |row| row.get(0))?)?;
    check_pragma(conn, "page_size", i64::from(PAGE_SIZE))?;
    check_pragma(conn, "auto_vacuum", 2)?;
    let actual_page_count: u32 = conn.pragma_query_value(None, "page_count", |row| row.get(0))?;
    if actual_page_count > max_page_count {
        return Err(StorageError::QuotaBelowCurrentPages {
            requested: max_page_count,
            actual_page_count,
        });
    }
    let mut stmt = conn.prepare(
        "SELECT id, hub_id, history_id, mode, active_key_id, master_key_fingerprint,
                events_head_seq, events_pruned_through_seq, history_floor_seq
         FROM hub_meta LIMIT 2",
    )?;
    let mut rows = stmt.query([])?;
    let row = rows
        .next()?
        .ok_or(StorageError::InvalidDatabase("missing Hub identity"))?;
    let head: i64 = row.get(6)?;
    let pruned: i64 = row.get(7)?;
    let floor: i64 = row.get(8)?;
    if row.get::<_, i64>(0)? != 1 || !(0..=head).contains(&pruned) || !(0..=head).contains(&floor) {
        return Err(StorageError::InvalidDatabase("invalid Hub metadata"));
    }
    let identity = DatabaseIdentity {
        hub_id: row
            .get::<_, String>(1)?
            .parse()
            .map_err(|_| StorageError::InvalidDatabase("invalid Hub ID"))?,
        history_id: row
            .get::<_, String>(2)?
            .parse()
            .map_err(|_| StorageError::InvalidDatabase("invalid history ID"))?,
        mode: row
            .get::<_, String>(3)?
            .parse()
            .map_err(|_| StorageError::InvalidDatabase("invalid Hub mode"))?,
        active_key_id: row.get(4)?,
        master_key_fingerprint: row.get(5)?,
    };
    if rows.next()?.is_some() {
        return Err(StorageError::InvalidDatabase("multiple Hub identity rows"));
    }
    Ok(identity)
}

fn check_pragma(conn: &Connection, name: &'static str, expected: i64) -> Result<(), StorageError> {
    let actual = conn.pragma_query_value(None, name, |row| row.get::<_, i64>(0))?;
    if actual != expected {
        return Err(StorageError::InvalidDatabase(name));
    }
    Ok(())
}

fn configure_writer(conn: &Connection, config: &StorageConfig) -> Result<(), StorageError> {
    conn.set_prepared_statement_cache_capacity(STATEMENT_CACHE_CAPACITY);
    conn.busy_timeout(BUSY_TIMEOUT)?;
    let mode: String =
        conn.pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(StorageError::InvalidDatabase("journal_mode"));
    }
    let synchronous = match config.synchronous {
        SqliteSynchronous::Full => 2,
        SqliteSynchronous::Normal => 1,
    };
    for (name, value) in [
        ("foreign_keys", 1),
        ("synchronous", synchronous),
        ("secure_delete", 1),
        ("wal_autocheckpoint", 1000),
        ("journal_size_limit", config.journal_size_limit_bytes),
        ("temp_store", 2),
        ("cache_size", -16_000),
    ] {
        conn.pragma_update(None, name, value)?;
        check_pragma(conn, name, value)?;
    }
    check_pragma(conn, "page_size", i64::from(PAGE_SIZE))?;
    check_pragma(conn, "auto_vacuum", 2)?;
    check_pragma(conn, "busy_timeout", 5000)?;
    let requested = config.max_page_count;
    let actual_page_count =
        conn.pragma_update_and_check(None, "max_page_count", requested, |row| row.get(0))?;
    if actual_page_count != requested {
        return Err(StorageError::QuotaBelowCurrentPages {
            requested,
            actual_page_count,
        });
    }
    Ok(())
}

pub(super) fn open_reader(path: &Path) -> Result<Connection, StorageError> {
    let conn = Connection::open_with_flags(path, RO)?;
    conn.set_prepared_statement_cache_capacity(STATEMENT_CACHE_CAPACITY);
    conn.busy_timeout(BUSY_TIMEOUT)?;
    for (name, value) in [("query_only", 1), ("temp_store", 2), ("cache_size", -2000)] {
        conn.pragma_update(None, name, value)?;
        check_pragma(&conn, name, value)?;
    }
    check_pragma(&conn, "busy_timeout", 5000)?;
    Ok(conn)
}

pub(super) fn database_path(lock: &LockedStateDir) -> PathBuf {
    lock.path().join(DATABASE)
}

fn entry_metadata(path: &Path) -> io::Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn check_private_writable(path: &Path) -> Result<(), StorageError> {
    match PrivateFs::verify_private_file_writable(path) {
        Ok(()) => Ok(()),
        Err(PlatformError::Io { source, .. })
            if matches!(
                source.kind(),
                io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem
            ) =>
        {
            Err(StorageError::ReadOnlyDatabase)
        }
        Err(error) => Err(error.into()),
    }
}

fn ensure_unpublished(path: &Path) -> Result<(), StorageError> {
    if entry_metadata(&path.join(DATABASE))?.is_some() {
        return Err(StorageError::AlreadyInitialized);
    }
    for name in SIDECARS {
        if entry_metadata(&path.join(name))?.is_some() {
            return Err(StorageError::SidecarConflict(name));
        }
    }
    Ok(())
}

fn clean_staging(path: &Path) -> Result<(), StorageError> {
    let staging = path.join(STAGING_DIR);
    if let Some(metadata) = entry_metadata(&staging)? {
        if !metadata.is_dir() {
            return Err(StorageError::SidecarConflict(STAGING_DIR));
        }
        let staging = PrivateFs::ensure_private_dir(&staging)?;
        PrivateFs::wipe_private_dir_contents(&staging)?;
        fs::remove_dir(staging)?;
    }
    Ok(())
}

pub(super) fn immediate<T, E>(
    conn: &mut Connection,
    op: impl FnOnce(&Transaction<'_>) -> Result<T, E>,
) -> Result<T, WriteError<E>> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(StorageError::from)?;
    let value = op(&tx).map_err(WriteError::Domain)?;
    tx.commit().map_err(|_| WriteError::CommitOutcomeUnknown)?;
    Ok(value)
}

pub(super) fn truncate_checkpoint(
    conn: &Connection,
    timeout: Duration,
) -> Result<WalCheckpointOutcome, StorageError> {
    conn.busy_timeout(timeout)?;
    let result = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
        Ok(match (row.get(0)?, row.get(1)?, row.get(2)?) {
            (0, 0, 0) => WalCheckpointOutcome::Truncated,
            (busy, log, checkpointed) => WalCheckpointOutcome::Incomplete {
                busy,
                log,
                checkpointed,
            },
        })
    });
    conn.busy_timeout(BUSY_TIMEOUT)?;
    Ok(result?)
}

pub(super) fn close_writer(conn: Connection) -> Result<(), StorageError> {
    // A second, implicit close-time checkpoint could repeat a blocked truncate.
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    conn.close().map_err(|(_, error)| error)?;
    Ok(())
}
