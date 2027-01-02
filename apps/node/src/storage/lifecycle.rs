use std::{
    ffi::OsStr,
    fs::{self, File, OpenOptions, Permissions},
    io::{self, Read as _},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use efferian_platform::{FileLock, PrivateFs};
use efferian_protocol::local::{Installation, LocalId};
use rusqlite::{Connection, OpenFlags, config::DbConfig, params};

use super::{Identity, now_ms};
use crate::Error;

const DATABASE: &str = "node.sqlite3";
const SIDECARS: [&str; 3] = [
    "node.sqlite3-wal",
    "node.sqlite3-shm",
    "node.sqlite3-journal",
];
const STAGING: &str = ".node-sqlite-stage";
const SCHEMA_VERSION: i64 = 2;
const RW: OpenFlags = OpenFlags::SQLITE_OPEN_READ_WRITE.union(OpenFlags::SQLITE_OPEN_NOFOLLOW);
const RO: OpenFlags = OpenFlags::SQLITE_OPEN_READ_ONLY.union(OpenFlags::SQLITE_OPEN_NOFOLLOW);

pub struct LockedState {
    path: PathBuf,
    _lock: FileLock,
}

impl LockedState {
    pub fn acquire(path: &Path, create: bool) -> Result<Self, Error> {
        if !create {
            fs::symlink_metadata(path)?;
        }
        require_standalone(path)?;
        let path = PrivateFs::ensure_private_dir(path)?;
        require_standalone(&path)?;
        let lock = FileLock::acquire_exclusive(&path.join("node.lock"))?;
        require_standalone(&path)?;
        Ok(Self { path, _lock: lock })
    }

    pub(crate) fn acquire_managed(path: PathBuf) -> Result<Self, Error> {
        let lock = FileLock::acquire_existing_within(
            &path.join("node.lock"),
            std::time::Duration::from_millis(250),
        )?;
        Ok(Self { path, _lock: lock })
    }

    pub(crate) fn lock_inode(&self) -> Result<(u64, u64), Error> {
        Ok(self._lock.inode()?)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn token(&self) -> PathBuf {
        self.path.join("node.token")
    }

    pub(crate) fn verify_existing_token(&self) -> Result<(), Error> {
        let path = self.token();
        if exists(&path)? {
            PrivateFs::verify_private_file(&path)?;
        }
        Ok(())
    }

    pub fn has_database(&self) -> Result<bool, Error> {
        recover_staging(&self.path)?;
        exists(&self.path.join(DATABASE))
    }

    pub fn ensure_unpublished(&self) -> Result<(), Error> {
        for name in [DATABASE, "node.token"].into_iter().chain(SIDECARS) {
            if exists(&self.path.join(name))? {
                return Err(Error::Invalid("Node state already exists"));
            }
        }
        Ok(())
    }

    pub(crate) fn ensure_no_staging(&self) -> Result<(), Error> {
        if exists(&self.path.join(STAGING))? {
            return Err(Error::Invalid("Node staging directory already exists"));
        }
        Ok(())
    }
}

fn require_standalone(path: &Path) -> Result<(), Error> {
    if exists(&path.join("managed"))? || is_managed_node_dir(path)? {
        return Err(Error::Invalid("use efferian local for a managed Node"));
    }
    Ok(())
}

pub(super) fn same_directory(first: &Path, second: &Path) -> bool {
    match (fs::metadata(first), fs::metadata(second)) {
        (Ok(a), Ok(b)) => a.is_dir() && b.is_dir() && a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

pub(super) fn is_managed_node_dir(path: &Path) -> Result<bool, Error> {
    if !path
        .file_name()
        .and_then(OsStr::to_str)
        .is_some_and(|name| name.eq_ignore_ascii_case("node"))
    {
        return Ok(false);
    }
    let root = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let hub_marker = root.join("hub").join("managed");
    if let Ok(file) = PrivateFs::open_regular_file_nonblocking(&hub_marker) {
        let mut bytes = Vec::new();
        if file.take(129).read_to_end(&mut bytes).is_ok()
            && std::str::from_utf8(&bytes)
                .ok()
                .and_then(|s| s.parse::<LocalId>().ok())
                .is_some()
        {
            return Ok(true);
        }
    }
    let record = root.join("local.json");
    if let Ok(file) = PrivateFs::open_regular_file_nonblocking(&record) {
        const MAX_RECORD_BYTES: u64 = 64 * 1024;
        let mut bytes = Vec::new();
        if file
            .take(MAX_RECORD_BYTES + 1)
            .read_to_end(&mut bytes)
            .is_ok()
            && bytes.len() as u64 <= MAX_RECORD_BYTES
            && (Installation::decode(&bytes, root).is_ok()
                || serde_json::from_slice::<Installation>(&bytes).is_ok_and(|decoded| {
                    same_directory(&decoded.root, root)
                        && Installation::decode(&bytes, &decoded.root).is_ok()
                }))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn exists(path: &Path) -> Result<bool, Error> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn recover_staging(parent: &Path) -> Result<(), Error> {
    let stage = parent.join(STAGING);
    if !exists(&stage)? {
        return Ok(());
    }
    // A crash between link and unlink can leave both names for the same inode.
    // Only remove files in the private staging directory.
    let stage = PrivateFs::ensure_private_dir(&stage)?;
    if let (Ok(source), Ok(published)) = (
        fs::symlink_metadata(stage.join(DATABASE)),
        fs::symlink_metadata(parent.join(DATABASE)),
    ) && source.is_file()
        && source.ino() == published.ino()
        && source.dev() == published.dev()
    {
        fs::remove_file(stage.join(DATABASE))?;
        File::open(parent)?.sync_all()?;
    }
    PrivateFs::wipe_private_dir_contents(&stage)?;
    fs::remove_dir(stage)?;
    Ok(())
}

pub fn create_staged(
    state: &LockedState,
    identity: &Identity,
    max_pages: u32,
) -> Result<(), Error> {
    recover_staging(state.path())?;
    state.ensure_unpublished()?;
    let stage = PrivateFs::create_ephemeral_dir(state.path(), STAGING)?;
    let source = stage.path().join(DATABASE);
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&source)?;
    file.set_permissions(Permissions::from_mode(0o600))?;
    let mut conn = Connection::open_with_flags(&source, RW)?;
    conn.pragma_update(None, "page_size", 4096)?;
    conn.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
    configure(&conn, max_pages)?;
    let tx = conn.transaction()?;
    tx.execute_batch(include_str!("v2.sql"))?;
    tx.execute(
        "INSERT INTO node_meta(id,node_id,hub_url,hub_id,history_id,enrolled_at_ms)
         VALUES(1,?1,?2,?3,?4,?5)",
        params![
            identity.node_id.to_string(),
            identity.hub_url.as_str(),
            identity.hub_id.to_string(),
            identity.history_id.to_string(),
            now_ms()
        ],
    )?;
    tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    tx.commit()?;
    checkpoint(&conn)?;
    conn.close().map_err(|(_, error)| error)?;
    file.sync_all()?;
    state.ensure_unpublished()?;
    fs::hard_link(&source, state.path().join(DATABASE))?;
    fs::remove_file(&source)?;
    File::open(state.path())?.sync_all()?;
    Ok(())
}

pub fn inspect(state: &LockedState, max_pages: u32) -> Result<Identity, Error> {
    recover_staging(state.path())?;
    let path = state.path().join(DATABASE);
    let mut header = [0; 100];
    PrivateFs::read_private_file_header(&path, &mut header)?;
    if &header[..16] != b"SQLite format 3\0" {
        return Err(Error::Invalid("invalid Node SQLite header"));
    }
    let wal_format = header[18..20] == [2, 2];
    let mut present = Vec::new();
    for name in SIDECARS {
        let sidecar = state.path().join(name);
        if exists(&sidecar)? {
            if !wal_format && name != SIDECARS[2] {
                return Err(Error::Invalid(
                    "Node SQLite sidecar conflicts with database header",
                ));
            }
            PrivateFs::verify_private_file_writable(&sidecar)?;
            present.push(name);
        }
    }
    if present.is_empty() && !wal_format {
        return validate(&Connection::open_with_flags(&path, RO)?, max_pages);
    }
    let wal_has_data =
        present.contains(&SIDECARS[0]) && fs::metadata(state.path().join(SIDECARS[0]))?.len() != 0;
    if present.contains(&SIDECARS[2]) {
        // Recovery can write into a database with a hot rollback journal.
        // Validate a separate copy before allowing writes to the original.
        let stage = PrivateFs::create_ephemeral_dir(state.path(), STAGING)?;
        for name in [DATABASE, SIDECARS[0], SIDECARS[2]] {
            if name == DATABASE || present.contains(&name) {
                let dest = stage.path().join(name);
                fs::copy(state.path().join(name), &dest)?;
                fs::set_permissions(&dest, Permissions::from_mode(0o600))?;
            }
        }
        return validate(
            &Connection::open_with_flags(stage.path().join(DATABASE), RW)?,
            max_pages,
        );
    }
    if wal_has_data {
        // Under node.lock the data files are stable. Read their existing pages
        // through aliases while SQLite builds its WAL index in private staging.
        let stage = PrivateFs::create_ephemeral_dir(state.path(), STAGING)?;
        for name in [DATABASE, SIDECARS[0]] {
            fs::hard_link(state.path().join(name), stage.path().join(name))?;
        }
        let identity = validate(
            &Connection::open_with_flags(stage.path().join(DATABASE), RO)?,
            max_pages,
        );
        stage.remove()?;
        return identity;
    }
    // Immutable reads avoid creating sidecars for a clean WAL database.
    let version = i64::from(u32::from_be_bytes([
        header[60], header[61], header[62], header[63],
    ]));
    if version != SCHEMA_VERSION {
        return Err(Error::Invalid("unsupported Node SQLite schema version"));
    }
    let mut uri =
        url::Url::from_file_path(&path).map_err(|()| Error::Invalid("invalid database path"))?;
    uri.set_query(Some("immutable=1"));
    let conn = Connection::open_with_flags(uri.as_str(), RO | OpenFlags::SQLITE_OPEN_URI)?;
    validate(&conn, max_pages)
}

fn validate(conn: &Connection, max_pages: u32) -> Result<Identity, Error> {
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    conn.pragma_update(None, "query_only", true)?;
    let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version != SCHEMA_VERSION {
        return Err(Error::Invalid("unsupported Node SQLite schema version"));
    }
    check_pragma(conn, "page_size", 4096)?;
    check_pragma(conn, "auto_vacuum", 2)?;
    let pages: u32 = conn.pragma_query_value(None, "page_count", |row| row.get(0))?;
    if pages > max_pages {
        return Err(Error::Invalid(
            "Node database exceeds the configured page limit",
        ));
    }
    let (node_id, hub_url, hub_id, history): (String, String, String, String) = conn.query_row(
        "SELECT node_id,hub_url,hub_id,history_id FROM node_meta WHERE id=1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )?;
    // Resolve every required receipt column before contacting the Hub,
    // without scanning the pending queue.
    conn.prepare(super::NEXT_RECEIPT)?;
    // Both range probes use the request key index. A registration cannot
    // inherit running or pending receipts from a different history.
    let mixed: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM execution_receipts WHERE origin_history_id < ?1)
             OR EXISTS(SELECT 1 FROM execution_receipts WHERE origin_history_id > ?1)",
        [&history],
        |row| row.get(0),
    )?;
    if mixed {
        return Err(Error::Invalid(
            "Node receipts belong to a different history",
        ));
    }
    Ok(Identity {
        node_id: node_id
            .parse()
            .map_err(|_| Error::Invalid("invalid Node identity on disk"))?,
        hub_id: hub_id
            .parse()
            .map_err(|_| Error::Invalid("invalid Hub ID on disk"))?,
        history_id: history
            .parse()
            .map_err(|_| Error::Invalid("invalid history ID on disk"))?,
        hub_url: efferian_protocol::parse_hub_base_url(&hub_url, true)
            .map_err(|_| Error::Invalid("invalid Hub URL on disk"))?,
    })
}

pub fn open_existing(state: &LockedState, max_pages: u32) -> Result<(Connection, Identity), Error> {
    let identity = inspect(state, max_pages)?;
    Ok((open_validated_writer(state, max_pages)?, identity))
}

pub(crate) fn verify_writer_path(state: &LockedState) -> Result<(), Error> {
    PrivateFs::verify_private_file_writable(&state.path().join(DATABASE))?;
    Ok(())
}

pub(crate) fn open_validated_writer(
    state: &LockedState,
    max_pages: u32,
) -> Result<Connection, Error> {
    let path = state.path().join(DATABASE);
    PrivateFs::verify_private_file_writable(&path)?;
    let conn = Connection::open_with_flags(path, RW)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    if conn.is_readonly("main")? {
        return Err(Error::Invalid("Node database is read-only"));
    }
    configure(&conn, max_pages)?;
    Ok(conn)
}

fn configure(conn: &Connection, max_pages: u32) -> Result<(), Error> {
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    conn.pragma_update(None, "foreign_keys", true)?;
    let journal: String = conn.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
    if journal != "wal" {
        return Err(Error::Invalid("could not enable SQLite WAL"));
    }
    for (key, value) in [
        ("synchronous", 2),
        ("secure_delete", 1),
        ("wal_autocheckpoint", 1000),
        ("journal_size_limit", 67_108_864),
        ("max_page_count", i64::from(max_pages)),
        ("temp_store", 2),
        ("cache_size", -4000),
    ] {
        conn.pragma_update(None, key, value)?;
        check_pragma(conn, key, value)?;
    }
    for (key, value) in [("foreign_keys", 1), ("busy_timeout", 5000)] {
        check_pragma(conn, key, value)?;
    }
    Ok(())
}

fn check_pragma(conn: &Connection, key: &'static str, expected: i64) -> Result<(), Error> {
    let actual: i64 = conn.pragma_query_value(None, key, |row| row.get(0))?;
    if actual != expected {
        return Err(Error::Invalid(key));
    }
    Ok(())
}

pub(crate) fn checkpoint(conn: &Connection) -> Result<(), Error> {
    let report: (i64, i64, i64) = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
        Ok((row.get(0)?, row.get(1)?, row.get(2)?))
    })?;
    if report != (0, 0, 0) {
        return Err(Error::Invalid("could not truncate Node SQLite WAL"));
    }
    Ok(())
}
