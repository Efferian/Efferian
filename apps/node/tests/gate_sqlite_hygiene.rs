use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use efferian_node::storage::{
    DEFAULT_MAX_PAGE_COUNT, Identity, LockedState, create_staged, open_existing,
};
use efferian_protocol::{HubId, NodeId, parse_hub_base_url};
use rusqlite::Connection;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct StateDir(PathBuf);

impl StateDir {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("efferian-node-{}", NodeId::new())))
    }

    fn initialize(&self) -> TestResult<LockedState> {
        let state = LockedState::acquire(&self.0, true)?;
        create_staged(
            &state,
            &Identity {
                node_id: NodeId::new(),
                hub_id: HubId::new(),
                hub_url: parse_hub_base_url("https://localhost/example", false)?,
            },
            DEFAULT_MAX_PAGE_COUNT,
        )?;
        Ok(state)
    }
}

impl Drop for StateDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn metadata_schema_and_pragmas() -> TestResult {
    let directory = StateDir::new();
    let state = directory.initialize()?;
    let (conn, _) = open_existing(&state, DEFAULT_MAX_PAGE_COUNT)?;
    for (name, value) in [
        ("user_version", 1),
        ("page_size", 4096),
        ("auto_vacuum", 2),
        ("foreign_keys", 1),
        ("synchronous", 2),
        ("secure_delete", 1),
        ("busy_timeout", 5000),
        ("wal_autocheckpoint", 1000),
        ("journal_size_limit", 64 * 1024 * 1024),
        ("max_page_count", i64::from(DEFAULT_MAX_PAGE_COUNT)),
        ("temp_store", 2),
        ("cache_size", -4000),
    ] {
        assert_eq!(
            conn.pragma_query_value(None, name, |row| row.get::<_, i64>(0))?,
            value,
            "{name}"
        );
    }
    let mode: String = conn.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
    assert_eq!(mode, "wal");
    assert_eq!(path_mode(state.path())?, 0o700);
    assert_eq!(path_mode(&state.path().join("node.sqlite3"))?, 0o600);
    assert_eq!(path_mode(&state.path().join("node.lock"))?, 0o600);

    let mut stmt = conn.prepare(
        "SELECT name FROM sqlite_schema WHERE type=?1 AND name NOT GLOB 'sqlite_*' ORDER BY name",
    )?;
    for (kind, expected) in [
        ("table", ["execution_receipts", "node_meta"].as_slice()),
        (
            "index",
            ["idx_receipts_expires", "idx_receipts_unacked"].as_slice(),
        ),
        ("trigger", &[]),
        ("view", &[]),
    ] {
        let names = stmt
            .query_map([kind], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert_eq!(names, expected, "{kind}");
    }
    let mut columns = conn.prepare("SELECT name FROM pragma_table_info(?1) ORDER BY cid")?;
    for (table, expected) in [
        (
            "node_meta",
            ["id", "node_id", "hub_url", "hub_id", "enrolled_at_ms"].as_slice(),
        ),
        (
            "execution_receipts",
            [
                "execution_id",
                "state",
                "exit_code",
                "error_code",
                "error_message",
                "truncated",
                "acked_by_hub",
                "started_at_ms",
                "finished_at_ms",
                "expires_at_ms",
            ]
            .as_slice(),
        ),
    ] {
        let values = columns
            .query_map([table], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert_eq!(values, expected, "{table}");
    }
    Ok(())
}

#[test]
fn future_version_in_wal_leaves_original_files_intact() -> TestResult {
    let directory = StateDir::new();
    let state = directory.initialize()?;
    let (conn, _) = open_existing(&state, DEFAULT_MAX_PAGE_COUNT)?;
    conn.pragma_update(None, "user_version", 99)?;
    drop(conn);
    let paths = ["node.sqlite3", "node.sqlite3-wal", "node.sqlite3-shm"]
        .map(|name| state.path().join(name));
    let original = paths
        .iter()
        .map(fs::read)
        .collect::<std::io::Result<Vec<_>>>()?;
    assert!(open_existing(&state, DEFAULT_MAX_PAGE_COUNT).is_err());
    for (path, original) in paths.iter().zip(original) {
        assert_eq!(fs::read(path)?, original, "{}", path.display());
    }
    Ok(())
}

#[test]
fn conflicting_sidecar_does_not_change_the_database() -> TestResult {
    let directory = StateDir::new();
    let state = directory.initialize()?;
    let path = state.path().join("node.sqlite3");
    let conn = Connection::open(&path)?;
    conn.pragma_update(None, "journal_mode", "DELETE")?;
    drop(conn);
    let wal = state.path().join("node.sqlite3-wal");
    fs::write(&wal, b"unrelated")?;
    fs::set_permissions(&wal, fs::Permissions::from_mode(0o600))?;
    let original = fs::read(&path)?;
    assert!(open_existing(&state, DEFAULT_MAX_PAGE_COUNT).is_err());
    assert_eq!(fs::read(path)?, original);
    assert_eq!(fs::read(wal)?, b"unrelated");
    Ok(())
}

fn path_mode(path: &Path) -> std::io::Result<u32> {
    Ok(fs::metadata(path)?.permissions().mode() & 0o777)
}

#[test]
fn future_version_beside_a_rollback_journal_leaves_original_files_intact() -> TestResult {
    let directory = StateDir::new();
    let state = directory.initialize()?;
    let path = state.path().join("node.sqlite3");
    let conn = Connection::open(&path)?;
    conn.pragma_update(None, "journal_mode", "DELETE")?;
    conn.pragma_update(None, "user_version", 99)?;
    drop(conn);

    let journal = state.path().join("node.sqlite3-journal");
    fs::write(&journal, [0; 512])?;
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o600))?;
    let original = fs::read(&path)?;
    let original_journal = fs::read(&journal)?;
    assert!(open_existing(&state, DEFAULT_MAX_PAGE_COUNT).is_err());
    assert_eq!(fs::read(path)?, original);
    assert_eq!(fs::read(journal)?, original_journal);
    Ok(())
}
