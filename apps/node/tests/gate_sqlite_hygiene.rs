use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use efferian_node::storage::{
    DEFAULT_MAX_PAGE_COUNT, Identity, LockedState, create_staged, inspect, open_existing,
};
use efferian_protocol::{
    ExecutionId, HistoryId, HubId, NodeId, PrincipalId, RequestId, parse_hub_base_url,
};
use rusqlite::{Connection, config::DbConfig, params};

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
                history_id: HistoryId::new(),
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
        ("user_version", 2),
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
            [
                "id",
                "node_id",
                "hub_url",
                "hub_id",
                "history_id",
                "enrolled_at_ms",
            ]
            .as_slice(),
        ),
        (
            "execution_receipts",
            [
                "execution_id",
                "origin_history_id",
                "caller_principal_id",
                "request_id",
                "state",
                "exit_code",
                "http_status",
                "error_code",
                "loss_reason",
                "effect_may_have_occurred",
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
fn receipt_keys_and_state_are_enforced_by_sqlite() -> TestResult {
    let directory = StateDir::new();
    let state = directory.initialize()?;
    let (conn, identity) = open_existing(&state, DEFAULT_MAX_PAGE_COUNT)?;
    let history = identity.history_id.to_string();
    let caller = PrincipalId::new_user().to_string();
    let request = RequestId::new().to_string();
    let id = ExecutionId::new().to_string();
    let insert = |id: &str, request: &str| {
        conn.execute(
        "INSERT INTO execution_receipts(
            execution_id,origin_history_id,caller_principal_id,request_id,state,started_at_ms,expires_at_ms)
         VALUES(?1,?2,?3,?4,'running',1,2)",
        params![id, history, caller, request],
    )
    };
    insert(&id, &request)?;
    let constrained = |result: rusqlite::Result<usize>| {
        assert_eq!(
            result.err().and_then(|e| e.sqlite_error_code()),
            Some(rusqlite::ErrorCode::ConstraintViolation)
        );
    };
    constrained(insert(&id, &RequestId::new().to_string()));
    constrained(insert(&ExecutionId::new().to_string(), &request));
    constrained(conn.execute("UPDATE node_meta SET history_id=NULL", []));
    for fields in [
        "execution_id=NULL",
        "origin_history_id=NULL",
        "caller_principal_id=NULL",
        "request_id=NULL",
        "acked_by_hub=1",
        "finished_at_ms=2",
        "state='failed',finished_at_ms=2",
        "state='failed',effect_may_have_occurred=0",
        "state='failed',finished_at_ms=2,effect_may_have_occurred=2",
    ] {
        constrained(conn.execute(&format!("UPDATE execution_receipts SET {fields}"), []));
    }
    conn.execute(
        "UPDATE execution_receipts SET state='failed',finished_at_ms=2,effect_may_have_occurred=0",
        [],
    )?;
    Ok(())
}

#[test]
fn node_sqlite_v2_hygiene_and_rejects_v1() -> TestResult {
    for version in [0_u32, 1, 99] {
        for wal in [false, true] {
            let directory = StateDir::new();
            let state = directory.initialize()?;
            let path = state.path().join("node.sqlite3");
            let conn = Connection::open(&path)?;
            conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, wal)?;
            conn.pragma_update(None, "user_version", version)?;
            drop(conn);
            assert_eq!(state.path().join("node.sqlite3-wal").exists(), wal);
            let header_version = if wal { 2 } else { version };
            assert_eq!(&fs::read(&path)?[60..64], &header_version.to_be_bytes());
            let before = files(&state)?;
            assert!(matches!(
                open_existing(&state, DEFAULT_MAX_PAGE_COUNT),
                Err(efferian_node::Error::Invalid(
                    "unsupported Node SQLite schema version"
                ))
            ));
            assert_eq!(files(&state)?, before);
        }
    }
    Ok(())
}

fn files(state: &LockedState) -> std::io::Result<Vec<Option<Vec<u8>>>> {
    assert!(!state.path().join(".node-sqlite-stage").exists());
    [
        "node.sqlite3",
        "node.sqlite3-wal",
        "node.sqlite3-shm",
        "node.sqlite3-journal",
    ]
    .map(|name| state.path().join(name))
    .into_iter()
    .map(|path| path.try_exists()?.then(|| fs::read(path)).transpose())
    .collect()
}

#[test]
fn inspect_uses_committed_identity_and_version_from_wal_without_writing() -> TestResult {
    let directory = StateDir::new();
    let state = directory.initialize()?;
    let path = state.path().join("node.sqlite3");
    let before = files(&state)?;
    let mut expected = inspect(&state, DEFAULT_MAX_PAGE_COUNT)?;
    assert_eq!(files(&state)?, before);
    Connection::open(&path)?.pragma_update(None, "user_version", 1)?;
    let conn = Connection::open(&path)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    conn.pragma_update(None, "user_version", 2)?;
    expected.history_id = HistoryId::new();
    conn.execute(
        "UPDATE node_meta SET history_id=?1",
        [expected.history_id.to_string()],
    )?;
    drop(conn);
    assert_eq!(&fs::read(path)?[60..64], &1_u32.to_be_bytes());
    let before = files(&state)?;
    assert_eq!(inspect(&state, DEFAULT_MAX_PAGE_COUNT)?, expected);
    assert_eq!(files(&state)?, before);
    Ok(())
}

#[test]
fn incomplete_v2_receipt_schema_fails_during_read_only_inspection() -> TestResult {
    let directory = StateDir::new();
    let state = directory.initialize()?;
    let (conn, _) = open_existing(&state, DEFAULT_MAX_PAGE_COUNT)?;
    conn.execute("ALTER TABLE execution_receipts DROP COLUMN loss_reason", [])?;
    drop(conn);
    let before = files(&state)?;
    assert!(inspect(&state, DEFAULT_MAX_PAGE_COUNT).is_err());
    assert_eq!(files(&state)?, before);
    Ok(())
}

#[test]
fn invalid_identity_or_mixed_receipt_history_stays_untouched() -> TestResult {
    for change in [
        "node_id='bad'",
        "hub_id='bad'",
        "history_id='bad'",
        "hub_url='bad'",
        "",
    ] {
        let directory = StateDir::new();
        let state = directory.initialize()?;
        let (conn, _) = open_existing(&state, DEFAULT_MAX_PAGE_COUNT)?;
        if change.is_empty() {
            conn.execute(
                "INSERT INTO execution_receipts(
                    execution_id,origin_history_id,caller_principal_id,request_id,state,started_at_ms,expires_at_ms)
                 VALUES(?1,?2,?3,?4,'running',1,2)",
                params![ExecutionId::new().to_string(), HistoryId::new().to_string(),
                        PrincipalId::new_user().to_string(), RequestId::new().to_string()],
            )?;
        } else {
            conn.execute(&format!("UPDATE node_meta SET {change}"), [])?;
        }
        drop(conn);
        let before = files(&state)?;
        assert!(open_existing(&state, DEFAULT_MAX_PAGE_COUNT).is_err());
        assert_eq!(files(&state)?, before);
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
