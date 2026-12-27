use std::io::Write;

use rusqlite::config::DbConfig;

use super::*;

#[test]
fn snapshot_header_and_names() -> TestResult {
    let dir = TestDir::new("snapshot-names")?;
    let state = dir.join("state");
    init(
        &state,
        "admin",
        &dir.join("token"),
        &StorageConfig::default(),
    )?;
    let backup = dir.join("snapshot");
    assert_eq!(&fs::read(state.join(DATABASE))?[16..20], &[0x10, 0, 2, 2]);

    for path in output::sidecars(&backup) {
        symlink("missing", &path)?;
        assert!(snapshot(&state, &backup).is_err());
        assert_eq!(fs::read_link(&path)?, Path::new("missing"));
        assert!(!backup.exists());
        fs::remove_file(&path)?;

        // A journal appearing after preflight must still block publication.
        let target = FileOutput::preflight(&state, &backup)?;
        let temporary = target.reserve()?;
        storage::snapshot_source(&state)?.write(temporary.utf8_path()?)?;
        fs::write(&path, "late marker")?;
        assert!(temporary.publish_snapshot(target).is_err());
        assert!(!backup.exists());
        assert_eq!(fs::read_to_string(&path)?, "late marker");
        fs::remove_file(&path)?;
    }

    snapshot(&state, &backup)?;
    let bytes = fs::read(&backup)?;
    assert_eq!(&bytes[16..20], &[0x10, 0, 1, 1]);
    require_no_sidecars(&backup)?;
    let conn = Connection::open_with_flags(&backup, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    assert_eq!(
        conn.query_row("SELECT mode FROM hub_meta", [], |row| row
            .get::<_, String>(0))?,
        "snapshot"
    );
    assert_eq!(
        conn.query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))?,
        "delete"
    );
    assert_eq!(
        conn.query_row("PRAGMA auto_vacuum", [], |row| row.get::<_, i64>(0))?,
        2
    );
    drop(conn);
    assert!(snapshot(&state, &backup).is_err());
    assert_eq!(fs::read(backup)?, bytes);
    Ok(())
}

#[test]
fn snapshot_incompatible_source_stays_intact() -> TestResult {
    for version in [0, 1, 99] {
        for keep_wal in [false, true] {
            let dir = TestDir::new("snapshot-version")?;
            let state = dir.join("state");
            init(
                &state,
                "admin",
                &dir.join("token"),
                &StorageConfig::default(),
            )?;
            let database = state.join(DATABASE);
            let conn = Connection::open(&database)?;
            conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, keep_wal)?;
            conn.pragma_update(None, "user_version", version)?;
            conn.close().map_err(|(_, e)| e)?;

            let original = fs::read(&database)?;
            let wal = state.join(SIDECARS[0]);
            let wal_before = fs::read(&wal).ok();
            assert_eq!(wal_before.is_some(), keep_wal);
            if keep_wal {
                assert_eq!(&original[60..64], &2u32.to_be_bytes());
            }
            let backup = dir.join("snapshot");
            let result = snapshot(&state, &backup);
            assert!(matches!(result, Err(OperationError::Storage(
                StorageError::UnsupportedSchemaVersion { found, supported: 2 }
            )) if found == version));
            assert!(!backup.exists());
            assert_eq!(fs::read(&database)?, original);
            assert_eq!(fs::read(&wal).ok(), wal_before);
        }
    }
    Ok(())
}

#[test]
fn snapshot_reads_committed_wal_and_preserves_conflicting_files() -> TestResult {
    let dir = TestDir::new("snapshot-wal")?;
    let state = dir.join("state");
    init(
        &state,
        "admin",
        &dir.join("token"),
        &StorageConfig::default(),
    )?;
    let path = state.join(DATABASE);
    let backup = dir.join("backup");
    let conn = Connection::open(&path)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    conn.execute("UPDATE auth_tokens SET label='in-wal'", [])?;
    conn.close().map_err(|(_, e)| e)?;
    let wal = state.join(SIDECARS[0]);
    let original = (fs::read(&path)?, fs::read(&wal)?);
    assert!(!original.1.is_empty());

    let journal = state.join(SIDECARS[2]);
    output::create_private_file(&journal)?.write_all(b"conflict")?;
    assert!(snapshot(&state, &backup).is_err());
    assert_eq!(fs::read(&journal)?, b"conflict");
    assert!(!backup.exists());
    fs::remove_file(journal)?;

    snapshot(&state, &backup)?;
    let copy = Connection::open_with_flags(&backup, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let label: String = copy.query_row("SELECT label FROM auth_tokens", [], |row| row.get(0))?;
    assert_eq!(label, "in-wal");
    assert_eq!((fs::read(&path)?, fs::read(&wal)?), original);
    Ok(())
}

#[test]
fn snapshot_does_not_publish_broken_foreign_keys() -> TestResult {
    let dir = TestDir::new("snapshot-invalid")?;
    let state = dir.join("state");
    init(
        &state,
        "admin",
        &dir.join("token"),
        &StorageConfig::default(),
    )?;
    let conn = Connection::open(state.join(DATABASE))?;
    conn.pragma_update(None, "foreign_keys", false)?;
    conn.execute("UPDATE auth_tokens SET created_by = 'missing'", [])?;
    drop(conn);
    let out = dir.join("broken");
    assert!(snapshot(&state, &out).is_err());
    assert!(!out.exists());
    assert!(!fs::read_dir(&dir.0)?.any(|entry| {
        entry.is_ok_and(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(".efferian-output-")
        })
    }));
    Ok(())
}
