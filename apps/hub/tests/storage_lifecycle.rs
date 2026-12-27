mod support;

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::sync::Arc;
use std::time::Duration;

use efferian_hub::storage::{
    OpenMode, SqliteSynchronous, StorageConfig, StorageError, WalCheckpointOutcome, WriteError,
    acquire_state_lock, create_staged, open_existing,
};
use rusqlite::{Connection, OpenFlags, config::DbConfig};

use support::{TestDb, TestResult};

#[test]
fn staging_refuses_all_final_names_and_preserves_a_domain_failure() -> TestResult {
    let db = TestDb::new(StorageConfig::default())?;
    let mut lock = acquire_state_lock(&db.dir)?;
    for name in [
        "hub.sqlite3",
        "hub.sqlite3-wal",
        "hub.sqlite3-shm",
        "hub.sqlite3-journal",
    ] {
        let entry = db.dir.join(name);
        symlink("absent", &entry)?;
        let result = create_staged(
            &mut lock,
            db.identity(),
            &db.config,
            db.clock.as_ref(),
            |_| Ok::<_, ()>(()),
            || Ok(()),
        );
        if name == "hub.sqlite3" {
            assert!(matches!(
                result,
                Err(WriteError::Storage(StorageError::AlreadyInitialized))
            ));
        } else {
            assert!(
                matches!(result, Err(WriteError::Storage(StorageError::SidecarConflict(actual))) if actual == name)
            );
        }
        assert_eq!(fs::read_link(&entry)?, std::path::Path::new("absent"));
        assert!(!db.dir.join(".staging-hub-init").exists());
        fs::remove_file(entry)?;
    }
    let result = create_staged(
        &mut lock,
        db.identity(),
        &db.config,
        db.clock.as_ref(),
        |_| Err::<(), _>("seed rejected"),
        || Ok(()),
    );
    assert!(matches!(result, Err(WriteError::Domain("seed rejected"))));
    assert!(!db.path().exists());
    assert!(!db.dir.join(".staging-hub-init").exists());
    drop(lock);
    db.create(|_| Ok(()))?;
    assert_eq!(db.open(OpenMode::Offline)?.hub_id(), &db.id);
    Ok(())
}

#[test]
fn invalid_identity_or_version_leaves_existing_wal_bytes_intact() -> TestResult {
    let db = TestDb::new(StorageConfig::default())?;
    let lock = acquire_state_lock(&db.dir)?;
    fs::write(db.path(), b"")?;
    fs::set_permissions(db.path(), fs::Permissions::from_mode(0o600))?;
    let uninitialized = open_existing(
        lock,
        OpenMode::Serve,
        db.expected(),
        &db.config,
        Arc::clone(&db.clock),
    );
    assert!(matches!(
        uninitialized,
        Err(StorageError::InvalidDatabase(_))
    ));
    assert!(fs::read(db.path())?.is_empty());
    fs::remove_file(db.path())?;
    db.create(|_| Ok(()))?;

    let wal = db.dir.join("hub.sqlite3-wal");
    for version in [2, 1, 0, 3, 99] {
        let conn = Connection::open(db.path())?;
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
        conn.pragma_update(None, "wal_autocheckpoint", 0)?;
        conn.pragma_update(None, "user_version", version)?;
        conn.execute("UPDATE hub_meta SET updated_at_ms = updated_at_ms + 1", [])?;
        conn.close().map_err(|(_, e)| e)?;
        let before = (fs::read(db.path())?, fs::read(&wal)?);
        assert!(!before.1.is_empty());
        for bad_key_id in [false, true] {
            let mut expected = db.expected();
            if bad_key_id {
                expected.active_key_id += 1;
            } else {
                expected.master_key_fingerprint.clear();
            }
            let result = open_existing(
                acquire_state_lock(&db.dir)?,
                OpenMode::Serve,
                expected,
                &db.config,
                Arc::clone(&db.clock),
            );
            if version == 2 {
                assert!(matches!(result, Err(StorageError::IdentityMismatch)));
            } else {
                assert!(
                    matches!(result, Err(StorageError::UnsupportedSchemaVersion { found, supported: 2 })
                    if found == version)
                );
            }
            assert_eq!((fs::read(db.path())?, fs::read(&wal)?), before);
        }
    }
    Ok(())
}

#[test]
fn writer_open_rejects_sqlites_read_only_fallback() -> TestResult {
    let db = TestDb::new(StorageConfig::default())?;
    db.create(|_| Ok(()))?;
    fs::set_permissions(db.path(), fs::Permissions::from_mode(0o400))?;
    // A privileged process can still open this file for writing.
    let writable = fs::OpenOptions::new().write(true).open(db.path()).is_ok();
    for mode in [OpenMode::Serve, OpenMode::Offline] {
        let result = open_existing(
            acquire_state_lock(&db.dir)?,
            mode,
            db.expected(),
            &db.config,
            Arc::clone(&db.clock),
        );
        if writable {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(StorageError::ReadOnlyDatabase)));
        }
    }
    Ok(())
}

#[test]
fn delete_mode_installation_is_validated_before_switching_to_wal() -> TestResult {
    let db = TestDb::new(StorageConfig::default())?;
    db.create(|conn| {
        conn.execute("INSERT INTO upstreams(upstream_id, slug, url, registration_mode, discovered_tools_json, created_at_ms, updated_at_ms)
            VALUES ('a', 'a', 'https://example.test', 'static', hex(zeroblob(300000)), 0, 0)", [])?;
        Ok(())
    })?;
    let backup = TestDb::new(StorageConfig {
        synchronous: SqliteSynchronous::Normal,
        ..db.config.clone()
    })?;
    let lock = acquire_state_lock(&backup.dir)?;
    let output = backup.path();
    let output = output.to_str().ok_or("non-UTF-8 test path")?;
    let source = Connection::open_with_flags(db.path(), OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    source.execute("VACUUM INTO ?1", [output])?;
    fs::set_permissions(output, fs::Permissions::from_mode(0o600))?;
    let original = fs::read(output)?;
    let mut wrong = backup.expected();
    wrong.active_key_id = 2;
    let bad = open_existing(
        lock,
        OpenMode::Offline,
        wrong,
        &backup.config,
        Arc::clone(&backup.clock),
    );
    assert!(matches!(bad, Err(StorageError::IdentityMismatch)));
    assert_eq!(fs::read(output)?, original);
    assert!(!backup.dir.join("hub.sqlite3-wal").exists());

    let small = StorageConfig {
        max_page_count: 64,
        ..backup.config.clone()
    };
    let quota_failure = open_existing(
        acquire_state_lock(&backup.dir)?,
        OpenMode::Offline,
        db.expected(),
        &small,
        Arc::clone(&backup.clock),
    );
    assert!(matches!(
        quota_failure,
        Err(StorageError::QuotaBelowCurrentPages { requested: 64, .. })
    ));
    assert_eq!(fs::read(output)?, original);

    let opened = open_existing(
        acquire_state_lock(&backup.dir)?,
        OpenMode::Offline,
        db.expected(),
        &backup.config,
        Arc::clone(&backup.clock),
    )?;
    assert_eq!(opened.hub_id(), &db.id);
    assert_eq!(opened.history_id(), &db.history_id);
    assert_eq!(opened.hub_mode(), efferian_protocol::HubMode::Live);
    let outcome = opened.run_offline_tx(|conn| {
        let sync = conn.pragma_query_value(None, "synchronous", |row| row.get::<_, i64>(0))?;
        let journal =
            conn.pragma_query_value(None, "journal_mode", |row| row.get::<_, String>(0))?;
        assert_eq!((sync, journal.as_str()), (1, "wal"));
        Ok::<_, rusqlite::Error>(())
    })?;
    assert!(matches!(
        outcome.checkpoint,
        WalCheckpointOutcome::Truncated
    ));
    Ok(())
}

#[test]
fn an_offline_commit_reports_incomplete_checkpoint_without_losing_its_value() -> TestResult {
    let db = TestDb::new(StorageConfig {
        shutdown_checkpoint_timeout: Duration::from_millis(20),
        ..StorageConfig::default()
    })?;
    db.create(|_| Ok(()))?;
    let opened = db.open(OpenMode::Offline)?;
    let reader = Connection::open_with_flags(db.path(), OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    reader.execute_batch("BEGIN")?;
    let before: i64 =
        reader.query_row("SELECT updated_at_ms FROM hub_meta", [], |row| row.get(0))?;
    let outcome = opened.run_offline_tx(|conn| {
        conn.execute("UPDATE hub_meta SET updated_at_ms = -1", [])?;
        Ok::<_, rusqlite::Error>(42)
    })?;
    assert_eq!(outcome.value, 42);
    assert!(matches!(
        outcome.checkpoint,
        WalCheckpointOutcome::Incomplete { busy: 1, .. }
    ));
    assert_eq!(
        reader.query_row("SELECT updated_at_ms FROM hub_meta", [], |row| row
            .get::<_, i64>(0))?,
        before
    );
    reader.execute_batch("ROLLBACK")?;
    assert_eq!(
        reader.query_row("SELECT updated_at_ms FROM hub_meta", [], |row| row
            .get::<_, i64>(0))?,
        -1
    );
    Ok(())
}

#[test]
fn quota_preflight_preserves_larger_uncheckpointed_wal_without_a_wal_index() -> TestResult {
    let db = TestDb::new(StorageConfig::default())?;
    db.create(|_| Ok(()))?;
    let main = fs::read(db.path())?;
    let conn = Connection::open(db.path())?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    conn.pragma_update(None, "wal_autocheckpoint", 0)?;
    let pages = || conn.pragma_query_value(None, "page_count", |row| row.get::<_, u32>(0));
    let main_pages = pages()?;
    conn.execute("INSERT INTO upstreams(upstream_id, slug, url, registration_mode, discovered_tools_json, created_at_ms, updated_at_ms)
        VALUES ('a', 'a', 'https://example.test', 'static', hex(zeroblob(300000)), 0, 0)", [])?;
    let committed_pages = pages()?;
    let limit = main_pages.midpoint(committed_pages);
    assert!(
        main_pages < limit && limit < committed_pages,
        "main={main_pages} limit={limit} committed={committed_pages}"
    );
    conn.close().map_err(|(_, e)| e)?;
    fs::remove_file(db.dir.join("hub.sqlite3-shm"))?;
    let wal = db.dir.join("hub.sqlite3-wal");
    let before_wal = fs::read(&wal)?;
    assert!(!before_wal.is_empty());
    assert_eq!(fs::read(db.path())?, main);
    let open = |max_page_count| {
        open_existing(
            acquire_state_lock(&db.dir)?,
            OpenMode::Serve,
            db.expected(),
            &StorageConfig {
                max_page_count,
                ..db.config.clone()
            },
            Arc::clone(&db.clock),
        )
    };
    assert!(matches!(
        open(limit),
        Err(StorageError::QuotaBelowCurrentPages { requested, actual_page_count })
            if requested == limit && actual_page_count == committed_pages
    ));
    assert_eq!(fs::read(db.path())?, main);
    assert_eq!(fs::read(&wal)?, before_wal);
    assert_eq!(open(committed_pages)?.hub_id(), &db.id);
    Ok(())
}

#[test]
fn delete_mode_installation_rejects_stale_wal_and_shm_without_mutation() -> TestResult {
    let db = TestDb::new(StorageConfig::default())?;
    db.create(|conn| {
        conn.execute(
            "INSERT INTO upstreams(upstream_id, slug, url, registration_mode, discovered_tools_json, created_at_ms, updated_at_ms)
             VALUES ('u1', 'u1', 'https://example.test', 'static', '[]', 0, 0)",
            [],
        )?;
        Ok(())
    })?;
    let backup = TestDb::new(StorageConfig::default())?;
    let lock = acquire_state_lock(&backup.dir)?;
    let output = backup.path();
    let source = Connection::open_with_flags(db.path(), OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    source.execute(
        "VACUUM INTO ?1",
        [output.to_str().ok_or("non-UTF-8 test path")?],
    )?;
    fs::set_permissions(&output, fs::Permissions::from_mode(0o600))?;

    // Leave stale WAL / SHM sidecars from an older database next to the DELETE-mode snapshot.
    drop(lock);
    for expected_name in ["hub.sqlite3-wal", "hub.sqlite3-shm"] {
        let sidecar_path = backup.dir.join(expected_name);
        fs::write(&sidecar_path, b"stale-sidecar-bytes")?;
        fs::set_permissions(&sidecar_path, fs::Permissions::from_mode(0o600))?;
        let before_db = fs::read(&output)?;
        let before_sidecar = fs::read(&sidecar_path)?;
        let result = open_existing(
            acquire_state_lock(&backup.dir)?,
            OpenMode::Serve,
            db.expected(),
            &backup.config,
            Arc::clone(&backup.clock),
        );
        assert!(
            matches!(result, Err(StorageError::SidecarConflict(name)) if name == expected_name),
            "expected SidecarConflict({expected_name})"
        );
        assert_eq!(fs::read(&output)?, before_db);
        assert_eq!(fs::read(&sidecar_path)?, before_sidecar);
        fs::remove_file(&sidecar_path)?;
    }
    assert_eq!(
        open_existing(
            acquire_state_lock(&backup.dir)?,
            OpenMode::Offline,
            db.expected(),
            &backup.config,
            Arc::clone(&backup.clock),
        )?
        .hub_id(),
        &db.id
    );
    Ok(())
}

#[test]
fn open_existing_enforces_private_permissions_links_and_early_readonly_checks() -> TestResult {
    use efferian_platform::PlatformError;

    let db = TestDb::new(StorageConfig::default())?;
    db.create(|_| Ok(()))?;
    let original = fs::read(db.path())?;

    // Mode 0644 on hub.sqlite3 fails closed with zero mutation.
    fs::set_permissions(db.path(), fs::Permissions::from_mode(0o644))?;
    let wide = open_existing(
        acquire_state_lock(&db.dir)?,
        OpenMode::Serve,
        db.expected(),
        &db.config,
        Arc::clone(&db.clock),
    );
    assert!(matches!(
        wide,
        Err(StorageError::Platform(PlatformError::InsecurePermissions {
            mode: 0o644,
            ..
        }))
    ));
    assert_eq!(
        fs::metadata(db.path())?.permissions().mode() & 0o7777,
        0o644
    );
    assert_eq!(fs::read(db.path())?, original);
    fs::set_permissions(db.path(), fs::Permissions::from_mode(0o600))?;

    // Hardlink (nlink == 2) on hub.sqlite3 fails closed.
    let alias = db.dir.join("hub.sqlite3.hardlink");
    fs::hard_link(db.path(), &alias)?;
    let hardlinked = open_existing(
        acquire_state_lock(&db.dir)?,
        OpenMode::Serve,
        db.expected(),
        &db.config,
        Arc::clone(&db.clock),
    );
    assert!(matches!(
        hardlinked,
        Err(StorageError::Platform(
            PlatformError::InvalidHardLinkCount { nlink: 2, .. }
        ))
    ));
    fs::remove_file(&alias)?;

    // Mode 0644 on a WAL sidecar fails closed with zero mutation.
    let wal = db.dir.join("hub.sqlite3-wal");
    {
        let conn = Connection::open(db.path())?;
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
        conn.pragma_update(None, "wal_autocheckpoint", 0)?;
        conn.execute("UPDATE hub_meta SET updated_at_ms = updated_at_ms + 1", [])?;
        conn.close().map_err(|(_, e)| e)?;
    }
    let before_wal = fs::read(&wal)?;
    assert!(!before_wal.is_empty());
    fs::set_permissions(&wal, fs::Permissions::from_mode(0o644))?;
    let wide_wal = open_existing(
        acquire_state_lock(&db.dir)?,
        OpenMode::Serve,
        db.expected(),
        &db.config,
        Arc::clone(&db.clock),
    );
    assert!(matches!(
        wide_wal,
        Err(StorageError::Platform(PlatformError::InsecurePermissions {
            mode: 0o644,
            ..
        }))
    ));
    assert_eq!(fs::read(&wal)?, before_wal);

    // Mode 0400 WAL or SHM sidecar beside a 0600 main DB fails as ReadOnlyDatabase
    // without creating -shm or mutating the WAL (non-root).
    let shm = db.dir.join("hub.sqlite3-shm");
    assert!(shm.exists());
    fs::set_permissions(&wal, fs::Permissions::from_mode(0o400))?;
    let wal_writable = fs::OpenOptions::new().write(true).open(&wal).is_ok();
    if !wal_writable {
        let ro_wal_with_shm = open_existing(
            acquire_state_lock(&db.dir)?,
            OpenMode::Serve,
            db.expected(),
            &db.config,
            Arc::clone(&db.clock),
        );
        assert!(matches!(
            ro_wal_with_shm,
            Err(StorageError::ReadOnlyDatabase)
        ));
        assert_eq!(fs::read(&wal)?, before_wal);

        fs::remove_file(&shm)?;
        let ro_wal_no_shm = open_existing(
            acquire_state_lock(&db.dir)?,
            OpenMode::Serve,
            db.expected(),
            &db.config,
            Arc::clone(&db.clock),
        );
        assert!(matches!(ro_wal_no_shm, Err(StorageError::ReadOnlyDatabase)));
        assert!(!shm.exists(), "must not create -shm during failed open");
        assert_eq!(fs::read(&wal)?, before_wal);

        // Recreate -shm and make only -shm read-only (0400).
        fs::set_permissions(&wal, fs::Permissions::from_mode(0o600))?;
        let conn = Connection::open(db.path())?;
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
        conn.pragma_update(None, "wal_autocheckpoint", 0)?;
        conn.execute("UPDATE hub_meta SET updated_at_ms = updated_at_ms + 1", [])?;
        conn.close().map_err(|(_, e)| e)?;
        assert!(shm.exists());
        fs::set_permissions(&shm, fs::Permissions::from_mode(0o400))?;
        let ro_shm = open_existing(
            acquire_state_lock(&db.dir)?,
            OpenMode::Serve,
            db.expected(),
            &db.config,
            Arc::clone(&db.clock),
        );
        assert!(matches!(ro_shm, Err(StorageError::ReadOnlyDatabase)));
        fs::set_permissions(&shm, fs::Permissions::from_mode(0o600))?;
    }

    // Mode 0400 database with an uncheckpointed WAL fails as ReadOnlyDatabase (non-root)
    // without mutating the WAL.
    let before_wal = fs::read(&wal)?;
    fs::set_permissions(&wal, fs::Permissions::from_mode(0o400))?;
    fs::set_permissions(db.path(), fs::Permissions::from_mode(0o400))?;
    let writable = fs::OpenOptions::new().write(true).open(db.path()).is_ok();
    if !writable {
        let ro_wal = open_existing(
            acquire_state_lock(&db.dir)?,
            OpenMode::Serve,
            db.expected(),
            &db.config,
            Arc::clone(&db.clock),
        );
        assert!(matches!(ro_wal, Err(StorageError::ReadOnlyDatabase)));
        assert_eq!(fs::read(&wal)?, before_wal);
    }
    fs::set_permissions(db.path(), fs::Permissions::from_mode(0o600))?;
    fs::set_permissions(&wal, fs::Permissions::from_mode(0o600))?;
    if shm.exists() {
        fs::set_permissions(&shm, fs::Permissions::from_mode(0o600))?;
    }
    assert_eq!(db.open(OpenMode::Serve)?.hub_id(), &db.id);
    Ok(())
}

#[test]
fn staged_commit_failure_reports_sqlite_error_and_leaves_db_unpublished() -> TestResult {
    let db = TestDb::new(StorageConfig::default())?;
    let mut lock = acquire_state_lock(&db.dir)?;
    let mut published = false;
    let result = create_staged(
        &mut lock,
        db.identity(),
        &db.config,
        db.clock.as_ref(),
        |tx| {
            tx.execute_batch("PRAGMA defer_foreign_keys = ON")?;
            tx.execute(
                "INSERT INTO auth_tokens(token_id, principal_id, created_by, label, verifier_hmac, created_at_ms)
                 VALUES ('tok_1', 'usr_missing', 'usr_missing', 'bad', 'hmac', 0)",
                [],
            )?;
            Ok::<_, rusqlite::Error>(())
        },
        || {
            published = true;
            Ok(())
        },
    );
    assert!(!published);
    assert!(
        matches!(result, Err(WriteError::Storage(StorageError::Sqlite(_)))),
        "expected StorageError::Sqlite, got {result:?}"
    );
    assert!(!db.path().exists());
    assert!(!db.dir.join(".staging-hub-init").exists());
    Ok(())
}

#[test]
fn exact_version_is_required_in_both_modes_with_or_without_a_wal() -> TestResult {
    for version in [0, 1, 3, 99] {
        for keep_wal in [false, true] {
            let db = TestDb::new(StorageConfig::default())?;
            db.create(|_| Ok(()))?;
            let conn = Connection::open(db.path())?;
            conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, keep_wal)?;
            conn.pragma_update(None, "user_version", version)?;
            conn.close().map_err(|(_, e)| e)?;
            let wal = db.dir.join("hub.sqlite3-wal");
            let before = fs::read(db.path())?;
            let before_wal = fs::read(&wal).ok();
            assert_eq!(before_wal.is_some(), keep_wal);
            for mode in [OpenMode::Serve, OpenMode::Offline] {
                let result = open_existing(
                    acquire_state_lock(&db.dir)?,
                    mode,
                    db.expected(),
                    &db.config,
                    Arc::clone(&db.clock),
                );
                assert!(matches!(result,
                    Err(StorageError::UnsupportedSchemaVersion { found, supported: 2 })
                        if found == version));
                assert_eq!(fs::read(db.path())?, before);
                assert_eq!(fs::read(&wal).ok(), before_wal);
            }
        }
    }
    Ok(())
}

#[test]
fn a_current_wal_takes_precedence_over_the_main_header() -> TestResult {
    let db = TestDb::new(StorageConfig::default())?;
    db.create(|_| Ok(()))?;
    let conn = Connection::open(db.path())?;
    conn.pragma_update(None, "user_version", 1)?;
    conn.close().map_err(|(_, e)| e)?;
    let conn = Connection::open(db.path())?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    conn.pragma_update(None, "user_version", 2)?;
    conn.close().map_err(|(_, e)| e)?;
    assert_eq!(&fs::read(db.path())?[60..64], &1_u32.to_be_bytes());
    assert_eq!(db.open(OpenMode::Serve)?.history_id(), &db.history_id);
    Ok(())
}
