mod recovery;
mod snapshots;

use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink};
use std::path::Path;
use std::sync::Barrier;
use std::thread;
use std::time::Duration;

use efferian_protocol::HubMode;
use rusqlite::OpenFlags;

use super::*;
use crate::test_support::{TestDir, TestResult};

fn open_test(state: &Path) -> Result<(OpenedDb, Arc<Vault>), OperationError> {
    open_existing(
        state,
        OpenMode::Offline,
        &StorageConfig::default(),
        Arc::new(SystemStorageClock::new()?),
    )
}

#[test]
fn init_preflight_preserves_existing_entries_and_creates_no_key_on_refusal() -> TestResult {
    let root = TestDir::new("operations")?;
    let state = root.join("state");
    let alias = root.join("alias");
    let dangling = root.join("dangling");
    symlink(&state, &alias)?;
    symlink("missing", &dangling)?;

    let config = StorageConfig::default();
    let bad_config = StorageConfig {
        max_page_count: 0,
        ..config.clone()
    };
    assert!(matches!(
        init(&state, "admin", &root.join("bad.token"), &bad_config),
        Err(OperationError::Storage(StorageError::InvalidConfig(_)))
    ));
    assert!(!state.exists());

    for target in [alias.join(DATABASE), dangling.clone()] {
        assert!(matches!(
            init(&state, "admin", &target, &config),
            Err(OperationError::InvalidOutput { .. })
        ));
        assert!(!state.join(MASTER_KEY).exists());
        assert!(!state.join(DATABASE).exists());
    }
    assert_eq!(fs::read_link(&dangling)?, Path::new("missing"));

    let staged = state.join(STAGING_DIR);
    symlink("missing", &staged)?;
    let token = root.join("admin.token");
    assert!(matches!(
        init(&state, "admin", &token, &config),
        Err(OperationError::Storage(StorageError::SidecarConflict(name))) if name == STAGING_DIR
    ));
    assert_eq!(fs::read_link(&staged)?, Path::new("missing"));
    assert!(!state.join(MASTER_KEY).exists());
    fs::remove_file(staged)?;

    for name in [STAGING_DIR, RESTORE_STAGING_DIR] {
        let staging_output = alias.join(name).join("nested");
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&staging_output)?;
        assert!(matches!(
            init(&state, "admin", &staging_output.join("key"), &config),
            Err(OperationError::InvalidOutput { .. })
        ));
        assert!(!state.join(MASTER_KEY).exists());
    }

    init(&state, "admin", &token, &config)?;
    assert_eq!(fs::metadata(&state)?.mode() & 0o777, 0o700);
    for file in [state.join(MASTER_KEY), state.join(DATABASE), token.clone()] {
        let metadata = fs::metadata(file)?;
        assert_eq!(metadata.mode() & 0o777, 0o600);
        assert_eq!(metadata.nlink(), 1);
    }
    let bootstrap = Zeroizing::new(fs::read_to_string(&token)?);
    assert!(bootstrap.starts_with("eff_tok_"));
    assert_eq!(bootstrap.lines().count(), 1);
    assert!(bootstrap.ends_with('\n'));
    assert!(matches!(
        init(&state, "other", &token, &config),
        Err(OperationError::Storage(StorageError::AlreadyInitialized))
    ));
    let existing = Zeroizing::new(fs::read_to_string(&token)?);
    assert!(bootstrap.as_str() == existing.as_str());

    let db = Connection::open_with_flags(state.join(DATABASE), OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let seed = db.query_row(
        "SELECT p.name, p.kind, g.capability, t.limits_json, t.label, t.verifier_hmac
         FROM principals p JOIN grants g USING (principal_id) JOIN auth_tokens t USING (principal_id)
         WHERE g.created_by = p.principal_id AND t.created_by = p.principal_id",
        [],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
            ))
        },
    )?;
    assert_eq!(
        (&*seed.0, &*seed.1, &*seed.2, seed.3, &*seed.4),
        ("admin", "admin", "admin", None, "bootstrap")
    );
    assert_eq!(seed.5.len(), 64);
    assert!(!bootstrap.contains(&seed.5));
    Ok(())
}

#[test]
fn preflight_reserves_private_output_and_cleans_up_on_abort() -> TestResult {
    let root = TestDir::new("operations")?;
    let target = root.join("token");
    let pending = TokenOutputPlan::preflight(&root.0, &target)?.reserve()?;
    let files = fs::read_dir(&root.0)?.collect::<io::Result<Vec<_>>>()?;
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].metadata()?.len(), 0);
    assert_eq!(files[0].metadata()?.mode() & 0o777, 0o600);
    assert!(!target.exists());
    drop(pending);
    assert!(fs::read_dir(&root.0)?.next().is_none());
    Ok(())
}

#[test]
fn snapshot_requires_an_existing_hub_identity() -> TestResult {
    let root = TestDir::new("operations")?;
    let source = root.join(DATABASE);
    let backup = root.join("backup");
    fs::File::create(&source)?;
    assert!(snapshot(&root.0, &backup).is_err());
    assert!(!backup.exists());
    let db = Connection::open(source)?;
    db.execute_batch(
        "CREATE TABLE hub_meta(id, hub_id); INSERT INTO hub_meta VALUES (1, 'invalid');",
    )?;
    assert!(snapshot(&root.0, &backup).is_err());
    assert!(!backup.exists());
    Ok(())
}

#[test]
fn offline_mint_obeys_the_lock_quota_and_current_admin_grant() -> TestResult {
    let root = TestDir::new("operations")?;
    let state = root.join("state");
    let config = StorageConfig::default();
    let out = root.join("new.token");

    assert!(create_token(&state, "admin", &out, "recovery", &config, 1).is_err());
    assert!(!state.exists());
    init(&state, "admin", &root.join("initial.token"), &config)?;
    let (lock, _) = open_test(&state)?;
    assert!(matches!(
        create_token(&state, "admin", &out, "recovery", &config, 2),
        Err(OperationError::Storage(StorageError::Platform(
            PlatformError::LockContended { .. }
        )))
    ));
    drop(lock);

    assert!(matches!(
        create_token(&state, "admin", &out, "recovery", &config, 1),
        Err(OperationError::TokenQuotaExceeded)
    ));
    assert!(!out.exists());
    assert!(matches!(
        create_token(&state, "admin", &out, "\tinvalid", &config, 2),
        Err(OperationError::InvalidTokenLabel)
    ));
    create_token(&state, "admin", &out, "recovery", &config, 2)?;
    assert!(fs::read_to_string(&out)?.starts_with("eff_tok_"));
    assert_eq!(fs::metadata(&out)?.mode() & 0o777, 0o600);

    let db = Connection::open(state.join(DATABASE))?;
    db.execute(
        "UPDATE auth_tokens SET revoked_at_ms = 1 WHERE label = 'bootstrap'",
        [],
    )?;
    let replacement = root.join("replacement.token");
    create_token(&state, "admin", &replacement, "replacement", &config, 2)?;
    db.execute("DELETE FROM grants", [])?;
    let rejected = root.join("rejected.token");
    assert!(matches!(
        create_token(&state, "admin", &rejected, "recovery", &config, 3),
        Err(OperationError::PrincipalNotAdmin)
    ));
    assert!(!rejected.exists());
    Ok(())
}

#[test]
fn an_incomplete_checkpoint_does_not_hide_the_committed_token() -> TestResult {
    let root = TestDir::new("operations")?;
    let state = root.join("state");
    let database = state.join(DATABASE);
    let config = StorageConfig {
        shutdown_checkpoint_timeout: Duration::ZERO,
        ..StorageConfig::default()
    };
    init(&state, "admin", &root.join("initial.token"), &config)?;

    let mut reader = Connection::open(&database)?;
    let snapshot = reader.transaction()?;
    let count = |conn: &Connection| {
        conn.query_row("SELECT count(*) FROM auth_tokens", [], |row| {
            row.get::<_, u32>(0)
        })
    };
    assert_eq!(count(&snapshot)?, 1);

    let out = root.join("recovery.token");
    create_token(&state, "admin", &out, "recovery", &config, 2)?;
    assert!(fs::read_to_string(out)?.starts_with("eff_tok_"));
    assert_eq!(count(&snapshot)?, 1);
    let observer = Connection::open(&database)?;
    assert_eq!(count(&observer)?, 2);
    Ok(())
}

#[test]
fn online_snapshot_has_one_publisher_and_cannot_serve() -> TestResult {
    let root = TestDir::new("operations")?;
    let state = root.join("state");
    let backup = root.join("backup.sqlite3");
    init(
        &state,
        "admin",
        &root.join("initial.token"),
        &StorageConfig::default(),
    )?;
    let (live_writer, _) = open_test(&state)?;
    let mut db = Connection::open(state.join(DATABASE))?;
    // Keep a writer transaction open while both snapshots read the last committed state.
    let pending = db.transaction()?;
    pending.execute("UPDATE auth_tokens SET label = 'during-snapshot'", [])?;

    let barrier = Barrier::new(2);
    let (first, second) = thread::scope(|scope| -> TestResult<_> {
        let run = || {
            barrier.wait();
            snapshot(&state, &backup)
        };
        let first = scope.spawn(run);
        let second = scope.spawn(run);
        Ok((
            first
                .join()
                .map_err(|_| io::Error::other("first snapshot thread panicked"))?,
            second
                .join()
                .map_err(|_| io::Error::other("second snapshot thread panicked"))?,
        ))
    })?;
    assert_ne!(first.is_ok(), second.is_ok());
    assert!(!fs::read_dir(&root.0)?.any(|entry| {
        entry.is_ok_and(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(".efferian-output-")
        })
    }));

    let metadata = fs::metadata(&backup)?;
    assert_eq!(metadata.mode() & 0o777, 0o600);
    assert_eq!(metadata.nlink(), 1);
    let backing = Connection::open_with_flags(&backup, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let quick_check = backing.query_row("PRAGMA quick_check", [], |row| row.get::<_, String>(0))?;
    assert_eq!(quick_check, "ok");
    let hub_id = backing.query_row("SELECT hub_id FROM hub_meta", [], |row| {
        row.get::<_, String>(0)
    })?;
    assert_eq!(hub_id, live_writer.hub_id().to_string());
    let copied_label = backing.query_row("SELECT label FROM auth_tokens", [], |row| {
        row.get::<_, String>(0)
    })?;
    assert_eq!(copied_label, "bootstrap");
    pending.commit()?;

    let restore = root.join("restore");
    DirBuilder::new().mode(0o700).create(&restore)?;
    fs::set_permissions(&restore, Permissions::from_mode(0o700))?;
    let restored_db = restore.join(DATABASE);
    fs::copy(&backup, &restored_db)?;
    let restored_key = restore.join(MASTER_KEY);
    fs::copy(state.join(MASTER_KEY), &restored_key)?;
    fs::set_permissions(&restored_key, Permissions::from_mode(0o400))?;
    let original = fs::read(&restored_db)?;
    for mode in [OpenMode::Serve, OpenMode::Offline] {
        assert!(matches!(
            open_existing(
                &restore,
                mode,
                &StorageConfig::default(),
                Arc::new(SystemStorageClock::new()?)
            ),
            Err(OperationError::Storage(StorageError::SnapshotCannotServe))
        ));
    }
    let out = root.join("refused.token");
    assert!(matches!(
        create_token(
            &restore,
            "admin",
            &out,
            "offline",
            &StorageConfig::default(),
            2
        ),
        Err(OperationError::Storage(StorageError::SnapshotCannotServe))
    ));
    assert!(!out.exists());
    assert!(matches!(
        snapshot(&restore, &out),
        Err(OperationError::Storage(StorageError::SnapshotCannotServe))
    ));
    assert!(!out.exists());
    assert_eq!(fs::read(&restored_db)?, original);
    require_no_sidecars(&restored_db)?;

    // A foreign but well-formed master key must fail the stored identity check.
    let foreign = root.join("foreign");
    init(
        &foreign,
        "admin",
        &root.join("foreign.token"),
        &StorageConfig::default(),
    )?;
    fs::remove_file(&restored_key)?;
    fs::copy(foreign.join(MASTER_KEY), &restored_key)?;
    assert!(matches!(
        open_test(&restore),
        Err(OperationError::Storage(StorageError::IdentityMismatch))
    ));

    assert!(matches!(
        snapshot(&state, &state.join(SIDECARS[0])),
        Err(OperationError::InvalidOutput { .. })
    ));
    Ok(())
}

#[test]
fn symlink_state_dir_non_regular_files_and_preflight_order_fail_without_side_effects() -> TestResult
{
    let root = TestDir::new("operations")?;
    let state = root.join("state");
    let config = StorageConfig::default();
    init(&state, "admin", &root.join("initial.token"), &config)?;

    // Symlink state_dir (both bare and with trailing slash) must be rejected by open_existing and snapshot.
    let link = root.join("state-link");
    symlink(&state, &link)?;
    let link_slash = std::path::PathBuf::from(format!("{}/", link.display()));
    for path in [&link, &link_slash] {
        assert!(matches!(
            open_test(path),
            Err(OperationError::InvalidExistingStateDir)
        ));
        let backup = root.join("symlink-backup.sqlite3");
        assert!(matches!(
            snapshot(path, &backup),
            Err(OperationError::InvalidExistingStateDir)
        ));
        assert!(!backup.exists());
    }

    // Invalid --out in create_token must fail before acquiring hub.lock or mutating restored state.
    let existing_out = root.join("existing.token");
    fs::write(&existing_out, "keep\n")?;
    let (held_lock, _) = open_test(&state)?;
    assert!(matches!(
        create_token(&state, "admin", &existing_out, "recovery", &config, 4),
        Err(OperationError::InvalidOutput { .. })
    ));
    drop(held_lock);
    assert_eq!(fs::read_to_string(&existing_out)?, "keep\n");

    // Non-regular hub.master.key / hub.sqlite3 must fail before creating hub.lock.
    let bad_key_dir = root.join("bad-key");
    DirBuilder::new().mode(0o700).create(&bad_key_dir)?;
    DirBuilder::new()
        .mode(0o700)
        .create(bad_key_dir.join(MASTER_KEY))?;
    fs::write(bad_key_dir.join(DATABASE), b"placeholder")?;
    assert!(matches!(
        open_test(&bad_key_dir),
        Err(OperationError::InvalidOutput {
            reason: "expected a regular file",
            ..
        })
    ));
    assert!(!bad_key_dir.join("hub.lock").exists());

    let bad_db_dir = root.join("bad-db");
    DirBuilder::new().mode(0o700).create(&bad_db_dir)?;
    fs::copy(state.join(MASTER_KEY), bad_db_dir.join(MASTER_KEY))?;
    DirBuilder::new()
        .mode(0o700)
        .create(bad_db_dir.join(DATABASE))?;
    assert!(matches!(
        open_test(&bad_db_dir),
        Err(OperationError::InvalidOutput {
            reason: "expected a regular file",
            ..
        })
    ));
    assert!(!bad_db_dir.join("hub.lock").exists());

    // create_token trims whitespace, rejects whitespace-only/too-long, and accepts 128 trimmed bytes.
    let trimmed_out = root.join("trimmed.token");
    assert!(matches!(
        create_token(&state, "admin", &trimmed_out, "   ", &config, 4),
        Err(OperationError::InvalidTokenLabel)
    ));
    let exact_128 = "a".repeat(128);
    let padded_128 = format!("  {exact_128}  ");
    let over_128 = "a".repeat(129);
    assert!(matches!(
        create_token(&state, "admin", &trimmed_out, &over_128, &config, 4),
        Err(OperationError::InvalidTokenLabel)
    ));
    create_token(&state, "admin", &trimmed_out, &padded_128, &config, 4)?;
    let db = Connection::open_with_flags(state.join(DATABASE), OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let stored_label: String = db.query_row(
        "SELECT label FROM auth_tokens WHERE label != 'bootstrap'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(stored_label, exact_128);
    Ok(())
}

#[test]
fn init_quota_before_key() -> TestResult {
    let dir = TestDir::new("init-quota")?;
    let state = dir.join("state");
    let token = dir.join("bootstrap");
    let limited = StorageConfig {
        max_page_count: 90,
        ..StorageConfig::default()
    };
    let failed = init(&state, "admin", &token, &limited);
    assert!(
        matches!(
            failed,
            Err(OperationError::Storage(StorageError::Sqlite(ref error)))
                if error.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull)
        ),
        "{failed:?}"
    );
    assert!(!state.join(MASTER_KEY).exists());
    assert!(!state.join(DATABASE).exists());
    assert!(!state.join(STAGING_DIR).exists());
    assert!(!token.exists());

    init(&state, "admin", &token, &StorageConfig::default())?;
    let (opened, _) = open_test(&state)?;
    assert_eq!(opened.hub_mode(), HubMode::Live);
    let history_id = *opened.history_id();
    let hub_id = *opened.hub_id();
    drop(opened);
    let (reopened, _) = open_test(&state)?;
    assert_eq!(reopened.hub_id(), &hub_id);
    assert_eq!(reopened.history_id(), &history_id);
    reopened.run_offline_tx(|tx| {
        assert!(tx.query_row(
            "SELECT access_revision = 0 AND history_floor_seq = 0 AND events_head_seq = 0
                 AND events_pruned_through_seq = 0 AND mode = 'live' FROM hub_meta",
            [],
            |row| row.get::<_, bool>(0),
        )?);
        Ok::<_, rusqlite::Error>(())
    })?;
    Ok(())
}

#[test]
fn normalize_token_label_rejects_ascii_c1_and_unicode_line_separators() {
    assert_eq!(normalize_token_label("  deploy-key  "), Some("deploy-key"));
    assert_eq!(normalize_token_label("   "), None);
    for bad in [
        "bad\nlabel",
        "bad\x1b[31m",
        "bad\u{009b}31m",
        "bad\u{2028}line",
        "bad\u{2029}para",
    ] {
        assert_eq!(
            normalize_token_label(bad),
            None,
            "control/separator label must be rejected: {bad:?}"
        );
    }
}
