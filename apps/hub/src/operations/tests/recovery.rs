use std::io::Write;
use std::process::Command;

use efferian_protocol::{ActorId, EnrollmentId, NodeId, ToolId};
use http::{HeaderMap, header::AUTHORIZATION};

use super::*;
use crate::vault::auth::{ParsedBearer, authenticate_api};

struct Installation {
    root: TestDir,
    state: PathBuf,
    backup: PathBuf,
    key: PathBuf,
}

impl Installation {
    fn new() -> TestResult<Self> {
        let root = TestDir::new("recovery")?;
        let state = root.join("source");
        init(
            &state,
            "admin",
            &root.join("bootstrap"),
            &StorageConfig::default(),
        )?;
        let backup = root.join("snapshot");
        snapshot(&state, &backup)?;
        let key = state.join(MASTER_KEY);
        Ok(Self {
            root,
            state,
            backup,
            key,
        })
    }

    fn request<'a>(&'a self, state: &'a Path, token: &'a Path) -> Restore<'a> {
        Restore {
            snapshot: &self.backup,
            master_key: &self.key,
            recovery_admin_name: "recovery-admin",
            state_dir: state,
            admin_token_out: token,
        }
    }

    fn recover(&self, state: &Path) -> Result<(), OperationError> {
        restore(
            self.request(state, &state.join("admin.token")),
            &StorageConfig::default(),
            4,
        )
    }
}

fn token_from(path: &Path) -> TestResult<ParsedBearer<TokenId>> {
    let mut headers = HeaderMap::new();
    let token = Zeroizing::new(fs::read_to_string(path)?);
    headers.insert(AUTHORIZATION, format!("Bearer {}", token.trim()).parse()?);
    Ok(ParsedBearer::from_headers(&headers)?)
}

#[test]
fn cold_rollback_journal_conflicts_with_wal_format_even_without_a_wal_file() -> TestResult {
    use rusqlite::config::DbConfig;

    for version in [2, 1, 99] {
        for keep_wal in [false, true] {
            let installation = Installation::new()?;
            let state = &installation.state;
            let database = state.join(DATABASE);
            let [wal, shm, journal] = SIDECARS.map(|name| state.join(name));
            if keep_wal {
                // Only the WAL will carry the committed version.
                Connection::open(&database)?.pragma_update(None, "user_version", 0)?;
            }
            let conn = Connection::open(&database)?;
            conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, keep_wal)?;
            conn.pragma_update(None, "user_version", version)?;
            conn.close().map_err(|(_, e)| e)?;
            if keep_wal {
                fs::remove_file(&shm)?;
                assert!(fs::metadata(&wal)?.len() > 0);
                assert_eq!(&fs::read(&database)?[60..64], &0u32.to_be_bytes());
            }
            output::create_private_file(&journal)?.write_all(&[0; 512])?;
            let original = fs::read(&database)?;
            assert_eq!(&original[18..20], &[2, 2]);
            let wal_before = fs::read(&wal).ok();
            assert_eq!(wal_before.is_some(), keep_wal);
            let unchanged = || -> TestResult {
                assert_eq!(fs::read(&database)?, original);
                assert_eq!(fs::read(&wal).ok(), wal_before);
                assert!(!shm.exists());
                assert_eq!(fs::read(&journal)?, [0; 512]);
                assert!(!state.join(STAGING_DIR).exists());
                Ok(())
            };

            let backup = installation.root.join("retry");
            for _ in 0..2 {
                assert!(matches!(
                    snapshot(state, &backup),
                    Err(OperationError::Storage(StorageError::SidecarConflict(name)))
                        if name == SIDECARS[2]
                ));
                assert!(!backup.exists());
                unchanged()?;
            }

            let token = installation.root.join("token");
            let result = create_token(
                state,
                "admin",
                &token,
                "offline",
                &StorageConfig::default(),
                4,
            );
            if version != 2 {
                assert!(matches!(result, Err(OperationError::Storage(
                    StorageError::UnsupportedSchemaVersion { found, supported: 2 }
                )) if found == version));
                assert!(!token.exists());
                unchanged()?;
                continue;
            }
            result?;
            assert!(token.is_file());
            fs::remove_file(&journal)?;
            snapshot(state, &backup)?;
            let copy = Connection::open_with_flags(&backup, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            assert!(
                copy.prepare("SELECT 1 FROM auth_tokens WHERE label='offline'")?
                    .exists([])?
            );
        }
    }
    Ok(())
}

#[test]
fn restore_keeps_snapshot_namespace() -> TestResult {
    let installation = Installation::new()?;
    let root = &installation.root;
    let alias = root.join("alias");
    symlink(&root.0, &alias)?;
    for directory in [&root.0, &alias] {
        let mut conflicts: Vec<PathBuf> = output::sidecars(&directory.join("snapshot")).into();
        for suffix in ["-WAL", "-SHM", "-JOURNAL"] {
            conflicts.push(directory.join(format!("snapshot{suffix}")));
        }
        for target in conflicts {
            assert!(installation.recover(&target).is_err());
            assert!(!target.exists());
            let state = root.join("would-conflict");
            let args = installation.request(&state, &target);
            assert!(restore(args, &StorageConfig::default(), 4).is_err());
            assert!(!state.exists());
            assert!(!target.exists());
        }
    }
    // Reserved state filenames must also be rejected case-insensitively.
    let reserved_case = root.join("reserved-case");
    assert!(
        restore(
            installation.request(&reserved_case, &reserved_case.join("HUB.SQLITE3")),
            &StorageConfig::default(),
            4,
        )
        .is_err()
    );
    assert!(!reserved_case.join("HUB.SQLITE3").exists());
    let bytes = fs::read(&installation.backup)?;
    let (source, _) = open_test(&installation.state)?;
    fs::set_permissions(&installation.key, Permissions::from_mode(0o400))?;
    fs::set_permissions(&installation.backup, Permissions::from_mode(0o400))?;
    // The basename alone is harmless inside the new directory, including
    // when the operator spells its parent through a different alias.
    let valid = root.join("valid");
    let token = alias.join("valid/snapshot-wal");
    restore(
        installation.request(&valid, &token),
        &StorageConfig::default(),
        4,
    )?;
    assert!(valid.join("snapshot-wal").is_file());
    let mut histories = vec![*source.history_id()];
    for name in ["first", "second"] {
        let state = root.join(name);
        installation.recover(&state)?;
        assert_eq!(fs::metadata(&state)?.mode() & 0o777, 0o700);
        for name in [DATABASE, MASTER_KEY, "admin.token"] {
            let metadata = fs::metadata(state.join(name))?;
            assert_eq!(metadata.mode() & 0o777, 0o600);
            assert_eq!(metadata.nlink(), 1);
        }
        let (opened, vault) = open_test(&state)?;
        assert_eq!(opened.hub_id(), source.hub_id());
        assert_eq!(opened.hub_mode(), HubMode::Recovery);
        assert!(!histories.contains(opened.history_id()));
        histories.push(*opened.history_id());
        let old = token_from(&root.join("bootstrap"))?;
        let new = token_from(&state.join("admin.token"))?;
        opened.run_offline_tx(|tx| {
            assert!(matches!(
                authenticate_api(&vault, tx, old, 0),
                Err(CredentialError::Unauthenticated)
            ));
            authenticate_api(&vault, tx, new, 0)?;
            Ok::<_, CredentialError>(())
        })?;
        let (again, _) = open_test(&state)?;
        assert_eq!(Some(again.history_id()), histories.last());
        assert_eq!(again.hub_mode(), HubMode::Recovery);
        assert_eq!(fs::read(&installation.backup)?, bytes);
        require_no_sidecars(&installation.backup)?;
    }
    Ok(())
}

#[test]
fn restore_checks_headroom_again_after_disabling_principals() -> TestResult {
    let mut installation = Installation::new()?;
    let mut live = Connection::open(installation.state.join(DATABASE))?;
    let tx = live.transaction()?;
    {
        let mut insert = tx.prepare(
            "INSERT INTO principals(principal_id, kind, name, created_at_ms, updated_at_ms)
             VALUES (?1, 'member', ?2, 0, 0)",
        )?;
        // Adding disabled_at_ms and updating the zero timestamp to the current
        // time will grow the tightly packed snapshot by several pages.
        for i in 0..1000 {
            insert.execute(params![
                PrincipalId::new_user().to_string(),
                format!("member-{i}")
            ])?;
        }
    }
    tx.commit()?;
    drop(live);
    installation.backup = installation.root.join("many-members");
    snapshot(&installation.state, &installation.backup)?;
    let conn = Connection::open_with_flags(&installation.backup, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let pages: u32 = conn.pragma_query_value(None, "page_count", |row| row.get(0))?;
    let config = StorageConfig {
        max_page_count: pages * 4 / 3 + 1,
        ..StorageConfig::default()
    };
    assert_eq!(
        storage::storage_pressure(&conn, config.max_page_count)?,
        storage::StoragePressure::Normal
    );
    drop(conn);
    let target = installation.root.join("tight");
    let token = target.join("token");
    assert!(matches!(
        restore(installation.request(&target, &token), &config, 4),
        Err(OperationError::InsufficientRestoreHeadroom)
    ));
    for name in [DATABASE, MASTER_KEY, RESTORE_STAGING_DIR, "token"] {
        assert!(!target.join(name).exists());
    }
    installation.recover(&installation.root.join("roomy"))?;
    Ok(())
}

#[test]
fn restore_requires_private_regular_files_and_no_source_journals() -> TestResult {
    let installation = Installation::new()?;
    let root = &installation.root;
    let fifo = root.join("fifo");
    assert!(Command::new("mkfifo").arg(&fifo).status()?.success());
    let state = root.join("pending");
    let token = root.join("token");
    for file in [&installation.backup, &installation.key] {
        let alias = root.join("alias");
        symlink(file, &alias)?;
        for invalid in [&fifo, &alias, &root.0] {
            let mut request = installation.request(&state, &token);
            if file == &installation.backup {
                request.snapshot = invalid;
            } else {
                request.master_key = invalid;
            }
            assert!(restore(request, &StorageConfig::default(), 1).is_err());
            assert!(!state.exists());
        }
        fs::remove_file(&alias)?;
        fs::hard_link(file, &alias)?;
        assert!(installation.recover(&state).is_err());
        assert!(!state.exists());
        fs::remove_file(&alias)?;
        fs::set_permissions(file, Permissions::from_mode(0o644))?;
        assert!(installation.recover(&state).is_err());
        assert!(!state.exists());
        fs::set_permissions(file, Permissions::from_mode(0o600))?;
    }
    for path in output::sidecars(&installation.backup) {
        symlink("missing", &path)?;
        assert!(matches!(
            installation.recover(&state),
            Err(OperationError::SnapshotSidecar(found)) if found == path
        ));
        assert!(!state.exists());
        assert_eq!(fs::read_link(&path)?, Path::new("missing"));
        fs::remove_file(path)?;
    }
    installation.recover(&state)?;
    Ok(())
}

#[test]
fn restore_rejects_invalid_inputs_without_touching_snapshot() -> TestResult {
    use std::io::Write;

    let installation = Installation::new()?;
    let root = &installation.root;
    let original = fs::read(&installation.backup)?;
    let wrong_key = root.join("wrong-key");
    output::create_private_file(&wrong_key)?.write_all(&[0; 32])?;
    let pages: u32 =
        Connection::open_with_flags(&installation.backup, OpenFlags::SQLITE_OPEN_READ_ONLY)?
            .pragma_query_value(None, "page_count", |row| row.get(0))?;

    for case in [
        "key",
        "mode",
        "version",
        "quota",
        "pressure",
        "name",
        "tools",
        "wal",
        "mixed",
        "foreign-key",
        "revision",
    ] {
        let copy = root.join(&format!("{case}.sqlite3"));
        fs::copy(&installation.backup, &copy)?;
        let state = root.join(case);
        let token = state.join("token");
        let mut args = installation.request(&state, &token);
        args.snapshot = &copy;
        let mut config = StorageConfig::default();
        match case {
            "key" => args.master_key = &wrong_key,
            "mode" => {
                Connection::open(&copy)?.execute("UPDATE hub_meta SET mode='live'", [])?;
            }
            "version" => Connection::open(&copy)?.pragma_update(None, "user_version", 1)?,
            "quota" => config.max_page_count = 90,
            "pressure" => config.max_page_count = pages,
            "name" => args.recovery_admin_name = "admin",
            "tools" => {
                Connection::open(&copy)?.execute(
                    "INSERT INTO tools(tool_id, slug, kind, created_by, last_version, created_at_ms, updated_at_ms)
                     SELECT ?1, 'sample', 'command', principal_id, 1, 0, 0 FROM principals",
                    [ToolId::new().to_string()],
                )?;
            }
            "wal" | "mixed" => {
                let mut bytes = original.clone();
                bytes[18..20].copy_from_slice(if case == "wal" { &[2, 2] } else { &[1, 2] });
                fs::write(&copy, bytes)?;
            }
            "foreign-key" => {
                Connection::open(&copy)?.execute_batch(
                    "PRAGMA foreign_keys=OFF; UPDATE auth_tokens SET created_by='missing';",
                )?;
            }
            "revision" => {
                Connection::open(&copy)?
                    .execute("UPDATE hub_meta SET access_revision=?1", [i64::MAX])?;
            }
            _ => return Err("unhandled restore case".into()),
        }
        let bytes = fs::read(&copy)?;
        let failure = restore(args, &config, 8);
        let expected = match case {
            "key" => matches!(
                failure,
                Err(OperationError::Storage(StorageError::IdentityMismatch))
            ),
            "mode" => matches!(failure, Err(OperationError::NotASnapshot)),
            "version" => matches!(
                failure,
                Err(OperationError::Storage(
                    StorageError::UnsupportedSchemaVersion { found: 1, .. }
                ))
            ),
            "quota" => matches!(
                failure,
                Err(OperationError::Storage(
                    StorageError::QuotaBelowCurrentPages { .. }
                ))
            ),
            "pressure" => matches!(failure, Err(OperationError::InsufficientRestoreHeadroom)),
            "name" => matches!(failure, Err(OperationError::RecoveryAdminNameConflict)),
            "tools" => matches!(failure, Err(OperationError::PopulatedSnapshotUnsupported)),
            "wal" | "mixed" | "foreign-key" => matches!(
                failure,
                Err(OperationError::Storage(StorageError::InvalidDatabase(_)))
            ),
            "revision" => matches!(failure, Err(OperationError::Sqlite(_))),
            _ => false,
        };
        assert!(expected, "{case} returned {failure:?}");
        assert_eq!(fs::read(&copy)?, bytes);
        require_no_sidecars(&copy)?;
        for name in [DATABASE, MASTER_KEY, RESTORE_STAGING_DIR, "token"] {
            assert!(!state.join(name).exists(), "unexpected {case}/{name}");
        }
        assert!(installation.recover(&state).is_err());
    }
    assert_eq!(fs::read(&installation.backup)?, original);
    installation.recover(&root.join("valid"))?;
    Ok(())
}

#[tokio::test]
async fn restore_nonzero_floor_revokes_all() -> TestResult {
    let installation = Installation::new()?;
    let state = &installation.state;
    let now = SystemStorageClock::new()?.wall_now_ms();
    for index in 0..3 {
        create_token(
            state,
            "admin",
            &installation.root.join(&format!("token-{index}")),
            "to-revoke",
            &StorageConfig::default(),
            8,
        )?;
    }
    let db = Connection::open(state.join(DATABASE))?;
    let tokens = db
        .prepare("SELECT token_id FROM auth_tokens WHERE label='to-revoke'")?
        .query_map([], |row| storage::id::<TokenId>(row, 0))?
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(tokens.len(), 3);
    db.execute(
        "INSERT INTO principals(principal_id, kind, name, created_at_ms, updated_at_ms)
         VALUES (?1, 'member', 'member', ?2, ?2)",
        params![PrincipalId::new_user().to_string(), now],
    )?;
    db.execute(
        "INSERT INTO nodes(node_id, name, history_id, credential_hmac, created_at_ms, updated_at_ms)
         SELECT ?1, 'node', history_id, 'verifier', ?2, ?2 FROM hub_meta",
        params![NodeId::new().to_string(), now],
    )?;
    db.execute(
        "INSERT INTO node_enrollments(enrollment_id, verifier_hmac, history_id, target_node_name,
                                     created_by, expires_at_ms, created_at_ms)
         SELECT ?1, 'verifier', history_id, 'pending', principal_id, ?2, ?3
         FROM hub_meta, principals WHERE kind='admin'",
        params![EnrollmentId::new().to_string(), now + 60_000, now],
    )?;
    db.execute("UPDATE hub_meta SET access_revision=12", [])?;
    drop(db);

    let (source, _) = open_existing(
        state,
        OpenMode::Serve,
        &StorageConfig::default(),
        Arc::new(SystemStorageClock::new()?),
    )?;
    let source_history = *source.history_id();
    let actor = ActorId::Hub(*source.hub_id());
    let (storage, runtime) = source.start_runtime()?;
    for token in tokens {
        assert!(storage.revoke_token(actor, token).await?);
    }
    assert!(matches!(
        runtime.shutdown().await,
        storage::ShutdownReport::Complete
    ));
    Connection::open(state.join(DATABASE))?.execute_batch(
        "DELETE FROM events WHERE seq=1; UPDATE hub_meta SET events_pruned_through_seq=1;",
    )?;
    let copy = installation.root.join("populated");
    snapshot(state, &copy)?;
    let target = installation.root.join("restored");
    let out = target.join("token");
    let mut args = installation.request(&target, &out);
    args.snapshot = &copy;
    restore(args, &StorageConfig::default(), 4)?;
    let db = Connection::open_with_flags(target.join(DATABASE), OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    for assertion in [
        "SELECT access_revision=13 AND history_floor_seq=3 AND events_head_seq=3
         AND events_pruned_through_seq=1 FROM hub_meta",
        "SELECT count(*)=2 FROM events",
        "SELECT count(*)=1 FROM nodes WHERE revoked_at_ms IS NOT NULL",
        "SELECT count(*)=1 FROM node_enrollments WHERE revoked_at_ms IS NOT NULL",
        "SELECT count(*)=2 FROM principals WHERE disabled_at_ms IS NOT NULL",
        "SELECT count(*)=1 FROM principals WHERE disabled_at_ms IS NULL",
        "SELECT count(*)=1 FROM grants",
        "SELECT count(*)=1 FROM auth_tokens WHERE revoked_at_ms IS NULL",
        "SELECT count(*)=1 FROM grants JOIN principals USING(principal_id)
             JOIN auth_tokens USING(principal_id)
         WHERE name='recovery-admin' AND capability='admin' AND label='recovery-bootstrap'
             AND disabled_at_ms IS NULL AND revoked_at_ms IS NULL AND limits_json IS NULL",
    ] {
        assert!(
            db.query_row(assertion, [], |row| row.get::<_, bool>(0))?,
            "{assertion}"
        );
    }
    let token = db.query_row(
        "SELECT token_id FROM auth_tokens WHERE revoked_at_ms IS NULL",
        [],
        |row| storage::id::<TokenId>(row, 0),
    )?;
    drop(db);
    let (opened, _) = open_existing(
        &target,
        OpenMode::Serve,
        &StorageConfig::default(),
        Arc::new(SystemStorageClock::new()?),
    )?;
    let history = *opened.history_id();
    assert_ne!(history, source_history);
    let (storage, runtime) = opened.start_runtime()?;
    let first = storage.read_events(None, None, 50).await?;
    assert!(first.items.is_empty());
    assert_eq!((first.oldest_available_seq, first.scanned_through), (4, 3));
    assert!(storage.revoke_token(actor, token).await?);
    let page = storage
        .read_events(Some(first.scanned_through), None, 50)
        .await?;
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].envelope.seq, 4);
    assert_eq!(page.items[0].envelope.history_id, history);
    assert!(matches!(
        runtime.shutdown().await,
        storage::ShutdownReport::Complete
    ));
    Ok(())
}

#[test]
fn restore_exclusive_destination() -> TestResult {
    let source = Installation::new()?;
    let target = source.root.join("target");
    fs::create_dir(&target)?;
    assert!(source.recover(&target).is_err());
    assert!(fs::read_dir(&target)?.next().is_none());
    let partial = target.join(RESTORE_STAGING_DIR);
    fs::create_dir(&partial)?;
    let marker = partial.join("marker");
    fs::write(&marker, "other")?;
    let alias = source.root.join("link");
    symlink(&target, &alias)?;
    for destination in [&target, &alias] {
        assert!(source.recover(destination).is_err());
        assert_eq!(fs::read_to_string(&marker)?, "other");
        assert!(!destination.join("hub.lock").exists());
    }
    let fresh = source.root.join("racing");
    let barrier = Barrier::new(2);
    thread::scope(|scope| -> TestResult {
        let run = || {
            barrier.wait();
            source.recover(&fresh)
        };
        let one = scope.spawn(run);
        let two = scope.spawn(run);
        let first = one.join().map_err(|_| "first restore panicked")?;
        let second = two.join().map_err(|_| "second restore panicked")?;
        assert_ne!(first.is_ok(), second.is_ok());
        let lost = first.err().or_else(|| second.err());
        assert!(matches!(
            lost,
            Some(OperationError::Platform(PlatformError::Io { source, .. }))
                if source.kind() == io::ErrorKind::AlreadyExists
        ));
        Ok(())
    })?;
    let (opened, vault) = open_test(&fresh)?;
    assert_eq!(opened.hub_mode(), HubMode::Recovery);
    let credential = token_from(&fresh.join("admin.token"))?;
    opened.run_offline_tx(|tx| {
        authenticate_api(&vault, tx, credential, 0)?;
        Ok::<_, CredentialError>(())
    })?;
    Ok(())
}

const CHILD_ROOT: &str = "EFFERIAN_TEST_RESTORE_ROOT";
const CHILD_TARGET: &str = "EFFERIAN_TEST_RESTORE_TARGET";

#[test]
fn restore_subprocess() -> TestResult {
    let Some(source) = std::env::var_os(CHILD_ROOT) else {
        return Ok(());
    };
    let root = PathBuf::from(source);
    let state = PathBuf::from(std::env::var_os(CHILD_TARGET).ok_or("missing restore target")?);
    restore(
        Restore {
            snapshot: &root.join("snapshot"),
            master_key: &root.join("source").join(MASTER_KEY),
            state_dir: &state,
            recovery_admin_name: "recovery-admin",
            admin_token_out: &state.join("admin.token"),
        },
        &StorageConfig::default(),
        8,
    )?;
    Err("restore subprocess ran past its crash boundary".into())
}

#[test]
fn restore_crash_and_lost_output() -> TestResult {
    let source = Installation::new()?;
    let original = fs::read(&source.backup)?;
    let (live, _) = open_test(&source.state)?;
    for point in ["pre-key", "pre-link", "post-link", "post-sync"] {
        let state = source.root.join(point);
        let mut child = Command::new(std::env::current_exe()?);
        child
            .args([
                "--exact",
                "operations::tests::recovery::restore_subprocess",
                "--nocapture",
            ])
            .env(CHILD_ROOT, &source.root.0)
            .env(CHILD_TARGET, &state);
        storage::stop_subprocess_at(&mut child, point)?;
        assert_eq!(fs::read(&source.backup)?, original);
        assert!(source.recover(&state).is_err());
        assert_eq!(state.join(MASTER_KEY).exists(), point != "pre-key");
        assert!(!state.join("admin.token").exists());
        let db = state.join(DATABASE);
        match point {
            "pre-key" | "pre-link" => {
                assert!(!db.exists());
                assert!(open_test(&state).is_err());
            }
            "post-link" => {
                assert_eq!(fs::metadata(&db)?.nlink(), 2);
                assert!(matches!(
                    open_test(&state),
                    Err(OperationError::Storage(StorageError::Platform(
                        PlatformError::InvalidHardLinkCount { nlink: 2, .. }
                    )))
                ));
            }
            "post-sync" => {
                assert_eq!(fs::metadata(&db)?.nlink(), 1);
                let path = source.root.join("recovered-token");
                create_token(
                    &state,
                    "recovery-admin",
                    &path,
                    "offline",
                    &StorageConfig::default(),
                    8,
                )?;
                let token = token_from(&path)?;
                let (opened, vault) = open_test(&state)?;
                assert_eq!(opened.hub_id(), live.hub_id());
                assert_ne!(opened.history_id(), live.history_id());
                assert_eq!(opened.hub_mode(), HubMode::Recovery);
                opened.run_offline_tx(|tx| {
                    authenticate_api(&vault, tx, token, 0)?;
                    Ok::<_, CredentialError>(())
                })?;
            }
            _ => return Err("unhandled crash point".into()),
        }
    }
    source.recover(&source.root.join("retry"))?;
    Ok(())
}

#[test]
fn restore_succeeds_under_setgid_parent_and_restrictive_umask() -> TestResult {
    const UMASK_ROOT: &str = "EFFERIAN_TEST_RESTORE_UMASK_ROOT";
    const UMASK_TARGET: &str = "EFFERIAN_TEST_RESTORE_UMASK_TARGET";
    if let Some(root) = std::env::var_os(UMASK_ROOT) {
        let root = PathBuf::from(root);
        let state = PathBuf::from(std::env::var_os(UMASK_TARGET).ok_or("missing restore target")?);
        restore(
            Restore {
                snapshot: &root.join("snapshot"),
                master_key: &root.join("source").join(MASTER_KEY),
                state_dir: &state,
                recovery_admin_name: "recovery-admin",
                admin_token_out: &state.join("admin.token"),
            },
            &StorageConfig::default(),
            8,
        )?;
        assert_eq!(fs::metadata(&state)?.permissions().mode() & 0o7777, 0o700);
        let (opened, _) = open_test(&state)?;
        assert_eq!(opened.hub_mode(), HubMode::Recovery);
        return Ok(());
    }
    let source = Installation::new()?;
    let parent = source.root.join("setgid-parent");
    fs::create_dir(&parent)?;
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o2700))?;
    let target = parent.join("restored");
    let child = Command::new("/bin/sh")
        .args(["-c", "umask 0777; exec \"$@\"", "sh"])
        .arg(std::env::current_exe()?)
        .args([
            "--exact",
            "operations::tests::recovery::restore_succeeds_under_setgid_parent_and_restrictive_umask",
        ])
        .env(UMASK_ROOT, &source.root.0)
        .env(UMASK_TARGET, &target)
        .output()?;
    let stdout = String::from_utf8_lossy(&child.stdout);
    assert!(
        child.status.success() && stdout.contains("test result: ok. 1 passed;"),
        "umask test failed or skipped:\n{stdout}\n{}",
        String::from_utf8_lossy(&child.stderr)
    );
    assert_eq!(fs::metadata(&target)?.permissions().mode() & 0o7777, 0o700);
    Ok(())
}
