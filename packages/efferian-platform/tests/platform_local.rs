//! Keep this test binary free of child processes. Between fork and exec a
//! sibling test can hold a listener open even with close-on-exec set.

mod support;

use std::error::Error;
use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

use efferian_platform::{FileLock, LocalDir, PlatformError, PrivateFs};
use support::TestDir;

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn local_sidecars_and_directory_publication_are_exclusive() -> TestResult {
    let dir = TestDir::new()?;
    let root = dir.path().join("local");
    let missing = root.join("local.lock");
    assert!(FileLock::acquire_existing(&missing).is_err());
    assert!(!root.exists());
    let first = PrivateFs::create_ephemeral_dir(dir.path(), "first")?;
    let second = PrivateFs::create_ephemeral_dir(dir.path(), "second")?;
    let held = FileLock::acquire_exclusive(&first.path().join("local.lock"))?;
    first.publish("local")?;
    assert!(second.publish("local").is_err());
    assert!(!dir.path().join("second").exists());
    assert!(matches!(
        FileLock::acquire_existing(&missing),
        Err(PlatformError::LockContended { .. })
    ));
    drop(held);
    drop(FileLock::acquire_existing(&missing)?);
    let empty = PrivateFs::create_ephemeral_dir(dir.path(), "empty")?;
    let losing = PrivateFs::create_ephemeral_dir(dir.path(), "losing")?;
    let inode = fs::metadata(empty.path())?.ino();
    assert!(losing.publish("empty").is_err());
    assert_eq!(fs::metadata(empty.path())?.ino(), inode);
    Ok(())
}

#[test]
fn local_sockets_and_records_reject_substitutions_without_repair() -> TestResult {
    let dir = TestDir::new()?;
    for name in ["local.lock", "state.lock"] {
        drop(FileLock::acquire_exclusive(&dir.path().join(name))?);
    }
    let local = LocalDir::open(dir.path())?;
    let record = dir.path().join("local.json");
    PrivateFs::write_private_file_atomic(dir.path(), "local.json", b"old")?;
    let guard = local.lock()?;
    guard.write(b"new")?;
    assert_eq!(local.read()?, b"new");
    assert!(guard.write(&[0; 65537]).is_err());
    let alias = dir.path().join("alias");
    fs::hard_link(&record, &alias)?;
    assert!(guard.write(b"replaced").is_err());
    assert!(local.read().is_err());
    assert_eq!(fs::read(&alias)?, b"new");
    fs::remove_file(alias)?;
    fs::set_permissions(&record, Permissions::from_mode(0o400))?;
    assert!(local.read().is_err());
    for name in ["hub.sock", "node.sock"] {
        let path = dir.path().join(name);
        symlink(&record, &path)?;
        assert!(local.bind_socket(name).is_err());
        assert!(path.is_symlink());
        fs::remove_file(&path)?;
        PrivateFs::write_private_file_atomic(dir.path(), name, b"file")?;
        assert!(local.bind_socket(name).is_err());
        assert_eq!(fs::read(&path)?, b"file");
        fs::remove_file(&path)?;
        drop(local.bind_socket(name)?);
        assert_eq!(
            fs::metadata(local.verify_socket(name)?)?.mode() & 0o7777,
            0o600
        );
        // Simulate a crash between bind() and chmod() leaving a 0755 hidden
        // staging socket: bind_socket replaces it atomically and never leaves
        // the live socket name non-0600.
        let stage = dir.path().join(if name == "hub.sock" {
            ".h.sock"
        } else {
            ".n.sock"
        });
        drop(std::os::unix::net::UnixListener::bind(&stage)?);
        fs::set_permissions(&stage, Permissions::from_mode(0o755))?;
        let live = local.bind_socket(name)?;
        assert!(!stage.exists());
        assert_eq!(
            fs::metadata(local.verify_socket(name)?)?.mode() & 0o7777,
            0o600
        );
        let inode = fs::metadata(&path)?.ino();
        assert!(local.bind_socket(name).is_err());
        assert_eq!(fs::metadata(&path)?.ino(), inode);
        drop(live);

        // Simulate a crash between bind() and chmod() under umask 0777 leaving
        // a 0000 hidden staging socket: read-only observation must never mutate
        // its permissions, exclusive launch preparation and bind_socket recover
        // abandoned entries, and live 0000 staging listeners are rejected with
        // their original permissions preserved.
        drop(std::os::unix::net::UnixListener::bind(&stage)?);
        fs::set_permissions(&stage, Permissions::from_mode(0o000))?;
        let check = local.check_socket_available(name);
        let denied = matches!(
            check,
            Err(PlatformError::Io { ref source, .. })
                if source.kind() == std::io::ErrorKind::PermissionDenied
        );
        if efferian_platform::current_euid() != 0 {
            assert!(denied, "expected PermissionDenied, got {check:?}");
        } else {
            // Root with CAP_DAC_OVERRIDE bypasses 0000; root with --cap-drop ALL
            // still gets PermissionDenied. Either way, read-only check must not
            // alter the socket mode.
            assert!(
                check.is_ok() || denied,
                "expected Ok or PermissionDenied, got {check:?}"
            );
        }
        assert_eq!(fs::metadata(&stage)?.mode() & 0o7777, 0o000);
        local.prepare_socket_available(name)?;
        assert!(!stage.exists());

        drop(std::os::unix::net::UnixListener::bind(&stage)?);
        fs::set_permissions(&stage, Permissions::from_mode(0o000))?;
        drop(local.bind_socket(name)?);
        assert!(!stage.exists());
        assert_eq!(
            fs::metadata(local.verify_socket(name)?)?.mode() & 0o7777,
            0o600
        );
        let inode = fs::metadata(&path)?.ino();

        let staging = std::os::unix::net::UnixListener::bind(&stage)?;
        fs::set_permissions(&stage, Permissions::from_mode(0o000))?;
        let staged_inode = fs::metadata(&stage)?.ino();
        assert!(local.check_socket_available(name).is_err());
        assert_eq!(fs::metadata(&stage)?.mode() & 0o7777, 0o000);
        assert!(local.check_staging_socket_available(name).is_err());
        assert_eq!(fs::metadata(&stage)?.mode() & 0o7777, 0o000);
        assert!(local.prepare_socket_available(name).is_err());
        assert_eq!(fs::metadata(&stage)?.mode() & 0o7777, 0o000);
        assert!(local.bind_socket(name).is_err());
        assert_eq!(fs::metadata(&stage)?.mode() & 0o7777, 0o000);
        assert_eq!(fs::metadata(&stage)?.ino(), staged_inode);
        assert_eq!(fs::metadata(&path)?.ino(), inode);
        drop(staging);

        // Live public sockets (hub.sock/node.sock) with non-0600 permissions
        // must be rejected without modifying their mode, whether active or
        // abandoned.
        let live = local.bind_socket(name)?;
        for bad_mode in [0o666, 0o000] {
            fs::set_permissions(&path, Permissions::from_mode(bad_mode))?;
            assert!(local.verify_socket(name).is_err());
            assert!(local.check_socket_available(name).is_err());
            assert!(local.prepare_socket_available(name).is_err());
            assert!(local.bind_socket(name).is_err());
            assert_eq!(fs::metadata(&path)?.mode() & 0o7777, bad_mode);
        }
        drop(live);
        for bad_mode in [0o666, 0o000] {
            fs::set_permissions(&path, Permissions::from_mode(bad_mode))?;
            assert!(local.verify_socket(name).is_err());
            assert!(local.check_socket_available(name).is_err());
            assert!(local.prepare_socket_available(name).is_err());
            assert!(local.bind_socket(name).is_err());
            assert_eq!(fs::metadata(&path)?.mode() & 0o7777, bad_mode);
        }
        fs::set_permissions(&path, Permissions::from_mode(0o600))?;
    }
    // Shared probes never contend with each other while seeing exclusive owners.
    let sidecar = dir.path().join("local.lock");
    let first_shared = FileLock::probe_shared_existing(&sidecar)?;
    let second_shared = FileLock::probe_shared_existing(&sidecar)?;
    drop((first_shared, second_shared));
    let exclusive =
        FileLock::acquire_existing_within(&sidecar, std::time::Duration::from_millis(20))?;
    assert!(matches!(
        FileLock::probe_shared_existing(&sidecar),
        Err(PlatformError::LockContended { .. })
    ));
    drop(exclusive);
    PrivateFs::sync_private_dir(dir.path())?;
    fs::set_permissions(&record, Permissions::from_mode(0o600))?;
    efferian_platform::verify_private_file_0600(&record)?;
    assert_eq!(
        efferian_platform::read_private_file_0600(&record, 64)?,
        b"new"
    );
    fs::set_permissions(&record, Permissions::from_mode(0o400))?;
    assert!(efferian_platform::verify_private_file_0600(&record).is_err());

    // acquire_existing_if_unowned waits out transient LOCK_SH probes yet
    // returns immediately when an exclusive LOCK_EX owner holds the sidecar.
    let shared = FileLock::probe_shared_existing(&sidecar)?;
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(25));
        drop(shared);
    });
    let acquired =
        FileLock::acquire_existing_if_unowned(&sidecar, std::time::Duration::from_millis(250))?;
    releaser.join().map_err(|_| "releaser thread panicked")?;
    let start = std::time::Instant::now();
    assert!(matches!(
        FileLock::acquire_existing_if_unowned(&sidecar, std::time::Duration::from_millis(250)),
        Err(PlatformError::LockContended { .. })
    ));
    assert!(start.elapsed() < std::time::Duration::from_millis(100));
    drop(acquired);

    // Concurrent atomic replacement of local.json and hub.sock must not fail
    // lock-free 0600 readers/verifiers with transient nlink == 0 errors, while
    // a real hard link (nlink == 2) on hub.sock is still rejected immediately.
    drop(guard);
    fs::set_permissions(&record, Permissions::from_mode(0o600))?;
    fs::remove_file(dir.path().join("hub.sock"))?;
    drop(local.bind_socket("hub.sock")?);
    let sock_alias = dir.path().join("hub.sock.alias");
    fs::hard_link(dir.path().join("hub.sock"), &sock_alias)?;
    assert!(matches!(
        local.verify_socket("hub.sock"),
        Err(PlatformError::InvalidHardLinkCount { nlink: 2, .. })
    ));
    fs::remove_file(&sock_alias)?;

    let root_path = dir.path().to_path_buf();
    let writer = std::thread::spawn(move || -> Result<(), PlatformError> {
        let local = LocalDir::open(&root_path)?;
        for seq in 0u32..16 {
            let guard = local.lock()?;
            guard.write(format!("state-{seq}").as_bytes())?;
            drop(guard);
            let _sock = local.bind_socket("hub.sock")?;
        }
        Ok(())
    });
    let mut reads = 0u32;
    while !writer.is_finished() || reads < 200 {
        let bytes = local.read()?;
        assert!(bytes.starts_with(b"state-") || bytes == b"new");
        let _ = local.verify_socket("hub.sock")?;
        reads = reads.saturating_add(1);
    }
    writer.join().map_err(|_| "writer thread panicked")??;
    assert_eq!(local.read()?, b"state-15");

    // probe_service_lock_state and check_service_lock distinguish Locked,
    // Unlocked, and foreign replacement in a single sidecar open, and
    // bind_socket / verify_socket_with_inode track socket identity.
    let hub_dir = PrivateFs::create_exclusive_private_dir(&dir.path().join("hub"))?;
    PrivateFs::write_private_file_atomic(&hub_dir, "managed", b"inst-1")?;
    let hub_lock_path = hub_dir.join("hub.lock");
    let hub_lock = FileLock::acquire_exclusive(&hub_lock_path)?;
    let hub_inode = hub_lock.inode()?;
    assert!(matches!(
        local.probe_service_lock_state("hub", "inst-1")?,
        (inode, efferian_platform::ServiceLockState::Locked) if inode == hub_inode
    ));
    assert!(matches!(
        local.check_service_lock("hub", "inst-1", hub_inode)?,
        efferian_platform::ServiceLockState::Locked
    ));
    drop(hub_lock);
    let (probed_inode, probed_guard) = match local.probe_service_lock_state("hub", "inst-1")? {
        (inode, efferian_platform::ServiceLockState::Unlocked(guard)) => (inode, guard),
        (_, efferian_platform::ServiceLockState::Locked) => {
            return Err("expected unlocked hub.lock from probe_service_lock_state".into());
        }
    };
    assert_eq!(probed_inode, hub_inode);
    assert!(matches!(
        FileLock::acquire_existing(&hub_lock_path),
        Err(PlatformError::LockContended { .. })
    ));
    drop(probed_guard);
    let shared_guard = match local.check_service_lock("hub", "inst-1", hub_inode)? {
        efferian_platform::ServiceLockState::Unlocked(guard) => guard,
        efferian_platform::ServiceLockState::Locked => {
            return Err("expected unlocked hub.lock".into());
        }
    };
    assert_eq!(shared_guard.inode()?, hub_inode);
    // While ServiceLockState::Unlocked(guard) is held, LOCK_SH prevents a
    // starting service from acquiring LOCK_EX before staging-socket checks end.
    assert!(matches!(
        FileLock::acquire_existing(&hub_lock_path),
        Err(PlatformError::LockContended { .. })
    ));
    drop(shared_guard);
    drop(FileLock::acquire_existing(&hub_lock_path)?);
    // Keep the original inode allocated via rename so the filesystem cannot
    // reuse it for the replacement lock file.
    let retained_lock_path = hub_dir.join("hub.lock.old");
    fs::rename(&hub_lock_path, &retained_lock_path)?;
    let foreign_lock = FileLock::acquire_exclusive(&hub_lock_path)?;
    assert_ne!(foreign_lock.inode()?, hub_inode);
    assert!(matches!(
        local.check_service_lock("hub", "inst-1", hub_inode),
        Err(PlatformError::LockFileChanged { .. })
    ));
    drop(foreign_lock);
    fs::remove_file(&retained_lock_path)?;

    let (_, first_sock_inode) = local.verify_socket_with_inode("hub.sock")?;
    let (_rebound, bound_inode) = local.bind_socket("hub.sock")?;
    let (_, second_sock_inode) = local.verify_socket_with_inode("hub.sock")?;
    assert_eq!(bound_inode, second_sock_inode);
    assert_ne!(first_sock_inode, second_sock_inode);
    Ok(())
}
