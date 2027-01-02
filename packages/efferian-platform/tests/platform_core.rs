mod support;

use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, Permissions};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use efferian_platform::{
    DEFAULT_SAFE_PATH, FileLock, MonotonicClock, PlatformError, PrivateFs, current_euid, safe_path,
};
use support::TestDir;

type TestResult = Result<(), Box<dyn Error>>;

fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    fs::set_permissions(path, Permissions::from_mode(mode))
}

fn mode(path: &Path) -> std::io::Result<u32> {
    Ok(fs::metadata(path)?.mode() & 0o7777)
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut raw = OsString::from(path.as_os_str());
    raw.push(suffix);
    raw.into()
}

fn fifo(path: &Path) -> TestResult {
    assert!(Command::new("mkfifo").arg(path).status()?.success());
    Ok(())
}

#[test]
fn sidecar_names_and_contention() -> TestResult {
    let dir = TestDir::new()?;
    for name in [
        "hub.sqlite3",
        "node.sqlite3-wal",
        "data.DB",
        "node.token",
        "config.toml",
        ".lock",
        "hub.lock/",
        "hub.lock/.",
        "hub.lock\0",
    ] {
        let path = dir.path().join(name);
        assert!(
            matches!(
                FileLock::acquire_exclusive(&path),
                Err(PlatformError::InvalidLockTarget { .. })
            ),
            "{name:?}"
        );
    }
    assert_eq!(fs::read_dir(dir.path())?.count(), 0);

    let path = dir.path().join("hub.lock");
    let lock = FileLock::acquire_exclusive(&path)?;
    assert_eq!(lock.path(), path);
    assert_eq!(mode(&path)?, 0o600);
    assert!(matches!(
        FileLock::acquire_exclusive(&path),
        Err(PlatformError::LockContended { .. })
    ));
    drop(FileLock::acquire_exclusive(&dir.path().join("node.lock"))?);
    drop(lock);
    assert!(path.is_file());
    drop(FileLock::acquire_exclusive(&path)?);
    Ok(())
}

#[test]
fn sidecar_rejects_aliases_non_regular_files_and_wide_permissions() -> TestResult {
    let dir = TestDir::new()?;
    let path = dir.path().join("hub.lock");
    drop(FileLock::acquire_exclusive(&path)?);
    let alias = dir.path().join("alias.lock");

    symlink(&path, &alias)?;
    assert!(matches!(
        FileLock::acquire_exclusive(&alias),
        Err(PlatformError::SymlinkNotAllowed { .. })
    ));
    fs::remove_file(&alias)?;
    fs::hard_link(&path, &alias)?;
    assert!(matches!(
        FileLock::acquire_exclusive(&path),
        Err(PlatformError::InvalidHardLinkCount { nlink: 2, .. })
    ));
    fs::remove_file(&alias)?;
    set_mode(&path, 0o644)?;
    assert!(matches!(
        FileLock::acquire_exclusive(&path),
        Err(PlatformError::InsecurePermissions { mode: 0o644, .. })
    ));
    fifo(&alias)?;
    assert!(matches!(
        FileLock::acquire_exclusive(&alias),
        Err(PlatformError::UnexpectedFileType { .. })
    ));
    Ok(())
}

#[test]
fn private_directories_check_the_raw_leaf_and_allow_an_ancestor_alias() -> TestResult {
    let dir = TestDir::new()?;
    let nested = dir.path().join("real/state/keys");
    assert_eq!(PrivateFs::ensure_private_dir(&nested)?, nested);
    assert_eq!(mode(&nested)?, 0o700);
    assert_eq!(mode(&dir.path().join("real/state"))?, 0o700);

    let alias = dir.path().join("alias");
    symlink(dir.path().join("real"), &alias)?;
    assert_eq!(
        PrivateFs::ensure_private_dir(&alias.join("state/keys/"))?,
        nested
    );
    for path in [alias.clone(), with_suffix(&alias, "///")] {
        assert!(matches!(
            PrivateFs::ensure_private_dir(&path),
            Err(PlatformError::SymlinkNotAllowed { .. })
        ));
    }
    assert!(matches!(
        PrivateFs::ensure_private_dir(&with_suffix(&alias, "/./")),
        Err(PlatformError::InvalidPath { .. })
    ));

    let dangling = dir.path().join("dangling");
    symlink(dir.path().join("absent"), &dangling)?;
    assert!(matches!(
        PrivateFs::ensure_private_dir(&dangling),
        Err(PlatformError::SymlinkNotAllowed { .. })
    ));

    let wide = dir.path().join("wide");
    fs::create_dir(&wide)?;
    set_mode(&wide, 0o755)?;
    assert!(matches!(
        PrivateFs::ensure_private_dir(&wide),
        Err(PlatformError::InsecurePermissions { mode: 0o755, .. })
    ));
    assert_eq!(mode(&wide)?, 0o755);

    // An existing entry inside a read-only 0500 parent must still report
    // AlreadyExists instead of PermissionDenied.
    struct RestoreMode(PathBuf);
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            let _ = set_mode(&self.0, 0o700);
        }
    }
    let readonly_parent = PrivateFs::create_exclusive_private_dir(&dir.path().join("ro-parent"))?;
    let existing_child = PrivateFs::create_exclusive_private_dir(&readonly_parent.join("child"))?;
    set_mode(&readonly_parent, 0o500)?;
    let _restore = RestoreMode(readonly_parent.clone());
    assert!(matches!(
        PrivateFs::create_exclusive_private_dir(&existing_child),
        Err(PlatformError::Io { source, .. })
            if source.kind() == std::io::ErrorKind::AlreadyExists
    ));
    if current_euid() != 0 {
        assert!(matches!(
            PrivateFs::create_exclusive_private_dir(&readonly_parent.join("missing")),
            Err(PlatformError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::PermissionDenied
        ));
    }
    Ok(())
}

#[test]
fn created_objects_have_exact_modes_under_restrictive_umask() -> TestResult {
    const BASE: &str = "EFFERIAN_TEST_UMASK_DIR";
    if let Some(base) = std::env::var_os(BASE) {
        let base = PathBuf::from(base);
        let parent = base.join("ancestor");
        let leaf = PrivateFs::ensure_private_dir(&parent.join("leaf"))?;
        assert_eq!(mode(&parent)?, 0o700);
        assert_eq!(mode(&leaf)?, 0o700);
        let exclusive = PrivateFs::create_exclusive_private_dir(&base.join("exclusive"))?;
        assert_eq!(mode(&exclusive)?, 0o700);
        assert!(matches!(
            PrivateFs::create_exclusive_private_dir(&base.join("exclusive")),
            Err(PlatformError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::AlreadyExists
        ));
        assert_eq!(mode(&exclusive)?, 0o700);
        let lock = FileLock::acquire_exclusive(&leaf.join("hub.lock"))?;
        assert_eq!(mode(lock.path())?, 0o600);
        let ephemeral = PrivateFs::create_ephemeral_dir(&leaf, "temporary")?;
        assert_eq!(mode(ephemeral.path())?, 0o700);

        // Concurrent ensure_private_dir_status + verify_private_dir under
        // umask 0777 must never expose an intermediate 0000 mode.
        let shared = base.join("concurrent-umask");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let target = shared.clone();
            let barrier = std::sync::Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                let (canonical, created) = PrivateFs::ensure_private_dir_status(&target)?;
                let verified = PrivateFs::verify_private_dir(&target)?;
                assert_eq!(canonical, verified);
                Ok::<Vec<efferian_platform::CreatedDir>, PlatformError>(created)
            }));
        }
        let mut created_count = 0usize;
        for handle in handles {
            let created = handle.join().map_err(|_| "thread panicked")??;
            if !created.is_empty() {
                assert_eq!(created.len(), 1);
                created_count += 1;
            }
        }
        assert_eq!(created_count, 1);
        assert_eq!(mode(&shared)?, 0o700);

        // Nested directory creation publishes atomically and reports exact
        // newly created `CreatedDir` entries in shallowest-to-leaf order.
        let nested_parent = base.join("nested-parent");
        let nested_leaf = nested_parent.join("leaf");
        let (leaf_canon, created_two) = PrivateFs::ensure_private_dir_status(&nested_leaf)?;
        let parent_canon = leaf_canon.parent().ok_or("missing parent")?.to_path_buf();
        let parent_meta = fs::symlink_metadata(&parent_canon)?;
        let leaf_meta = fs::symlink_metadata(&leaf_canon)?;
        assert_eq!(
            created_two,
            vec![
                efferian_platform::CreatedDir {
                    path: parent_canon,
                    inode: (parent_meta.dev(), parent_meta.ino()),
                },
                efferian_platform::CreatedDir {
                    path: leaf_canon.clone(),
                    inode: (leaf_meta.dev(), leaf_meta.ino()),
                },
            ]
        );
        let (_, created_zero) = PrivateFs::ensure_private_dir_status(&nested_leaf)?;
        assert!(created_zero.is_empty());
        let nested_sibling = nested_parent.join("sibling");
        let (sibling_canon, created_one) = PrivateFs::ensure_private_dir_status(&nested_sibling)?;
        let sibling_meta = fs::symlink_metadata(&sibling_canon)?;
        assert_eq!(
            created_one,
            vec![efferian_platform::CreatedDir {
                path: sibling_canon,
                inode: (sibling_meta.dev(), sibling_meta.ino()),
            }]
        );
        // Reject `..` in non-existent suffix components without creating dirs.
        let dotdot = base.join("dotdot-new/sub/../leaf");
        assert!(matches!(
            PrivateFs::ensure_private_dir_status(&dotdot),
            Err(PlatformError::InvalidPath { .. })
        ));
        assert!(!base.join("dotdot-new").exists());
        return Ok(());
    }
    let dir = TestDir::new()?;
    set_mode(dir.path(), 0o2700)?;
    let child = Command::new("/bin/sh")
        .args(["-c", "umask 0777; exec \"$@\"", "sh"])
        .arg(std::env::current_exe()?)
        .args([
            "--exact",
            "created_objects_have_exact_modes_under_restrictive_umask",
        ])
        .env(BASE, dir.path())
        .output()?;
    let stdout = String::from_utf8_lossy(&child.stdout);
    assert!(
        child.status.success() && stdout.contains("test result: ok. 1 passed;"),
        "umask test failed or skipped:\n{stdout}\n{}",
        String::from_utf8_lossy(&child.stderr)
    );
    Ok(())
}

#[test]
fn private_reads_enforce_permissions_links_type_and_size() -> TestResult {
    let dir = TestDir::new()?;
    let path = dir.path().join("secret");
    PrivateFs::write_private_file_atomic(dir.path(), "secret", b"bytes")?;

    for allowed in [0o400, 0o600] {
        set_mode(&path, allowed)?;
        assert_eq!(PrivateFs::read_private_file(&path, 5)?, b"bytes");
        assert_eq!(PrivateFs::verify_private_file(&path)?, 5);
        let writable = fs::OpenOptions::new().write(true).open(&path).is_ok();
        assert_eq!(
            PrivateFs::verify_private_file_writable(&path).is_ok(),
            writable
        );
        let mut header = [0u8; 3];
        assert_eq!(PrivateFs::read_private_file_header(&path, &mut header)?, 5);
        assert_eq!(&header, b"byt");
        let mut too_long = [0u8; 6];
        assert!(matches!(
            PrivateFs::read_private_file_header(&path, &mut too_long),
            Err(PlatformError::Io { source, .. }) if source.kind() == std::io::ErrorKind::UnexpectedEof
        ));
        assert!(matches!(
            PrivateFs::read_private_file(&path, 4),
            Err(PlatformError::FileTooLarge { max_bytes: 4, .. })
        ));
    }
    for rejected in [0o604, 0o640, 0o644, 0o700, 0o1600] {
        set_mode(&path, rejected)?;
        assert!(
            matches!(PrivateFs::read_private_file(&path, 5), Err(PlatformError::InsecurePermissions { mode, .. }) if mode == rejected)
        );
        assert!(
            matches!(PrivateFs::verify_private_file(&path), Err(PlatformError::InsecurePermissions { mode, .. }) if mode == rejected)
        );
        assert!(
            matches!(PrivateFs::verify_private_file_writable(&path), Err(PlatformError::InsecurePermissions { mode, .. }) if mode == rejected)
        );
        let mut header = [0u8; 3];
        assert!(
            matches!(PrivateFs::read_private_file_header(&path, &mut header), Err(PlatformError::InsecurePermissions { mode, .. }) if mode == rejected)
        );
    }
    set_mode(&path, 0o600)?;

    let special = dir.path().join("special");
    symlink(&path, &special)?;
    assert!(matches!(
        PrivateFs::read_private_file(&special, 5),
        Err(PlatformError::SymlinkNotAllowed { .. })
    ));
    assert!(matches!(
        PrivateFs::verify_private_file(&special),
        Err(PlatformError::SymlinkNotAllowed { .. })
    ));
    assert!(matches!(
        PrivateFs::verify_private_file_writable(&special),
        Err(PlatformError::SymlinkNotAllowed { .. })
    ));
    let mut header = [0u8; 3];
    assert!(matches!(
        PrivateFs::read_private_file_header(&special, &mut header),
        Err(PlatformError::SymlinkNotAllowed { .. })
    ));
    fs::remove_file(&special)?;
    fs::hard_link(&path, &special)?;
    assert!(matches!(
        PrivateFs::read_private_file(&path, 5),
        Err(PlatformError::InvalidHardLinkCount { nlink: 2, .. })
    ));
    assert!(matches!(
        PrivateFs::verify_private_file(&path),
        Err(PlatformError::InvalidHardLinkCount { nlink: 2, .. })
    ));
    assert!(matches!(
        PrivateFs::verify_private_file_writable(&path),
        Err(PlatformError::InvalidHardLinkCount { nlink: 2, .. })
    ));
    assert!(matches!(
        PrivateFs::read_private_file_header(&path, &mut header),
        Err(PlatformError::InvalidHardLinkCount { nlink: 2, .. })
    ));
    fs::remove_file(&special)?;
    fifo(&special)?;
    assert!(matches!(
        PrivateFs::read_private_file(&special, 5),
        Err(PlatformError::UnexpectedFileType { .. })
    ));
    assert!(matches!(
        PrivateFs::verify_private_file(&special),
        Err(PlatformError::UnexpectedFileType { .. })
    ));
    assert!(matches!(
        PrivateFs::read_private_file(&with_suffix(&path, "/"), 5),
        Err(PlatformError::InvalidPath { .. })
    ));
    Ok(())
}

#[test]
fn private_reads_reject_foreign_owners_at_the_os_boundary() -> TestResult {
    let dir = TestDir::new()?;
    let owned = dir.path().join("foreign");
    let system = Path::new("/etc/passwd");
    let foreign = if current_euid() == 0 {
        PrivateFs::write_private_file_atomic(dir.path(), "foreign", b"bytes")?;
        chown(&owned, Some(65534), None)?;
        &owned
    } else {
        system
    };
    let actual = fs::metadata(foreign)?.uid();
    assert_ne!(actual, current_euid());
    assert!(matches!(
        PrivateFs::read_private_file(foreign, u64::MAX),
        Err(PlatformError::WrongOwner { expected_uid, actual_uid, .. })
            if expected_uid == current_euid() && actual_uid == actual
    ));
    Ok(())
}

#[test]
fn atomic_replacement_keeps_the_old_open_inode_and_rejects_invalid_targets() -> TestResult {
    use std::io::Read as _;

    let dir = TestDir::new()?;
    PrivateFs::write_private_file_atomic(dir.path(), "config", b"old")?;
    let target = dir.path().join("config");
    let mut old = File::open(&target)?;
    PrivateFs::write_private_file_atomic(dir.path(), "config", b"new")?;
    assert_eq!(PrivateFs::read_private_file(&target, 3)?, b"new");
    let mut old_bytes = Vec::new();
    old.read_to_end(&mut old_bytes)?;
    assert_eq!(old_bytes, b"old");
    assert_eq!(mode(&target)?, 0o600);

    for name in ["", ".", "..", "sub/name", "invalid\0name", "config/"] {
        assert!(matches!(
            PrivateFs::write_private_file_atomic(dir.path(), name, b"invalid"),
            Err(PlatformError::InvalidPath { .. })
        ));
    }
    symlink(&target, dir.path().join("symlink"))?;
    fs::create_dir(dir.path().join("directory"))?;
    assert!(matches!(
        PrivateFs::write_private_file_atomic(dir.path(), "symlink", b"invalid"),
        Err(PlatformError::SymlinkNotAllowed { .. })
    ));
    assert!(matches!(
        PrivateFs::write_private_file_atomic(dir.path(), "directory", b"invalid"),
        Err(PlatformError::UnexpectedFileType { .. })
    ));
    set_mode(dir.path(), 0o755)?;
    assert!(matches!(
        PrivateFs::write_private_file_atomic(dir.path(), "config", b"invalid"),
        Err(PlatformError::InsecurePermissions { .. })
    ));
    assert_eq!(fs::read(&target)?, b"new");
    assert_eq!(fs::read_dir(dir.path())?.count(), 3);
    Ok(())
}

#[test]
fn ephemeral_resources_clean_up_on_drop_and_on_explicit_removal() -> TestResult {
    let dir = TestDir::new()?;
    for prefix in ["", "with space", "with/slash", "ё"] {
        assert!(matches!(
            PrivateFs::create_ephemeral_secret_file(dir.path(), prefix, b"bytes"),
            Err(PlatformError::InvalidPath { .. })
        ));
    }
    let one = PrivateFs::create_ephemeral_secret_file(dir.path(), "ssh_key-1", b"bytes")?;
    let two = PrivateFs::create_ephemeral_secret_file(dir.path(), "ssh_key-1", b"bytes")?;
    assert_ne!(one.path(), two.path());
    assert_eq!(mode(one.path())?, 0o600);
    assert_eq!(PrivateFs::read_private_file(one.path(), 5)?, b"bytes");
    let one_path = one.path().to_path_buf();
    let two_path = two.path().to_path_buf();
    one.close()?;
    drop(two);
    assert!(!one_path.exists());
    assert!(!two_path.exists());

    let eph = PrivateFs::create_ephemeral_dir(dir.path(), "execution")?;
    let path = eph.path().to_path_buf();
    assert_eq!(mode(&path)?, 0o700);
    assert!(PrivateFs::create_ephemeral_dir(dir.path(), "execution").is_err());
    let nested = PrivateFs::ensure_private_dir(&path.join("nested"))?;
    fs::write(nested.join("script"), b"script")?;
    set_mode(&nested, 0o000)?;
    drop(eph);
    assert!(!path.exists());

    PrivateFs::create_ephemeral_dir(dir.path(), "execution")?.remove()?;
    assert!(!path.exists());
    Ok(())
}

#[test]
fn wiping_preserves_the_private_root_and_does_not_follow_symlinks() -> TestResult {
    let outer = TestDir::new()?;
    let outside = PrivateFs::ensure_private_dir(&outer.path().join("outside"))?;
    fs::write(outside.join("keep"), b"keep")?;

    let root = PrivateFs::ensure_private_dir(&outer.path().join("root"))?;
    let nested = PrivateFs::ensure_private_dir(&root.join("nested/readonly"))?;
    fs::write(nested.join("remove"), b"remove")?;
    symlink(&outside, nested.join("link"))?;
    let unreadable = nested.join("private");
    fs::create_dir(&unreadable)?;
    fs::write(unreadable.join("remove"), b"remove")?;
    set_mode(&unreadable, 0o000)?;
    set_mode(&nested, 0o500)?;
    symlink(&outside, root.join("link"))?;
    fs::write(root.join("file"), b"remove")?;

    PrivateFs::wipe_private_dir_contents(&root)?;
    assert_eq!(mode(&root)?, 0o700);
    assert_eq!(fs::read_dir(&root)?.count(), 0);
    assert_eq!(fs::read(outside.join("keep"))?, b"keep");
    Ok(())
}

#[test]
fn validates_component_boundaries_and_both_directions_of_forbidden_overlap() -> TestResult {
    let outer = TestDir::new()?;
    let root = PrivateFs::ensure_private_dir(&outer.path().join("allowed"))?;
    let state = PrivateFs::ensure_private_dir(&root.join("state"))?;
    let child = PrivateFs::ensure_private_dir(&state.join("child"))?;
    let sibling = PrivateFs::ensure_private_dir(&root.join("state-work"))?;
    let outside = PrivateFs::ensure_private_dir(&outer.path().join("allowed-other"))?;
    let alias = outer.path().join("alias");
    symlink(&root, &alias)?;
    let allowed = [alias.clone()];
    let forbidden = [alias.join("state")];
    for path in [&root, &state, &child] {
        assert!(matches!(
            PrivateFs::validate_path_within_roots(path, &allowed, &forbidden, true),
            Err(PlatformError::ForbiddenRoot { .. })
        ));
    }
    assert_eq!(
        PrivateFs::validate_path_within_roots(
            &alias.join("state-work/"),
            &allowed,
            &forbidden,
            true
        )?,
        sibling
    );
    assert!(matches!(
        PrivateFs::validate_path_within_roots(&outside, &allowed, &forbidden, true),
        Err(PlatformError::OutsideAllowedRoots { .. })
    ));
    assert!(matches!(
        PrivateFs::validate_path_within_roots(
            &sibling,
            &allowed,
            &[alias.join("state-work/future/deeper")],
            true
        ),
        Err(PlatformError::ForbiddenRoot { .. })
    ));
    assert!(matches!(
        PrivateFs::validate_path_within_roots(&alias, &allowed, &[], true),
        Err(PlatformError::SymlinkNotAllowed { .. })
    ));
    assert!(matches!(
        PrivateFs::validate_path_within_roots(&with_suffix(&sibling, "/./"), &allowed, &[], true),
        Err(PlatformError::InvalidPath { .. })
    ));
    assert!(matches!(
        PrivateFs::validate_path_within_roots(&state.join("../state-work"), &allowed, &[], true),
        Err(PlatformError::InvalidPath { .. })
    ));
    assert!(matches!(
        PrivateFs::validate_path_within_roots(Path::new("relative"), &allowed, &[], true),
        Err(PlatformError::InvalidPath { .. })
    ));
    let invalid = root.join(OsStr::from_bytes(b"invalid\0path"));
    assert!(matches!(
        PrivateFs::validate_path_within_roots(&invalid, &allowed, &[], true),
        Err(PlatformError::InvalidPath { .. })
    ));

    let broken = root.join("broken");
    symlink(root.join("absent"), &broken)?;
    for unusable in [
        broken.clone(),
        broken.join("future"),
        PathBuf::from("relative"),
    ] {
        assert!(
            PrivateFs::validate_path_within_roots(&sibling, &allowed, &[unusable], true).is_err()
        );
    }
    Ok(())
}

#[test]
fn path_validation_checks_directory_search_permission() -> TestResult {
    let dir = TestDir::new()?;
    let root = dir.path().to_path_buf();
    let allowed = std::slice::from_ref(&root);
    let cwd = PrivateFs::ensure_private_dir(&root.join("work"))?;
    let file = cwd.join("known_hosts");
    fs::write(&file, b"entry")?;
    set_mode(&file, 0o400)?;

    set_mode(&cwd, 0o100)?;
    let searchable = PrivateFs::validate_path_within_roots(&cwd, allowed, &[], true);
    let readable_file = PrivateFs::validate_path_within_roots(&file, allowed, &[], false);

    set_mode(&cwd, 0o400)?;
    let list_only = PrivateFs::validate_path_within_roots(&cwd, allowed, &[], true);
    // A privileged service may bypass the mode bits. Compare against the kernel.
    let can_enter = Command::new("/bin/sh")
        .args(["-c", "exit 0"])
        .current_dir(&cwd)
        .status()
        .is_ok_and(|status| status.success());
    set_mode(&cwd, 0o700)?;

    assert_eq!(searchable?, cwd);
    assert_eq!(readable_file?, file);
    assert_eq!(list_only.is_ok(), can_enter);
    Ok(())
}

#[test]
fn validates_regular_files_and_their_parent_permissions() -> TestResult {
    let dir = TestDir::new()?;
    let parent = PrivateFs::ensure_private_dir(&dir.path().join("ssh"))?;
    let path = parent.join("known_hosts");
    fs::write(&path, b"known hosts")?;
    let roots = [dir.path().to_path_buf()];
    set_mode(&path, 0o644)?;
    set_mode(&parent, 0o755)?;
    assert_eq!(
        PrivateFs::validate_path_within_roots(&path, &roots, &[], false)?,
        path
    );
    assert!(matches!(
        PrivateFs::validate_path_within_roots(&path, &roots, std::slice::from_ref(&parent), false),
        Err(PlatformError::ForbiddenRoot { .. })
    ));

    set_mode(&path, 0o664)?;
    assert!(matches!(
        PrivateFs::validate_path_within_roots(&path, &roots, &[], false),
        Err(PlatformError::InsecurePermissions { mode: 0o664, .. })
    ));
    set_mode(&path, 0o644)?;
    set_mode(&parent, 0o775)?;
    assert!(matches!(
        PrivateFs::validate_path_within_roots(&path, &roots, &[], false),
        Err(PlatformError::InsecurePermissions { mode: 0o775, .. })
    ));
    assert!(matches!(
        PrivateFs::validate_path_within_roots(&parent, &roots, &[], false),
        Err(PlatformError::UnexpectedFileType { .. })
    ));
    assert!(matches!(
        PrivateFs::validate_path_within_roots(&path, &roots, &[], true),
        Err(PlatformError::UnexpectedFileType { .. })
    ));
    let named_pipe = parent.join("fifo");
    fifo(&named_pipe)?;
    assert!(matches!(
        PrivateFs::validate_path_within_roots(&named_pipe, &roots, &[], false),
        Err(PlatformError::UnexpectedFileType { .. })
    ));
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
fn macos_firmlink_spellings_share_the_root_policy() -> TestResult {
    let dir = TestDir::new()?;
    let logical = dir.path();
    let data = Path::new("/System/Volumes/Data");
    if logical.starts_with(data) {
        return Ok(());
    }
    let physical = data.join(logical.strip_prefix("/")?);
    let logical_metadata = fs::metadata(logical)?;
    if !fs::metadata(&physical).is_ok_and(|metadata| {
        metadata.ino() == logical_metadata.ino() && metadata.dev() == logical_metadata.dev()
    }) {
        // A test directory on a separate volume has no startup Data alias.
        return Ok(());
    }

    let target = PrivateFs::ensure_private_dir(&logical.join("work"))?;
    let physical_target = physical.join("work");
    assert_eq!(
        PrivateFs::validate_path_within_roots(&target, std::slice::from_ref(&physical), &[], true)?,
        target
    );
    assert_eq!(
        PrivateFs::validate_path_within_roots(
            &physical_target,
            &[logical.to_path_buf()],
            &[],
            true
        )?,
        physical_target
    );
    for forbidden in [
        data.to_path_buf(),
        physical_target.clone(),
        physical_target.join("future/state"),
    ] {
        assert!(matches!(
            PrivateFs::validate_path_within_roots(
                &target,
                &[logical.to_path_buf()],
                &[forbidden],
                true
            ),
            Err(PlatformError::ForbiddenRoot { .. })
        ));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
fn macos_system_parent_sees_a_physically_spelled_firmlink() -> TestResult {
    let system = Path::new("/usr");
    let logical = system.join("local");
    let physical = PathBuf::from("/System/Volumes/Data/usr/local");
    let Ok(logical_metadata) = fs::metadata(&logical) else {
        return Ok(());
    };
    if !fs::metadata(&physical).is_ok_and(|metadata| {
        metadata.ino() == logical_metadata.ino() && metadata.dev() == logical_metadata.dev()
    }) {
        return Ok(());
    }

    let allowed = [system.to_path_buf()];
    assert_eq!(
        PrivateFs::validate_path_within_roots(&physical, &allowed, &[], true)?,
        fs::canonicalize(&physical)?
    );
    for forbidden in [
        physical.clone(),
        physical.join("efferian-test-future/state"),
    ] {
        assert!(matches!(
            PrivateFs::validate_path_within_roots(system, &allowed, &[forbidden], true),
            Err(PlatformError::ForbiddenRoot { .. })
        ));
    }
    Ok(())
}

#[test]
fn monotonic_clock_arithmetic_and_safe_path() -> TestResult {
    let start = MonotonicClock::now()?;
    assert!(MonotonicClock::now()? >= start);
    let delta = Duration::from_millis(5);
    std::thread::sleep(delta);
    let later = MonotonicClock::now()?;
    assert!(
        later
            .checked_duration_since(start)
            .is_some_and(|elapsed| elapsed >= delta)
    );
    assert_eq!(start.checked_duration_since(later), None);
    assert_eq!(start.saturating_duration_since(later), Duration::ZERO);
    let moved = start.checked_add(delta).ok_or("instant overflow")?;
    assert_eq!(moved.as_nanos() - start.as_nanos(), 5_000_000);
    assert_eq!(moved.as_millis() - start.as_millis(), 5);
    assert_eq!(moved.checked_sub(delta), Some(start));
    assert_eq!(start.checked_add(Duration::MAX), None);
    assert_eq!(start.checked_sub(Duration::MAX), None);
    assert!(start.elapsed()? >= delta);
    assert_eq!(safe_path(), DEFAULT_SAFE_PATH);
    if cfg!(target_os = "macos") {
        assert_eq!(
            safe_path(),
            "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
        );
    } else {
        assert_eq!(safe_path(), "/usr/local/bin:/usr/bin:/bin");
    }
    Ok(())
}

#[test]
fn is_executable_file_checks_regular_file_mode_and_access() -> TestResult {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;

    let dir = TestDir::new()?;
    let exe = std::env::current_exe()?.canonicalize()?;
    assert!(PrivateFs::is_executable_file(&exe));

    let link = dir.path().join("exe-link");
    symlink(&exe, &link)?;
    assert!(!PrivateFs::is_executable_file(&link));

    let subdir = dir.path().join("exec-dir");
    fs::create_dir(&subdir)?;
    set_mode(&subdir, 0o755)?;
    assert!(!PrivateFs::is_executable_file(&subdir));

    let non_exec = dir.path().join("plain");
    fs::write(&non_exec, b"#!/bin/sh\n")?;
    set_mode(&non_exec, 0o644)?;
    assert!(!PrivateFs::is_executable_file(&non_exec));

    if efferian_platform::current_euid() != 0 {
        set_mode(&non_exec, 0o655)?;
        assert!(!PrivateFs::is_executable_file(&non_exec));
    }

    assert!(!PrivateFs::is_executable_file(&dir.path().join("missing")));
    let nul_path = Path::new(OsStr::from_bytes(b"/tmp/has\0nul"));
    assert!(!PrivateFs::is_executable_file(nul_path));
    Ok(())
}
