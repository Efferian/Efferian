use std::fs::{self, File, Metadata, OpenOptions, TryLockError};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::fs::{
    FILE_FLAGS, PRIVATE_DIR_MODE, PRIVATE_FILE_MODE, check_mode, check_owner, check_single_link,
    check_type, checked_path, entry_metadata, open_directory, open_file_error, same_inode,
};
use crate::{PlatformError, current_euid};

/// An exclusive lock on a persistent sidecar file.
#[derive(Debug)]
#[must_use = "retain the lock for the lifetime of the instance"]
pub struct FileLock {
    file: File,
    path: PathBuf,
    owner_pid: u32,
}

impl FileLock {
    pub fn acquire_exclusive(lock_path: &Path) -> Result<Self, PlatformError> {
        Self::acquire_with_verification(lock_path, true, false, verified_lock_path)
    }

    /// Return the `(dev, ino)` identity of the locked file descriptor.
    pub fn inode(&self) -> Result<(u64, u64), PlatformError> {
        let metadata = self
            .file
            .metadata()
            .map_err(|error| PlatformError::io("inspect_lock", &self.path, error))?;
        Ok((metadata.dev(), metadata.ino()))
    }

    /// Probe or acquire a persistent sidecar without creating a missing entry.
    pub fn acquire_existing(lock_path: &Path) -> Result<Self, PlatformError> {
        Self::acquire_with_verification(lock_path, false, false, verified_lock_path)
    }

    /// Acquire an existing sidecar with a short bounded wait for transient
    /// probes or a late child releasing the lock immediately on startup.
    pub fn acquire_existing_within(
        lock_path: &Path,
        wait: std::time::Duration,
    ) -> Result<Self, PlatformError> {
        let start = std::time::Instant::now();
        loop {
            match Self::acquire_existing(lock_path) {
                Ok(lock) => return Ok(lock),
                Err(PlatformError::LockContended { .. }) if start.elapsed() < wait => {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Acquire an existing sidecar while waiting out transient shared probes
    /// (`LOCK_SH`), but returning `LockContended` immediately when an exclusive
    /// owner (`LOCK_EX`) already holds the lock.
    pub fn acquire_existing_if_unowned(
        lock_path: &Path,
        wait: std::time::Duration,
    ) -> Result<Self, PlatformError> {
        let start = std::time::Instant::now();
        loop {
            match Self::acquire_existing(lock_path) {
                Ok(lock) => return Ok(lock),
                Err(error @ PlatformError::LockContended { .. }) if start.elapsed() < wait => {
                    match Self::probe_shared_existing(lock_path) {
                        Ok(shared) => {
                            drop(shared);
                            std::thread::sleep(std::time::Duration::from_millis(2));
                        }
                        Err(PlatformError::LockContended { .. }) => return Err(error),
                        Err(other) => return Err(other),
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Non-blocking shared probe of an existing sidecar for read-only
    /// observers. Concurrent readers do not contend with each other while an
    /// exclusive owner still reports `LockContended`.
    pub fn probe_shared_existing(lock_path: &Path) -> Result<Self, PlatformError> {
        Self::acquire_with_verification(lock_path, false, true, verified_lock_path)
    }

    /// Probe an existing private single-link `.lock` sidecar in a single
    /// descriptor open, returning its `(dev, ino)` and either `None` when an
    /// exclusive lock (`LOCK_EX`) is currently held or `Some(FileLock)` holding
    /// a shared lock (`LOCK_SH`) so callers can perform unlocked follow-up
    /// checks without racing a starting service.
    pub(crate) fn probe_lock_inode(
        lock_path: &Path,
    ) -> Result<((u64, u64), Option<Self>), PlatformError> {
        let (path, file, opened) = open_lock_file(lock_path, false)?;
        let inode = (opened.dev(), opened.ino());
        let mut guard = match file.try_lock_shared() {
            Err(TryLockError::WouldBlock) => None,
            Ok(()) => Some(Self {
                file,
                path: path.to_path_buf(),
                owner_pid: std::process::id(),
            }),
            Err(TryLockError::Error(error)) => {
                return Err(PlatformError::io("lock_shared", path, error));
            }
        };
        let verified = verified_lock_path(path, &opened)?;
        if let Some(lock) = &mut guard {
            lock.path = verified;
        }
        Ok((inode, guard))
    }

    /// Probe an existing private single-link `.lock` sidecar in a single
    /// descriptor open. Returns `Ok(Some((dev, ino)))` when an exclusive lock
    /// (`LOCK_EX`) is held on that exact inode, or `Ok(None)` when unlocked.
    pub fn probe_exclusive_inode(lock_path: &Path) -> Result<Option<(u64, u64)>, PlatformError> {
        let (inode, shared) = Self::probe_lock_inode(lock_path)?;
        Ok(shared.is_none().then_some(inode))
    }

    /// Verify in a single descriptor open that `lock_path` still points to the
    /// private single-link sidecar `expected_inode` and is exclusively locked.
    pub fn verify_exclusive_inode(
        lock_path: &Path,
        expected_inode: (u64, u64),
    ) -> Result<(), PlatformError> {
        if Self::probe_exclusive_inode(lock_path)? != Some(expected_inode) {
            return Err(PlatformError::LockFileChanged {
                path: lock_path.to_path_buf(),
            });
        }
        Ok(())
    }

    /// Acquire an exclusive lock on an existing private 0700 directory without
    /// creating any files inside it. Re-verifies after locking that the path
    /// still resolves to the same directory inode.
    pub fn acquire_private_dir_within(
        dir_path: &Path,
        wait: std::time::Duration,
    ) -> Result<Self, PlatformError> {
        let path = checked_path(dir_path, true)?;
        let file = open_directory(path)?;
        let opened = file
            .metadata()
            .map_err(|error| PlatformError::io("inspect_dir_lock", path, error))?;
        check_owner(path, &opened, current_euid())?;
        check_mode(
            path,
            &opened,
            |mode| mode == PRIVATE_DIR_MODE,
            "expected mode 0700",
        )?;

        let start = std::time::Instant::now();
        loop {
            match file.try_lock() {
                Ok(()) => break,
                Err(TryLockError::WouldBlock) if start.elapsed() < wait => {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                Err(TryLockError::WouldBlock) => {
                    return Err(PlatformError::LockContended {
                        path: path.to_path_buf(),
                    });
                }
                Err(TryLockError::Error(error)) => {
                    return Err(PlatformError::io("lock_dir_exclusive", path, error));
                }
            }
        }

        let mut lock = Self {
            file,
            path: path.to_path_buf(),
            owner_pid: std::process::id(),
        };
        let current = fs::symlink_metadata(path).map_err(|error| lock_entry_error(path, error))?;
        if !current.is_dir() || !same_inode(&opened, &current) {
            return Err(PlatformError::LockFileChanged {
                path: path.to_path_buf(),
            });
        }
        let canonical = fs::canonicalize(path).map_err(|error| lock_entry_error(path, error))?;
        let canonical_meta = fs::symlink_metadata(&canonical)
            .map_err(|error| lock_entry_error(&canonical, error))?;
        if !canonical_meta.is_dir() || !same_inode(&opened, &canonical_meta) {
            return Err(PlatformError::LockFileChanged {
                path: path.to_path_buf(),
            });
        }
        lock.path = canonical;
        Ok(lock)
    }

    fn acquire_with_verification(
        lock_path: &Path,
        create: bool,
        shared: bool,
        verify: impl FnOnce(&Path, &Metadata) -> Result<PathBuf, PlatformError>,
    ) -> Result<Self, PlatformError> {
        let (path, file, opened) = open_lock_file(lock_path, create)?;

        let lock_result = if shared {
            file.try_lock_shared()
        } else {
            file.try_lock()
        };
        match lock_result {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(PlatformError::LockContended {
                    path: path.to_path_buf(),
                });
            }
            Err(TryLockError::Error(error)) => {
                return Err(PlatformError::io(
                    if shared {
                        "lock_shared"
                    } else {
                        "lock_exclusive"
                    },
                    path,
                    error,
                ));
            }
        }

        let mut lock = Self {
            file,
            path: path.to_path_buf(),
            owner_pid: std::process::id(),
        };
        lock.path = verify(path, &opened)?;
        Ok(lock)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn open_lock_file(
    lock_path: &Path,
    create: bool,
) -> Result<(&Path, File, Metadata), PlatformError> {
    let invalid = || PlatformError::InvalidLockTarget {
        path: lock_path.to_path_buf(),
        reason: "expected a sidecar filename with a nonempty stem and .lock suffix",
    };
    let path = checked_path(lock_path, false).map_err(|_| invalid())?;
    if !path.file_name().is_some_and(|name| {
        name.as_bytes()
            .strip_suffix(b".lock")
            .is_some_and(|stem| !stem.is_empty())
    }) {
        return Err(invalid());
    }

    if let Some(metadata) = entry_metadata(path)? {
        check_type(path, &metadata, false)?;
    }
    let mut options = OpenOptions::new();
    options
        .read(true)
        // Probing an existing local sidecar only requires flock. This
        // works on a read-only mount and never writes to the file.
        .write(create)
        .mode(PRIVATE_FILE_MODE)
        .custom_flags(FILE_FLAGS);
    let file = match options.create_new(create).open(path) {
        Ok(file) if create => {
            file.set_permissions(fs::Permissions::from_mode(PRIVATE_FILE_MODE))
                .map_err(|error| PlatformError::io("set_lock_permissions", path, error))?;
            file
        }
        Ok(file) => file,
        Err(error) if create && error.kind() == io::ErrorKind::AlreadyExists => options
            .create_new(false)
            .open(path)
            .map_err(|error| open_file_error(path, "open_lock", error))?,
        Err(error) => return Err(open_file_error(path, "open_lock", error)),
    };
    let opened = file
        .metadata()
        .map_err(|error| PlatformError::io("inspect_lock", path, error))?;
    check_type(path, &opened, false)?;
    check_owner(path, &opened, current_euid())?;
    check_single_link(path, &opened)?;
    check_mode(
        path,
        &opened,
        |mode| mode == PRIVATE_FILE_MODE,
        "expected mode 0600",
    )?;
    Ok((path, file, opened))
}

fn verified_lock_path(path: &Path, opened: &Metadata) -> Result<PathBuf, PlatformError> {
    verify_lock_entry(path, opened)?;
    let canonical = fs::canonicalize(path).map_err(|error| lock_entry_error(path, error))?;
    verify_lock_entry(&canonical, opened)?;
    Ok(canonical)
}

fn lock_entry_error(path: &Path, error: io::Error) -> PlatformError {
    if error.kind() == io::ErrorKind::NotFound {
        return PlatformError::LockFileChanged {
            path: path.to_path_buf(),
        };
    }
    PlatformError::io("verify_lock_path", path, error)
}

fn verify_lock_entry(path: &Path, opened: &Metadata) -> Result<(), PlatformError> {
    let current = fs::symlink_metadata(path).map_err(|error| lock_entry_error(path, error))?;
    if !current.is_file() || !same_inode(opened, &current) || current.nlink() != 1 {
        return Err(PlatformError::LockFileChanged {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

impl Drop for FileLock {
    fn drop(&mut self) {
        // An inherited descriptor shares the same kernel lock with the owner.
        // Closing it is safe. Unlocking it explicitly from a forked child is not.
        if std::process::id() == self.owner_pid {
            let _ = self.file.unlock();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestDir;

    #[test]
    fn post_lock_validation_rejects_replaced_entry_and_new_hard_link()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TestDir::new()?;
        let path = dir.path().join("hub.lock");
        drop(FileLock::acquire_exclusive(&path)?);
        let contender = OpenOptions::new().read(true).write(true).open(&path)?;
        let renamed = dir.path().join("renamed");
        let alias = dir.path().join("alias");
        for replace in [false, true] {
            let result =
                FileLock::acquire_with_verification(&path, false, false, |path, opened| {
                    assert!(matches!(
                        contender.try_lock(),
                        Err(TryLockError::WouldBlock)
                    ));
                    if replace {
                        fs::rename(path, &renamed).and_then(|()| fs::write(path, b"replacement"))
                    } else {
                        fs::hard_link(path, &alias)
                    }
                    .map_err(|error| PlatformError::io("change_test_entry", path, error))?;
                    verified_lock_path(path, opened)
                });
            assert!(matches!(result, Err(PlatformError::LockFileChanged { .. })));
            if !replace {
                fs::remove_file(&alias)?;
            }
        }
        contender.try_lock()?;
        Ok(())
    }

    #[test]
    fn dropping_inherited_descriptor_does_not_unlock_owner()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TestDir::new()?;
        let path = dir.path().join("hub.lock");
        let owner = FileLock::acquire_exclusive(&path)?;
        // A dup shares the open file description as a forked descriptor would.
        drop(FileLock {
            file: owner.file.try_clone()?,
            path: path.clone(),
            owner_pid: 0,
        });
        assert!(matches!(
            FileLock::acquire_exclusive(&path),
            Err(PlatformError::LockContended { .. })
        ));
        drop(owner);
        assert!(path.is_file());
        drop(FileLock::acquire_exclusive(&path)?);
        Ok(())
    }

    #[test]
    fn private_dir_lock_serializes_without_creating_files() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = TestDir::new()?;
        let private = crate::PrivateFs::create_exclusive_private_dir(&dir.path().join("cfg"))?;
        let lock = FileLock::acquire_private_dir_within(&private, std::time::Duration::ZERO)?;
        assert!(matches!(
            FileLock::acquire_private_dir_within(&private, std::time::Duration::ZERO),
            Err(PlatformError::LockContended { .. })
        ));
        drop(lock);
        assert!(fs::read_dir(&private)?.next().is_none());
        let reacquired = FileLock::acquire_private_dir_within(&private, std::time::Duration::ZERO)?;
        drop(reacquired);

        let file = dir.path().join("not-a-dir");
        fs::write(&file, b"x")?;
        assert!(matches!(
            FileLock::acquire_private_dir_within(&file, std::time::Duration::ZERO),
            Err(PlatformError::UnexpectedFileType { .. })
        ));
        let link = dir.path().join("dir-link");
        std::os::unix::fs::symlink(&private, &link)?;
        assert!(matches!(
            FileLock::acquire_private_dir_within(&link, std::time::Duration::ZERO),
            Err(PlatformError::SymlinkNotAllowed { .. })
        ));
        Ok(())
    }

    #[test]
    fn verify_exclusive_inode_requires_matching_locked_single_link_inode()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TestDir::new()?;
        let path = dir.path().join("hub.lock");
        let owner = FileLock::acquire_exclusive(&path)?;
        let inode = owner.inode()?;

        FileLock::verify_exclusive_inode(&path, inode)?;
        assert_eq!(FileLock::probe_exclusive_inode(&path)?, Some(inode));
        assert!(matches!(
            FileLock::verify_exclusive_inode(&path, (inode.0, inode.1.wrapping_add(1))),
            Err(PlatformError::LockFileChanged { .. })
        ));

        let alias = dir.path().join("hub.lock.alias");
        fs::hard_link(&path, &alias)?;
        assert!(matches!(
            FileLock::verify_exclusive_inode(&path, inode),
            Err(PlatformError::InvalidHardLinkCount { .. })
        ));
        fs::remove_file(&alias)?;
        FileLock::verify_exclusive_inode(&path, inode)?;

        // Replace with a distinct locked inode while the original fd stays held.
        fs::remove_file(&path)?;
        let foreign = FileLock::acquire_exclusive(&path)?;
        assert!(matches!(
            FileLock::verify_exclusive_inode(&path, inode),
            Err(PlatformError::LockFileChanged { .. })
        ));
        let foreign_inode = foreign.inode()?;
        assert_eq!(FileLock::probe_exclusive_inode(&path)?, Some(foreign_inode));
        drop(foreign);
        // Unlocked inode is rejected even when its (dev, ino) matches.
        assert_eq!(FileLock::probe_exclusive_inode(&path)?, None);
        assert!(matches!(
            FileLock::verify_exclusive_inode(&path, foreign_inode),
            Err(PlatformError::LockFileChanged { .. })
        ));
        drop(owner);
        Ok(())
    }
}
