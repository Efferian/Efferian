//! Private filesystem boundary for the local coordinator and both services.
//! Only the applications interpret records and decide which transitions are legal.
use crate::fs::{
    check_mode, check_owner, check_single_link, entry_metadata, open_private,
    read_opened_private_file, restore_owned_socket_mode, retry_unlinked,
};
use crate::{FileLock, PlatformError, PrivateFs, current_euid};
use socket2::{Domain, SockAddr, Socket, Type};
use std::{
    fs::{self, Permissions},
    io,
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::{SocketAddr, UnixListener},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

const MAX_STATE_BYTES: u64 = 64 * 1024;
const RECORD: &str = "local.json";

#[derive(Clone, Debug)]
pub struct LocalDir(PathBuf);

#[derive(Debug)]
pub enum ServiceLockState {
    /// The exact expected sidecar inode is still exclusively locked (`LOCK_EX`).
    Locked,
    /// The exact expected sidecar inode is still present, valid, and cleanly
    /// unlocked. Retains a shared lock (`LOCK_SH`) on the sidecar so callers
    /// can check staging sockets without racing a starting service acquiring
    /// `LOCK_EX`.
    Unlocked(FileLock),
}

#[must_use]
pub struct StateLock<'a> {
    dir: &'a LocalDir,
    _lock: FileLock,
}

fn configure_sigchld(how: libc::c_int, reset_action: bool) -> io::Result<()> {
    // SAFETY: `sigemptyset`, `sigaddset`, `pthread_sigmask`, and `sigaction`
    // operate solely on stack-allocated POSIX structs initialized before use
    // and are async-signal-safe.
    unsafe {
        let mut mask = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
        if libc::sigemptyset(mask.as_mut_ptr()) != 0
            || libc::sigaddset(mask.as_mut_ptr(), libc::SIGCHLD) != 0
        {
            return Err(io::Error::last_os_error());
        }
        let err = libc::pthread_sigmask(how, mask.as_ptr(), std::ptr::null_mut());
        if err != 0 {
            return Err(io::Error::from_raw_os_error(err));
        }
        if reset_action {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = libc::SIG_DFL;
            if libc::sigemptyset(&mut action.sa_mask) != 0
                || libc::sigaction(libc::SIGCHLD, &action, std::ptr::null_mut()) != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

/// Restore `SIGCHLD` to `SIG_DFL` and unblock it on the calling thread so
/// child exits can be observed reliably via `waitpid` even when inherited from
/// a caller that blocked or ignored `SIGCHLD`. Uses only async-signal-safe
/// POSIX calls so it may also run inside `pre_exec`.
pub fn reset_sigchld_default() -> io::Result<()> {
    configure_sigchld(libc::SIG_UNBLOCK, true)
}

#[cfg(all(test, feature = "process"))]
pub(crate) fn block_sigchld_for_test() -> io::Result<()> {
    configure_sigchld(libc::SIG_BLOCK, false)
}

/// Keep descriptors inherited from the CLI's caller out of a service.
/// Rust opens its own files and pipes with close-on-exec. Snapshot the
/// remaining candidates before fork, while allocation and directory I/O
/// are safe. Allow the service to observe its own child exits even when
/// the caller blocks or ignores SIGCHLD. Leave the parent's flags and mask alone.
pub fn prepare_service_child(command: &mut Command) -> io::Result<()> {
    let mut descriptors = Vec::new();
    for entry in fs::read_dir("/dev/fd")? {
        if let Ok(fd) = entry?.file_name().to_string_lossy().parse::<libc::c_int>()
            && fd > libc::STDERR_FILENO
        {
            descriptors.push(fd);
        }
    }
    // SAFETY: after fork only use async-signal-safe functions (`reset_sigchld_default`
    // and `fcntl`) and owned integers. A descriptor may disappear between
    // listing and fork. CLOEXEC keeps Rust's internal spawn error channel
    // available until exec.
    unsafe {
        command.pre_exec(move || {
            reset_sigchld_default()?;
            for &fd in &descriptors {
                if libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) < 0 {
                    let error = io::Error::last_os_error();
                    if error.raw_os_error() != Some(libc::EBADF) {
                        return Err(error);
                    }
                }
            }
            Ok(())
        });
    }
    Ok(())
}

fn invalid(path: &Path, reason: &'static str) -> PlatformError {
    PlatformError::InvalidPath {
        path: path.to_owned(),
        reason,
    }
}

/// Verify an owned, single-link private regular file has exact mode `0600`
/// using one `open(O_NOFOLLOW | O_CLOEXEC)` + `fstat` sequence, retrying if an
/// atomic replacement unlinked the previous inode between `open` and `fstat`.
pub fn verify_private_file_0600(path: &Path) -> Result<(), PlatformError> {
    let (_file, metadata) = open_private(path)?;
    check_mode(path, &metadata, |m| m == 0o600, "expected mode 0600")
}

/// Open an owned, single-link private regular file with exact mode `0600`
/// using one `open(O_NOFOLLOW | O_CLOEXEC)` + `fstat` sequence, retrying if an
/// atomic replacement unlinked the previous inode between `open` and `fstat`.
pub fn open_private_file_0600(path: &Path) -> Result<fs::File, PlatformError> {
    let (file, metadata) = open_private(path)?;
    check_mode(path, &metadata, |m| m == 0o600, "expected mode 0600")?;
    Ok(file)
}

/// Read at most `max_bytes` from an owned, single-link private regular file
/// with exact mode `0600` from the verified open descriptor.
pub fn read_private_file_0600(path: &Path, max_bytes: u64) -> Result<Vec<u8>, PlatformError> {
    let (file, metadata) = open_private(path)?;
    check_mode(path, &metadata, |m| m == 0o600, "expected mode 0600")?;
    read_opened_private_file(path, file, &metadata, max_bytes)
}

fn check_socket_entry(path: &Path, require_0600: bool) -> Result<fs::Metadata, PlatformError> {
    let metadata = retry_unlinked(
        || fs::symlink_metadata(path).map_err(|e| PlatformError::io("inspect_local_file", path, e)),
        MetadataExt::nlink,
    )?;
    if !metadata.file_type().is_socket() {
        return Err(PlatformError::UnexpectedFileType {
            path: path.to_owned(),
            expected: "Unix socket",
        });
    }
    check_owner(path, &metadata, current_euid())?;
    check_single_link(path, &metadata)?;
    if require_0600 {
        check_mode(path, &metadata, |m| m == 0o600, "expected mode 0600")?;
    }
    Ok(metadata)
}

// While holding the service sidecar, distinguish an abandoned socket from
// an occupied name. A full listen queue must never block the coordinator.
// When `allow_staging_probe_repair` is false (read-only observers), socket
// permissions are never modified.
fn stale_socket(
    path: &Path,
    require_0600: bool,
    allow_staging_probe_repair: bool,
) -> Result<bool, PlatformError> {
    if entry_metadata(path)?.is_none() {
        return Ok(false);
    }
    let metadata = check_socket_entry(path, require_0600)?;
    let saved_mode =
        if !require_0600 && allow_staging_probe_repair && (metadata.mode() & 0o200) == 0 {
            // A crash between bind() and chmod() under a restrictive umask can
            // leave the hidden staging socket with mode 0000 so connect() fails
            // with EACCES for an unprivileged owner. Temporarily restore 0600
            // under the exclusive sidecar before probing so live listeners are
            // still rejected (with their original mode restored) while abandoned
            // entries remain recoverable.
            let original = metadata.mode() & 0o7777;
            restore_owned_socket_mode(path, 0o600)?;
            Some(original)
        } else {
            None
        };
    let restore_if_needed = || {
        if let Some(original) = saved_mode {
            let _ = restore_owned_socket_mode(path, original);
        }
    };
    let probe = || -> Result<bool, PlatformError> {
        let socket = Socket::new(Domain::UNIX, Type::STREAM, None)
            .and_then(|socket| socket.set_nonblocking(true).map(|()| socket))
            .map_err(|e| PlatformError::io("create_probe_socket", path, e))?;
        let addr = SockAddr::unix(path).map_err(|e| PlatformError::io("probe_socket", path, e))?;
        match socket.connect(&addr) {
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => Ok(true),
            Err(e) => Err(PlatformError::io("probe_socket", path, e)),
            Ok(()) => Err(invalid(path, "service socket is in use")),
        }
    };
    // Drop the probe socket FD before restoring saved permissions so an FD
    // budget with one free slot does not fail restore_owned_socket_mode with EMFILE.
    match probe() {
        Ok(stale) => Ok(stale),
        Err(err) => {
            restore_if_needed();
            Err(err)
        }
    }
}

struct UnlinkOnDrop<'a> {
    path: &'a Path,
    active: bool,
}

impl Drop for UnlinkOnDrop<'_> {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(self.path);
        }
    }
}

impl LocalDir {
    pub fn open(root: &Path) -> Result<Self, PlatformError> {
        if PrivateFs::verify_private_dir(root)?.as_os_str() != root.as_os_str() {
            return Err(invalid(root, "expected the canonical installation path"));
        }
        for file in ["local.lock", "state.lock"] {
            verify_private_file_0600(&root.join(file))?;
        }
        Ok(Self(root.to_owned()))
    }

    pub fn root(&self) -> &Path {
        &self.0
    }

    pub fn read(&self) -> Result<Vec<u8>, PlatformError> {
        read_private_file_0600(&self.0.join(RECORD), MAX_STATE_BYTES)
    }

    pub fn verify_service(&self, dir: &str, installation_id: &str) -> Result<(), PlatformError> {
        let path = self.verify_service_dir(dir, installation_id)?;
        verify_private_file_0600(&path.join(format!("{dir}.lock")))
    }

    pub fn verify_service_locked(
        &self,
        dir: &str,
        installation_id: &str,
        expected_inode: (u64, u64),
    ) -> Result<(), PlatformError> {
        let path = self.verify_service_dir(dir, installation_id)?;
        FileLock::verify_exclusive_inode(&path.join(format!("{dir}.lock")), expected_inode)
    }

    /// Verify a managed service directory, its installation marker, and probe
    /// `<dir>.lock` in a single sidecar descriptor open, returning its
    /// `(dev, ino)` and whether it is exclusively locked or cleanly unlocked
    /// (retaining `LOCK_SH`).
    pub fn probe_service_lock_state(
        &self,
        dir: &str,
        installation_id: &str,
    ) -> Result<((u64, u64), ServiceLockState), PlatformError> {
        let path = self.verify_service_dir(dir, installation_id)?;
        let (inode, shared) = FileLock::probe_lock_inode(&path.join(format!("{dir}.lock")))?;
        let state = match shared {
            None => ServiceLockState::Locked,
            Some(guard) => ServiceLockState::Unlocked(guard),
        };
        Ok((inode, state))
    }

    /// Verify a managed service directory, its installation marker, and whether
    /// `expected_inode` of `<dir>.lock` is still exclusively locked or cleanly
    /// unlocked in a single sidecar descriptor open.
    pub fn check_service_lock(
        &self,
        dir: &str,
        installation_id: &str,
        expected_inode: (u64, u64),
    ) -> Result<ServiceLockState, PlatformError> {
        match self.probe_service_lock_state(dir, installation_id)? {
            (inode, state) if inode == expected_inode => Ok(state),
            _ => Err(PlatformError::LockFileChanged {
                path: self.0.join(dir).join(format!("{dir}.lock")),
            }),
        }
    }

    fn verify_service_dir(
        &self,
        dir: &str,
        installation_id: &str,
    ) -> Result<PathBuf, PlatformError> {
        if !matches!(dir, "hub" | "node") {
            return Err(invalid(&self.0, "unknown service"));
        }
        let path = self.0.join(dir);
        PrivateFs::verify_private_dir(&path)?;
        let marker = path.join("managed");
        if read_private_file_0600(&marker, 128)? != installation_id.as_bytes() {
            return Err(invalid(&marker, "installation identity mismatch"));
        }
        Ok(path)
    }

    /// Verify no enrolled Node database, credential or staging files exist
    /// when `local.json` declares the installation Hub-only or still Enrolling.
    pub fn ensure_node_unconfigured(&self) -> Result<(), PlatformError> {
        let node = self.0.join("node");
        for name in [
            "node.sqlite3",
            "node.sqlite3-wal",
            "node.sqlite3-shm",
            "node.sqlite3-journal",
            "node.token",
            ".node-sqlite-stage",
        ] {
            let path = node.join(name);
            if entry_metadata(&path)?.is_some() {
                return Err(invalid(&path, "unexpected enrolled Node state"));
            }
        }
        Ok(())
    }

    /// The critical section contains one read, comparison and durable write.
    /// No waiting for a service, writer or network while holding this guard.
    pub fn lock(&self) -> Result<StateLock<'_>, PlatformError> {
        self.lock_within(Duration::from_millis(250))
    }

    pub fn lock_within(&self, wait: Duration) -> Result<StateLock<'_>, PlatformError> {
        let lock = FileLock::acquire_existing_within(&self.0.join("state.lock"), wait)?;
        Ok(StateLock {
            dir: self,
            _lock: lock,
        })
    }

    pub fn sync(&self) -> Result<(), PlatformError> {
        PrivateFs::sync_private_dir(&self.0)
    }

    pub fn check_socket_paths(root: &Path) -> Result<(), PlatformError> {
        for name in ["hub.sock", "node.sock"] {
            let path = root.join(name);
            SocketAddr::from_pathname(&path)
                .map_err(|e| PlatformError::io("check_socket_path", &path, e))?;
        }
        Ok(())
    }

    fn socket_path(&self, name: &str) -> Result<PathBuf, PlatformError> {
        if !matches!(name, "hub.sock" | "node.sock") {
            return Err(invalid(&self.0, "unknown service socket"));
        }
        PrivateFs::verify_private_dir(&self.0)?;
        Ok(self.0.join(name))
    }

    pub fn verify_socket_with_inode(
        &self,
        name: &str,
    ) -> Result<(PathBuf, (u64, u64)), PlatformError> {
        let path = self.socket_path(name)?;
        let metadata = check_socket_entry(&path, true)?;
        Ok((path, (metadata.dev(), metadata.ino())))
    }

    pub fn verify_socket(&self, name: &str) -> Result<PathBuf, PlatformError> {
        Ok(self.verify_socket_with_inode(name)?.0)
    }

    fn stage_path(&self, name: &str) -> Result<PathBuf, PlatformError> {
        let stage_name = match name {
            "hub.sock" => ".h.sock",
            "node.sock" => ".n.sock",
            _ => return Err(invalid(&self.0, "unknown service socket")),
        };
        Ok(self.0.join(stage_name))
    }

    /// Read-only check that both names are unoccupied without modifying socket
    /// permissions or removing entries.
    pub fn check_socket_available(&self, name: &str) -> Result<(), PlatformError> {
        stale_socket(&self.socket_path(name)?, true, false)?;
        stale_socket(&self.stage_path(name)?, false, false)?;
        Ok(())
    }

    /// Call only while holding the exclusive service sidecar. Verify both
    /// socket names are unoccupied and unlink an abandoned hidden staging
    /// socket (including one left without owner write bits by a crash under a
    /// restrictive umask). Never repairs live sockets or unlinks active ones.
    pub fn prepare_socket_available(&self, name: &str) -> Result<(), PlatformError> {
        stale_socket(&self.socket_path(name)?, true, false)?;
        let stage = self.stage_path(name)?;
        if stale_socket(&stage, false, true)? {
            fs::remove_file(&stage).map_err(|e| PlatformError::io("unlink_socket", &stage, e))?;
        }
        Ok(())
    }

    /// Read-only check that the hidden staging socket name (`.h.sock`/`.n.sock`)
    /// is unoccupied while a verified live service owns its sidecar and live path.
    pub fn check_staging_socket_available(&self, name: &str) -> Result<(), PlatformError> {
        self.socket_path(name)?;
        stale_socket(&self.stage_path(name)?, false, false)?;
        Ok(())
    }

    /// Call only under the service sidecar. Publish via a shorter hidden
    /// staging name inside the 0700 root so the live path is never observed
    /// with non-0600 permissions or ENOENT during replacement, returning both
    /// the bound listener and the published socket's `(dev, ino)`.
    pub fn bind_socket(&self, name: &str) -> Result<(UnixListener, (u64, u64)), PlatformError> {
        let path = self.socket_path(name)?;
        let stage = self.stage_path(name)?;
        // A crash before chmod can leave the private staging socket at 0755/0700/0000.
        if stale_socket(&stage, false, true)? {
            fs::remove_file(&stage).map_err(|e| PlatformError::io("unlink_socket", &stage, e))?;
        }
        let listener =
            UnixListener::bind(&stage).map_err(|e| PlatformError::io("bind_socket", &stage, e))?;
        let mut cleanup = UnlinkOnDrop {
            path: &stage,
            active: true,
        };
        fs::set_permissions(&stage, Permissions::from_mode(0o600))
            .and_then(|()| listener.set_nonblocking(true))
            .map_err(|e| PlatformError::io("configure_socket", &stage, e))?;
        let metadata = check_socket_entry(&stage, true)?;
        let inode = (metadata.dev(), metadata.ino());
        stale_socket(&path, true, false)?;
        fs::rename(&stage, &path).map_err(|e| PlatformError::io("publish_socket", &path, e))?;
        cleanup.active = false;
        self.sync()?;
        Ok((listener, inode))
    }
}

impl StateLock<'_> {
    pub fn write(&self, bytes: &[u8]) -> Result<(), PlatformError> {
        let path = self.dir.root().join(RECORD);
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err(PlatformError::FileTooLarge {
                path,
                max_bytes: MAX_STATE_BYTES,
            });
        }
        verify_private_file_0600(&path)?;
        match PrivateFs::write_private_file_atomic(self.dir.root(), RECORD, bytes) {
            Err(
                error @ PlatformError::Io {
                    operation: "sync_published_parent",
                    ..
                },
            ) => match self.dir.read() {
                Ok(current) if current == bytes => self.dir.sync().map_err(|_| error),
                _ => Err(error),
            },
            outcome => outcome,
        }
    }
}
