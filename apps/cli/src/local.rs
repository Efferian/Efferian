//! Coordinate a single installation. Only the services open their databases.
//! local.lock serializes operators. State transitions also compare the full
//! observed record under state.lock, including launch IDs and stop attempts.

mod control;
mod process;
mod shutdown;
mod status;

use clap::{Args, Subcommand};
use efferian_client::{ApiToken, ClientError, HubClient};
use efferian_platform::{
    CreatedDir, FileLock, LocalDir, PlatformError, PrivateFs, open_private_file_0600,
};
use efferian_protocol::{API_CONTRACT_VERSION, error_codes, local::*};
use std::{
    ffi::OsStr,
    io,
    net::{Ipv4Addr, TcpListener},
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
    time::Duration,
};

use crate::{
    CliError, Context, ContextStore, Runtime,
    support::{MAX_BEARER_BYTES, Output, parse_bearer},
    tools::{LocalPreparation, LocalStage},
};
use status::{Report, State};

type Result<T> = std::result::Result<T, Reason>;
const WAIT: Duration = Duration::from_secs(45);
const DIR_RACE_RETRIES: u8 = 32;

fn retryable_dir_change(error: &PlatformError) -> bool {
    matches!(
        error,
        PlatformError::LockFileChanged { .. } | PlatformError::PathChanged { .. }
    ) || matches!(
        error,
        PlatformError::Io { source, .. } if source.kind() == io::ErrorKind::NotFound
    )
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Start or reuse services. Use --init exactly once for a new installation.
    Up(Up),
    /// Inspect service ownership and availability without changing anything.
    Status,
    /// Stop only after all accepted work and receipts are accounted for.
    Down,
}

#[derive(Args)]
pub(crate) struct Up {
    /// Create a private installation and its first administrator credential.
    #[arg(long)]
    init: bool,
    /// Bind this loopback port permanently (default 8080).
    #[arg(long, requires = "init", value_parser = parse_port)]
    port: Option<std::num::NonZeroU16>,
    /// Add a Node for trusted code running as the current OS user.
    #[arg(long)]
    node: bool,
    /// Absolute working directory required when adding the Node.
    #[arg(long, value_name = "DIR")]
    work_root: Option<PathBuf>,
    /// Check, plan and stage a deployment for this Node without executing it.
    #[arg(short = 'f', long, value_name = "DEPLOYMENT", requires = "out")]
    file: Option<PathBuf>,
    /// Write the prepared file for a separate, explicit test.
    #[arg(long, value_name = "PREPARED", requires = "file")]
    out: Option<PathBuf>,
}

impl Command {
    pub(crate) async fn run(
        self,
        store: crate::Result<ContextStore>,
        output: Output,
    ) -> crate::Result<()> {
        if matches!(&self, Self::Up(up) if up.work_root.is_some() && !up.node && up.file.is_none())
        {
            return Err(CliError::Usage("--work-root requires --node or -f"));
        }
        if matches!(&self, Self::Up(_)) && efferian_platform::reset_sigchld_default().is_err() {
            let mut report = Report::error(Reason::Unavailable);
            report.failed(Reason::Unavailable);
            output.print(&report)?;
            return Err(CliError::Reported);
        }
        let location = store
            .map_err(|_| Reason::InvalidRoot)
            .and_then(|store| Location::resolve(store.directory()));
        let mut stage = None;
        let mut coordinator = None;
        let mut session = None;
        let mut absent_before_install = false;
        let (mut report, failure) = match location {
            Err(reason) => {
                let mut report = Report::error(reason);
                report.failed_command(reason, matches!(self, Self::Down));
                (report, Some(reason))
            }
            Ok(location) => {
                let result = match &self {
                    Self::Up(up) => {
                        location
                            .up(
                                up,
                                &mut coordinator,
                                &mut session,
                                &mut absent_before_install,
                                &mut stage,
                                output,
                            )
                            .await
                    }
                    Self::Down => {
                        location
                            .down(&mut coordinator, &mut session, &mut absent_before_install)
                            .await
                    }
                    Self::Status => Ok(()),
                };
                let (report, failure) = finish_report(
                    &location,
                    result,
                    coordinator.is_some(),
                    session.as_ref(),
                    absent_before_install,
                    matches!(self, Self::Down),
                )
                .await;
                drop(session);
                // Release local.lock before writing to stdout so a stalled
                // output pipe cannot hold the coordinator lock indefinitely.
                drop(coordinator);
                (report, failure)
            }
        };
        let success = failure.is_none()
            && match self {
                Self::Up(_) => report.state == State::Ready,
                Self::Down => matches!(report.state, State::Absent | State::Stopped),
                Self::Status => {
                    matches!(report.state, State::Absent | State::Stopped | State::Ready)
                }
            };
        report.stage = stage;
        output.print(&report)?;
        if success {
            Ok(())
        } else {
            Err(CliError::Reported)
        }
    }
}

/// A checked path, even before an installation exists.
struct Location {
    config: PathBuf,
    root: PathBuf,
}

async fn finish_report(
    location: &Location,
    result: Result<()>,
    coordinator_held: bool,
    session: Option<&Instance>,
    absent_before_install: bool,
    is_down: bool,
) -> (Report, Option<Reason>) {
    let failure = result.err();
    // Pre-init outcomes that completed before this command owned, observed, or
    // published an installation (including an absent `local down` and pre-init
    // dir-lock timeout `Busy`) must report from `Report::absent()` instead of
    // pulling a concurrent winner's installation into this command's output.
    // Likewise, an `IdentityConflict` raised before a session was established
    // must never adopt a possibly foreign installation at `location.root`.
    let mut report = if absent_before_install && !coordinator_held {
        Report::absent()
    } else if failure == Some(Reason::IdentityConflict) && session.is_none() {
        Report::error(Reason::IdentityConflict)
    } else {
        location.status_for(coordinator_held, session).await
    };
    if let Some(reason) = failure {
        report.failed_command(reason, is_down);
    }
    (report, failure)
}

fn parse_port(value: &str) -> std::result::Result<std::num::NonZeroU16, String> {
    let port: std::num::NonZeroU16 = value
        .parse()
        .map_err(|_| "port must be a decimal integer between 1 and 65535".to_owned())?;
    if port.to_string() != value {
        return Err(
            "port must be a canonical decimal integer without leading '+' or '0'".to_owned(),
        );
    }
    Ok(port)
}

fn exists(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(classify_platform(&PlatformError::Io {
            operation: "symlink_metadata",
            path: None,
            source: e,
        })),
    }
}

fn lock_existing(path: &Path) -> Result<Option<FileLock>> {
    lock_existing_within(path, Duration::from_millis(250))
}

fn lock_existing_within(path: &Path, wait: Duration) -> Result<Option<FileLock>> {
    match FileLock::acquire_existing_if_unowned(path, wait) {
        Ok(lock) => Ok(Some(lock)),
        Err(PlatformError::LockContended { .. }) => Ok(None),
        Err(err) => Err(classify_platform(&err)),
    }
}

fn probe_lock_free(path: &Path) -> Result<bool> {
    match FileLock::probe_shared_existing(path) {
        Ok(_) => Ok(true),
        Err(PlatformError::LockContended { .. }) => Ok(false),
        Err(err) => Err(classify_platform(&err)),
    }
}

fn map_client_error(error: &ClientError, default: Reason) -> Reason {
    if error.is_incompatible_contract() {
        return Reason::IdentityConflict;
    }
    match error {
        ClientError::InvalidCredential | ClientError::MissingApiToken => Reason::OwnerUnavailable,
        ClientError::Problem { status, .. } | ClientError::UnexpectedHttpStatus(status)
            if matches!(status.as_u16(), 401 | 403) =>
        {
            Reason::OwnerUnavailable
        }
        ClientError::HubIdentityMismatch | ClientError::HistoryChanged => Reason::IdentityConflict,
        ClientError::Problem { status, problem }
            if status.as_u16() == 409
                && matches!(
                    problem.code.as_str(),
                    error_codes::HUB_IDENTITY_MISMATCH
                        | error_codes::HISTORY_CHANGED
                        | error_codes::NODE_NAME_IN_USE
                ) =>
        {
            Reason::IdentityConflict
        }
        ClientError::Timeout(_) => Reason::Timeout,
        ClientError::Http(inner) if inner.is_timeout() => Reason::Timeout,
        _ => default,
    }
}

fn check_address(port: u16) -> Result<()> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .map(drop)
        .map_err(|e| match e.kind() {
            io::ErrorKind::AddrInUse => Reason::AddressInUse,
            _ => Reason::Unavailable,
        })
}

impl Location {
    fn resolve(path: &Path) -> Result<Self> {
        let raw = path.as_os_str().as_bytes();
        if raw.is_empty() || raw.contains(&0) {
            return Err(Reason::InvalidRoot);
        }
        let trimmed = match raw.iter().rposition(|&b| b != b'/') {
            Some(last) => &raw[..=last],
            None => b"/",
        };
        let leaf = match trimmed.iter().rposition(|&b| b == b'/') {
            Some(slash) => &trimmed[slash + 1..],
            None => trimmed,
        };
        if leaf == b"." || leaf == b".." {
            return Err(Reason::InvalidRoot);
        }
        let absolute = std::path::absolute(Path::new(OsStr::from_bytes(trimmed)))
            .map_err(|_| Reason::InvalidRoot)?;
        let config = {
            let mut attempt = 0u8;
            loop {
                if exists(&absolute)? {
                    match PrivateFs::verify_private_dir(&absolute) {
                        Ok(dir) => break dir,
                        Err(err) if retryable_dir_change(&err) && attempt < DIR_RACE_RETRIES => {
                            attempt += 1;
                            continue;
                        }
                        Err(err) => return Err(classify_platform(&err)),
                    }
                } else {
                    // Resolve existing ancestors for overlap checks before creating
                    // any missing directory or reserving an enrollment ticket.
                    // Start from the parent so `suffix` is always non-empty;
                    // `Path::join("")` appends a trailing slash if `absolute`
                    // appears concurrently between `exists` checks.
                    let mut parent = absolute.parent().ok_or(Reason::InvalidRoot)?;
                    while !exists(parent)? {
                        parent = parent.parent().ok_or(Reason::InvalidRoot)?;
                    }
                    let suffix = absolute
                        .strip_prefix(parent)
                        .map_err(|_| Reason::InvalidRoot)?;
                    if suffix
                        .components()
                        .any(|c| matches!(c, std::path::Component::ParentDir))
                    {
                        return Err(Reason::InvalidRoot);
                    }
                    match parent.canonicalize() {
                        Ok(base) => break base.join(suffix),
                        Err(err)
                            if err.kind() == io::ErrorKind::NotFound
                                && attempt < DIR_RACE_RETRIES =>
                        {
                            attempt += 1;
                            continue;
                        }
                        Err(err) => {
                            let platform = PlatformError::Io {
                                operation: "canonicalize",
                                path: None,
                                source: err,
                            };
                            return Err(if platform.is_transient_io() {
                                Reason::VerificationFailed
                            } else {
                                Reason::InvalidRoot
                            });
                        }
                    }
                }
            }
        };
        let root = config.join("local");
        if root
            .to_str()
            .is_none_or(|s| s.chars().any(char::is_control))
        {
            return Err(Reason::InvalidRoot);
        }
        LocalDir::check_socket_paths(&root).map_err(|_| Reason::SocketPathTooLong)?;
        Ok(Self { config, root })
    }

    fn open(&self) -> Result<(Instance, Installation)> {
        let dir = LocalDir::open(&self.root).map_err(|err| classify_platform(&err))?;
        let initial = read(&dir)?;
        let instance = Instance {
            dir,
            id: initial.installation_id,
            pins: std::sync::Mutex::new(ServicePins::default()),
        };
        Ok((instance, initial))
    }

    fn coordinate(&self) -> Result<FileLock> {
        lock_existing(&self.root.join("local.lock"))?.ok_or(Reason::Busy)
    }

    fn create(
        &self,
        port: u16,
        requested_root: Option<&Path>,
        preparation: Option<&LocalPreparation>,
        absent: &mut bool,
    ) -> Result<(FileLock, Instance, Installation)> {
        self.create_within(
            port,
            Duration::from_secs(5),
            requested_root,
            preparation,
            absent,
        )
    }

    fn create_within(
        &self,
        port: u16,
        lock_timeout: Duration,
        requested_root: Option<&Path>,
        preparation: Option<&LocalPreparation>,
        absent: &mut bool,
    ) -> Result<(FileLock, Instance, Installation)> {
        self.create_within_with_hooks(
            port,
            lock_timeout,
            requested_root,
            preparation,
            absent,
            |_| {},
            |_| {},
        )
    }

    #[cfg(test)]
    fn create_within_with_hook(
        &self,
        port: u16,
        lock_timeout: Duration,
        requested_root: Option<&Path>,
        preparation: Option<&LocalPreparation>,
        absent: &mut bool,
        after_ensure: impl FnMut(&Path),
    ) -> Result<(FileLock, Instance, Installation)> {
        self.create_within_with_hooks(
            port,
            lock_timeout,
            requested_root,
            preparation,
            absent,
            after_ensure,
            |_| {},
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn create_within_with_hooks(
        &self,
        port: u16,
        lock_timeout: Duration,
        requested_root: Option<&Path>,
        preparation: Option<&LocalPreparation>,
        absent: &mut bool,
        mut after_ensure: impl FnMut(&Path),
        mut after_publish: impl FnMut(&Path),
    ) -> Result<(FileLock, Instance, Installation)> {
        let id = LocalId::new();
        let initial = Installation {
            version: API_CONTRACT_VERSION,
            installation_id: id,
            root: self.root.clone(),
            endpoint: format!("http://127.0.0.1:{port}"),
            hub: None,
            hub_launch_id: LocalId::new(),
            node: None,
            phase: Phase::Initializing,
            last_failure: None,
        };
        let bytes = initial.encode().map_err(|_| {
            *absent = true;
            Reason::InvalidRoot
        })?;
        // Serialize concurrent `--init` attempts on the private config dir so a
        // losing process never probes the loopback port after the winner has
        // published `local/`. Retry both post-open (`LockFileChanged`,
        // `PathChanged`) and pre-open (`NotFound`) races when a failing
        // contender removes empty config directories it just created.
        let mut created_dirs: Vec<CreatedDir> = Vec::new();
        // Never remove `self.config` or `config` without holding `_create_lock`:
        // another contender may hold `flock` on the empty leaf while checking
        // pre-init invariants. On unlocked exit, only remove strictly ancestor
        // directories whose canonical path and `(dev, ino)` still match ours
        // and which are not locked by another caller.
        let cleanup_ancestors = |dirs: &[CreatedDir], excluded: &[&Path]| {
            for entry in dirs.iter().rev() {
                if !excluded.contains(&entry.path.as_path()) {
                    let _ = remove_owned_dir(&entry.path, entry.inode);
                }
            }
        };
        let (config, _create_lock) = {
            let mut attempt = 0u8;
            loop {
                let (config, newly_created) =
                    match PrivateFs::ensure_private_dir_status(&self.config) {
                        Ok(result) => result,
                        Err(err) if retryable_dir_change(&err) && attempt < DIR_RACE_RETRIES => {
                            attempt += 1;
                            continue;
                        }
                        Err(err) => {
                            cleanup_ancestors(&created_dirs, &[self.config.as_path()]);
                            *absent = true;
                            return Err(if err.is_transient_io() {
                                Reason::VerificationFailed
                            } else {
                                Reason::InvalidRoot
                            });
                        }
                    };
                if config != self.config {
                    let excluded = [self.config.as_path(), config.as_path()];
                    cleanup_ancestors(&newly_created, &excluded);
                    cleanup_ancestors(&created_dirs, &excluded);
                    return Err(Reason::IdentityConflict);
                }
                for entry in newly_created {
                    created_dirs.retain(|existing| existing.path != entry.path);
                    created_dirs.push(entry);
                }
                after_ensure(&config);
                match FileLock::acquire_private_dir_within(&config, lock_timeout) {
                    Ok(lock) => {
                        if lock.path() != self.config.as_path() {
                            drop(lock);
                            cleanup_ancestors(&created_dirs, &[self.config.as_path()]);
                            return Err(Reason::IdentityConflict);
                        }
                        break (config, lock);
                    }
                    Err(err) if retryable_dir_change(&err) && attempt < DIR_RACE_RETRIES => {
                        attempt += 1;
                    }
                    Err(PlatformError::LockContended { .. }) => {
                        cleanup_ancestors(
                            &created_dirs,
                            &[self.config.as_path(), config.as_path()],
                        );
                        *absent = true;
                        return Err(Reason::Busy);
                    }
                    Err(err) => {
                        cleanup_ancestors(
                            &created_dirs,
                            &[self.config.as_path(), config.as_path()],
                        );
                        return Err(classify_platform(&err));
                    }
                }
            }
        };
        if exists(&self.root)? {
            self.open()?;
            return Err(Reason::AlreadyInitialized);
        }
        let cleanup_empty_config = || {
            // While holding `_create_lock` on an empty `config` (no `local/`),
            // remove `config` only if this call created its exact `(dev, ino)`
            // and its path is still canonical, then walk up strictly created
            // ancestors verified by canonical path, directory lock, and inode.
            let Ok(leaf_id) = _create_lock.inode() else {
                return;
            };
            if !created_dirs
                .iter()
                .any(|entry| entry.path == config && entry.inode == leaf_id)
            {
                return;
            }
            if std::fs::canonicalize(&config).ok().as_deref() != Some(config.as_path()) {
                return;
            }
            if std::fs::symlink_metadata(&config)
                .ok()
                .is_none_or(|m| !m.is_dir() || (m.dev(), m.ino()) != leaf_id)
            {
                return;
            }
            if std::fs::remove_dir(&config).is_err() {
                return;
            }
            let mut ancestors: Vec<&CreatedDir> = created_dirs
                .iter()
                .filter(|entry| entry.path != config && config.starts_with(&entry.path))
                .collect();
            ancestors.sort_by(|a, b| {
                b.path
                    .components()
                    .count()
                    .cmp(&a.path.components().count())
            });
            for entry in ancestors {
                if !remove_owned_dir(&entry.path, entry.inode) {
                    break;
                }
            }
        };
        if let Some(root) = requested_root
            && let Err(error) = self.check_root(root)
        {
            cleanup_empty_config();
            *absent = true;
            return Err(error);
        }
        if let Some(preparation) = preparation
            && preparation.recheck_config_dir(&config).is_err()
        {
            cleanup_empty_config();
            *absent = true;
            return Err(Reason::PreparationFailed);
        }
        if let Err(error) = check_address(port) {
            cleanup_empty_config();
            *absent = true;
            return Err(error);
        }
        let publish = (|| -> Result<(FileLock, Instance, Installation)> {
            let staged = (|| -> Result<(efferian_platform::EphemeralDir, FileLock)> {
                let pending = PrivateFs::create_ephemeral_dir(&config, &format!(".init-{id}"))
                    .map_err(|_| Reason::Unavailable)?;
                if pending.path().parent() != Some(self.config.as_path()) {
                    return Err(Reason::IdentityConflict);
                }
                let root = pending.path();
                let lock = FileLock::acquire_exclusive(&root.join("local.lock"))
                    .map_err(|_| Reason::Unavailable)?;
                drop(
                    FileLock::acquire_exclusive(&root.join("state.lock"))
                        .map_err(|_| Reason::Unavailable)?,
                );
                for service in ["hub", "node"] {
                    let path = PrivateFs::create_exclusive_private_dir(&root.join(service))
                        .map_err(|_| Reason::Unavailable)?;
                    drop(
                        FileLock::acquire_exclusive(&path.join(format!("{service}.lock")))
                            .map_err(|_| Reason::Unavailable)?,
                    );
                    PrivateFs::write_private_file_atomic(
                        &path,
                        "managed",
                        id.to_string().as_bytes(),
                    )
                    .map_err(|_| Reason::Unavailable)?;
                }
                PrivateFs::write_private_file_atomic(root, "local.json", &bytes)
                    .map_err(|_| Reason::Unavailable)?;
                Ok((pending, lock))
            })();
            let (pending, lock) = match staged {
                Ok(result) => result,
                Err(error) => {
                    *absent = true;
                    return Err(error);
                }
            };
            let mut needs_sync = false;
            match pending.publish("local") {
                Ok(()) => {}
                Err(PlatformError::Io {
                    operation: "sync_published_parent",
                    ..
                }) => {
                    needs_sync = true;
                }
                Err(PlatformError::Io {
                    operation: "publish_directory",
                    source,
                    ..
                }) if matches!(
                    source.kind(),
                    io::ErrorKind::AlreadyExists | io::ErrorKind::DirectoryNotEmpty
                ) =>
                {
                    return Err(Reason::AlreadyInitialized);
                }
                Err(err) => return Err(classify_platform(&err)),
            }
            after_publish(&self.root);
            let (instance, observed) = self.open()?;
            if observed != initial {
                return Err(Reason::IdentityConflict);
            }
            let expected_inode = lock.inode().map_err(|err| classify_platform(&err))?;
            FileLock::verify_exclusive_inode(&self.root.join("local.lock"), expected_inode)
                .map_err(|err| classify_platform(&err))?;
            if needs_sync {
                self.sync_parent()?;
            }
            Ok((lock, instance, observed))
        })();
        if publish.is_err() {
            cleanup_empty_config();
        }
        publish
    }

    fn sync_parent(&self) -> Result<()> {
        PrivateFs::sync_private_dir(&self.config).map_err(|err| classify_platform(&err))
    }
}

fn remove_owned_dir(path: &Path, expected_id: (u64, u64)) -> bool {
    if let Ok(lock) = FileLock::acquire_private_dir_within(path, Duration::ZERO)
        && lock.path() == path
        && lock.inode().ok() == Some(expected_id)
    {
        return std::fs::remove_dir(path).is_ok();
    }
    false
}

fn classify_root_error(err: &PlatformError) -> Reason {
    if err.is_transient_io() {
        Reason::VerificationFailed
    } else {
        Reason::InvalidRoot
    }
}

impl Location {
    fn check_root(&self, root: &Path) -> Result<PathBuf> {
        let path = PrivateFs::validate_path_within_roots(
            root,
            &[root.to_owned()],
            std::slice::from_ref(&self.config),
            true,
        )
        .map_err(|err| classify_root_error(&err))?;
        validate_work_root(&path, &self.config).map_err(|_| Reason::InvalidRoot)?;
        Ok(path)
    }

    async fn up(
        &self,
        up: &Up,
        coordinator: &mut Option<FileLock>,
        session: &mut Option<Instance>,
        absent: &mut bool,
        stage: &mut Option<LocalStage>,
        output: Output,
    ) -> Result<()> {
        let existing_state = if exists(&self.root)? {
            let (instance, _) = self.open()?;
            if up.init {
                return Err(Reason::AlreadyInitialized);
            }
            *coordinator = Some(self.coordinate()?);
            let instance = session.insert(instance);
            Some(instance.state()?)
        } else {
            if !up.init {
                *absent = true;
                return Err(Reason::InitRequired);
            }
            None
        };
        let previous = existing_state.as_ref();
        let request_node = up.node || up.file.is_some();
        let (requested_root, preparation) = (|| -> Result<_> {
            let requested_root = up
                .work_root
                .as_deref()
                .map(|path| self.check_root(path))
                .transpose()?;
            let pending_enroll = previous.as_ref().is_some_and(|i| {
                i.node
                    .as_ref()
                    .is_some_and(|n| n.registration == Registration::Enrolling)
            });
            let configured = previous
                .as_ref()
                .and_then(|i| i.node.as_ref())
                .filter(|n| n.registration != Registration::Enrolling);
            match (&requested_root, configured) {
                (Some(canonical), Some(node)) if node.work_root != *canonical => {
                    return Err(Reason::InvalidRoot);
                }
                (None, Some(node)) if self.check_root(&node.work_root)? != node.work_root => {
                    return Err(Reason::InvalidRoot);
                }
                (None, None) if request_node && !pending_enroll => return Err(Reason::InvalidRoot),
                _ => {}
            }
            let preparation = up
                .file
                .as_ref()
                .zip(up.out.as_ref())
                .map(|(file, out)| {
                    LocalPreparation::check(
                        file,
                        out,
                        &self.config,
                        previous.and_then(Installation::node_id),
                    )
                })
                .transpose()
                .map_err(|_| Reason::PreparationFailed)?;
            if previous.is_none() {
                process::verify_binary(Service::Hub)?;
            }
            if request_node && configured.is_none() {
                process::verify_binary(Service::Node)?;
            }
            Ok((requested_root, preparation))
        })()
        .inspect_err(|_| {
            if existing_state.is_none() {
                *absent = true;
            }
        })?;

        let (instance, initial_state) = match existing_state {
            Some(previous) => (session.as_ref().ok_or(Reason::IdentityConflict)?, previous),
            None => {
                let (lock, instance, initial) = self.create(
                    up.port.map_or(8080, |p| p.get()),
                    requested_root.as_deref(),
                    preparation.as_ref(),
                    absent,
                )?;
                *coordinator = Some(lock);
                (&*session.insert(instance), initial)
            }
        };
        let result = async {
            let base = if initial_state.phase == Phase::Initializing {
                self.sync_parent()?;
                instance.initialize(&initial_state).await?
            } else {
                initial_state
            };
            let settled = instance
                .settle_enrollment(&base, process::Deadline::new())
                .await?;
            let root = match (&requested_root, settled.node.as_ref()) {
                (Some(canonical), Some(node)) => {
                    if node.work_root != *canonical {
                        return Err(Reason::InvalidRoot);
                    }
                    Some(canonical.clone())
                }
                (None, Some(node)) => {
                    if self.check_root(&node.work_root)? != node.work_root {
                        return Err(Reason::InvalidRoot);
                    }
                    Some(node.work_root.clone())
                }
                (Some(canonical), None) => Some(canonical.clone()),
                (None, None) if request_node => return Err(Reason::InvalidRoot),
                (None, None) => None,
            };
            let mut hub = instance.restore(&settled).await?;
            if request_node && hub.node.is_none() {
                hub = instance
                    .add_node(&hub, root.ok_or(Reason::InvalidRoot)?, output)
                    .await?;
            }
            let ready = instance.ensure_node(&hub).await?;
            let ready = instance.confirm_ready(&ready).await?;
            if request_node && ready.node_id().is_none() {
                return Err(Reason::NodeUnavailable);
            }
            if let Some(preparation) = preparation {
                let runtime = instance.runtime(&ready, output).await?;
                let result = preparation
                    .stage(&runtime, ready.node_id().ok_or(Reason::NodeUnavailable)?)
                    .await
                    .map_err(|error| {
                        error.client_error().map_or(Reason::PreparationFailed, |c| {
                            map_client_error(c, Reason::PreparationFailed)
                        })
                    })?;
                let reason = (!result.is_success()).then(|| {
                    result
                        .failure
                        .as_ref()
                        .and_then(CliError::client_error)
                        .map_or(Reason::PreparationFailed, |c| {
                            map_client_error(c, Reason::PreparationFailed)
                        })
                });
                *stage = Some(result);
                if let Some(reason) = reason {
                    return Err(reason);
                }
            }
            Ok(())
        }
        .await;
        instance.finalize_pinned_locks(result)
    }

    async fn down(
        &self,
        coordinator: &mut Option<FileLock>,
        session: &mut Option<Instance>,
        absent: &mut bool,
    ) -> Result<()> {
        if !exists(&self.root)? {
            *absent = true;
            return Ok(());
        }
        let (instance, observed) = self.open()?;
        self.down_after_open(instance, observed, coordinator, session)
            .await
    }

    async fn down_after_open(
        &self,
        instance: Instance,
        observed: Installation,
        coordinator: &mut Option<FileLock>,
        session: &mut Option<Instance>,
    ) -> Result<()> {
        *coordinator = Some(self.coordinate()?);
        let instance = session.insert(instance);
        let result = async {
            let initial = instance.state()?;
            if matches!(observed.phase, Phase::Reopening { .. })
                || matches!(initial.phase, Phase::Reopening { .. })
            {
                return Err(Reason::Interrupted);
            }
            let settled = instance
                .settle_enrollment(&initial, process::Deadline::new())
                .await?;
            instance.stop(&settled).await
        }
        .await;
        instance.finalize_pinned_locks(result)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SocketPin {
    /// `node.lock` was observed for this `launch_id`, while `node.sock` has not
    /// yet been seen on disk.
    Unseen,
    /// One initial socket inode was observed on disk under this
    /// `(launch_id, lock_inode)` (for example a stale socket during startup
    /// Window A). Vanishing while `node.lock` stays locked is a conflict, and
    /// at most one atomic `bind_socket()` rotation `S_old -> S_new` (between
    /// polls or during `Inspect`) is permitted before pinning `Confirmed(S_new)`.
    Observed((u64, u64)),
    /// One socket inode is confirmed for this `(launch_id, lock_inode)`.
    Confirmed((u64, u64)),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ServicePins {
    hub_lock: Option<(u64, u64)>,
    node_lock: Option<(u64, u64)>,
    node_socket: Option<(LocalId, SocketPin)>,
}

struct Instance {
    dir: LocalDir,
    id: LocalId,
    pins: std::sync::Mutex<ServicePins>,
}

fn classify_platform(err: &PlatformError) -> Reason {
    if err.is_transient_io() {
        Reason::VerificationFailed
    } else {
        Reason::IdentityConflict
    }
}

fn classify_state_lock(err: &PlatformError, contended: Reason) -> Reason {
    if matches!(err, PlatformError::LockContended { .. }) {
        contended
    } else {
        classify_platform(err)
    }
}

fn resolve_post_rpc_state(
    state: Result<Installation>,
    prior_conflict: bool,
) -> Result<Installation> {
    match state {
        Ok(state) => Ok(state),
        Err(_) if prior_conflict => Err(Reason::IdentityConflict),
        Err(err) => Err(err),
    }
}

fn read(dir: &LocalDir) -> Result<Installation> {
    // Check absence of Node enrollment artifacts before reading local.json:
    // writers advance local.json to Exchanging before creating any file under
    // R/node/, preventing a torn read while failing closed on any rollback.
    let unconfigured = dir.ensure_node_unconfigured();
    let bytes = dir.read().map_err(|err| classify_platform(&err))?;
    let state = Installation::decode(&bytes, dir.root()).map_err(|_| Reason::IdentityConflict)?;
    for service in ["hub", "node"] {
        dir.verify_service(service, &state.installation_id.to_string())
            .map_err(|err| classify_platform(&err))?;
        let name = format!("{service}.sock");
        match dir.verify_socket(&name) {
            Ok(_) => {}
            Err(PlatformError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(classify_platform(&err)),
        }
    }
    if state
        .node
        .as_ref()
        .is_none_or(|n| n.registration == Registration::Enrolling)
    {
        unconfigured.map_err(|err| classify_platform(&err))?;
    }
    Ok(state)
}

fn begins_reopen(before: Phase, after: Phase) -> bool {
    matches!(
        before,
        Phase::StoppingNode { .. } | Phase::NodeStopped { .. }
    ) && matches!(after, Phase::Reopening { .. })
}

fn same_hub_launch(before: &Installation, after: &Installation) -> bool {
    after.installation_id == before.installation_id
        && after.endpoint == before.endpoint
        && after.hub_launch_id == before.hub_launch_id
        && before.hub.is_some()
        && after.hub == before.hub
        // While this coordinator owns local.lock, a detached command can
        // complete its own attempt. Only BeginReopen can rotate it in place.
        && match (before.phase, after.phase) {
            (Phase::Open | Phase::Stopped { .. }, _) => before.phase == after.phase,
            (Phase::StoppingHub { attempt_id }, phase) => {
                phase == before.phase || phase == Phase::Stopped { attempt_id }
            }
            (Phase::Checking { .. } | Phase::Frozen { .. } | Phase::Reopening { .. }, Phase::Open) => true,
            (prev, next) => prev.attempt() == next.attempt() || begins_reopen(prev, next),
        }
}

fn same_node_launch(before: &Installation, after: &Installation) -> bool {
    match (&before.node, &after.node) {
        (Some(prev), Some(curr)) => {
            curr.launch_id == prev.launch_id
                || (matches!(prev.registration, Registration::Enrolled { .. })
                    && begins_reopen(before.phase, after.phase))
        }
        (None, None) => true,
        _ => false,
    }
}

fn same_hub(before: &Installation, after: &Installation) -> bool {
    same_hub_launch(before, after)
        && same_node_launch(before, after)
        && after.node.as_ref().map(|n| (&n.work_root, n.registration))
            == before.node.as_ref().map(|n| (&n.work_root, n.registration))
}

fn same_enrollment(before: &Installation, after: &Installation) -> bool {
    if before.hub.is_none() {
        return after.installation_id == before.installation_id
            && after.endpoint == before.endpoint
            && after.hub_launch_id == before.hub_launch_id
            && after.node.is_none()
            && matches!(after.phase, Phase::Initializing | Phase::Open)
            && after.hub.is_some() == (after.phase == Phase::Open);
    }
    if !same_hub_launch(before, after) {
        return false;
    }
    match (&before.node, &after.node) {
        (None, None) => true,
        // Only the coordinator itself (under local.lock + node.lock in
        // settle_enrollment) clears state.node to None; an enrollment helper
        // rolls back Exchanging -> Enrolling while keeping the same launch_id.
        (Some(_), None) => false,
        (Some(prev), Some(curr)) => {
            curr.work_root == prev.work_root
                && same_node_launch(before, after)
                && match prev.registration {
                    Registration::Enrolling | Registration::Exchanging => true,
                    Registration::Enrolled { .. } => curr.registration == prev.registration,
                }
        }
        (None, Some(_)) => false,
    }
}

impl Instance {
    fn state(&self) -> Result<Installation> {
        LocalDir::open(self.dir.root()).map_err(|err| classify_platform(&err))?;
        let state = read(&self.dir)?;
        if state.installation_id != self.id {
            return Err(Reason::IdentityConflict);
        }
        Ok(state)
    }

    fn state_for(&self, expected: &Installation) -> Result<Installation> {
        let state = self.state()?;
        if !same_hub(expected, &state) {
            return Err(Reason::IdentityConflict);
        }
        Ok(state)
    }

    fn state_for_after(
        &self,
        expected: &Installation,
        prior_conflict: bool,
    ) -> Result<Installation> {
        resolve_post_rpc_state(self.state_for(expected), prior_conflict)
    }

    fn change(
        &self,
        expected: &Installation,
        update: impl FnOnce(&mut Installation),
    ) -> Result<Installation> {
        self.change_with_hook(expected, || {}, update)
    }

    fn change_with_hook(
        &self,
        expected: &Installation,
        before_verify: impl FnOnce(),
        update: impl FnOnce(&mut Installation),
    ) -> Result<Installation> {
        let result = (|| {
            let guard = self
                .dir
                .lock()
                .map_err(|err| classify_state_lock(&err, Reason::VerificationFailed))?;
            let mut current = self.state()?;
            before_verify();
            self.verify_pinned_locks()?;
            if &current != expected {
                return Err(if same_hub(expected, &current) {
                    Reason::Interrupted
                } else {
                    Reason::IdentityConflict
                });
            }
            update(&mut current);
            guard
                .write(&current.encode().map_err(|_| Reason::IdentityConflict)?)
                .map_err(|_| Reason::VerificationFailed)?;
            Ok(current)
        })();
        self.escalate_lock_conflict(result)
    }

    fn service_paths(service: Service) -> (&'static str, &'static str) {
        match service {
            Service::Hub => ("hub/hub.lock", "hub.sock"),
            Service::Node => ("node/node.lock", "node.sock"),
        }
    }

    fn service_dir_and_socket(service: Service) -> (&'static str, &'static str) {
        match service {
            Service::Hub => ("hub", "hub.sock"),
            Service::Node => ("node", "node.sock"),
        }
    }

    fn record_lock_inode(&self, service: Service, inode: (u64, u64)) -> Result<()> {
        let mut guard = self
            .pins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let slot = match service {
            Service::Hub => &mut guard.hub_lock,
            Service::Node => &mut guard.node_lock,
        };
        if let Some(prev) = *slot {
            if prev != inode {
                return Err(Reason::IdentityConflict);
            }
        } else {
            *slot = Some(inode);
        }
        Ok(())
    }

    #[cfg(test)]
    fn lock_inode_pin(&self, service: Service) -> Option<(u64, u64)> {
        let guard = self
            .pins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match service {
            Service::Hub => guard.hub_lock,
            Service::Node => guard.node_lock,
        }
    }

    fn node_socket_pin(&self, launch_id: LocalId) -> SocketPin {
        let mut guard = self
            .pins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.node_socket {
            Some((prev_launch, pin)) if prev_launch == launch_id => pin,
            Some(_) => {
                guard.node_socket = None;
                SocketPin::Unseen
            }
            None => SocketPin::Unseen,
        }
    }

    fn record_node_socket(&self, launch_id: LocalId, socket: SocketPin) -> Result<()> {
        let mut guard = self
            .pins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.node_socket {
            Some((prev_launch, ref mut pin)) if prev_launch == launch_id => match (*pin, socket) {
                (SocketPin::Confirmed(prev), SocketPin::Confirmed(next)) if prev != next => {
                    return Err(Reason::IdentityConflict);
                }
                (SocketPin::Confirmed(_), _) => {}
                (SocketPin::Observed(prev), SocketPin::Observed(next)) if prev != next => {
                    return Err(Reason::IdentityConflict);
                }
                (SocketPin::Observed(_), SocketPin::Unseen) => {}
                (_, next) => *pin = next,
            },
            _ => {
                guard.node_socket = Some((launch_id, socket));
            }
        }
        Ok(())
    }

    fn sidecar(&self, service: Service) -> Result<Option<FileLock>> {
        self.sidecar_within(service, Duration::from_millis(250))
    }

    fn sidecar_within(&self, service: Service, wait: Duration) -> Result<Option<FileLock>> {
        let (file, socket) = Self::service_paths(service);
        let Some(lock) = lock_existing_within(&self.dir.root().join(file), wait)? else {
            return Ok(None);
        };
        let inode = lock.inode().map_err(|err| classify_platform(&err))?;
        self.record_lock_inode(service, inode)?;
        self.dir
            .prepare_socket_available(socket)
            .map_err(|err| classify_platform(&err))?;
        Ok(Some(lock))
    }

    /// Probe `<service>.lock` in a single descriptor open, pinning and
    /// verifying its installation-wide `(dev, ino)` whether locked or unlocked.
    /// Returns `Ok(Some(inode))` when exclusively locked (`LOCK_EX`),
    /// `Ok(None)` when cleanly unlocked (verifying that neither live nor
    /// staging socket is occupied under `LOCK_SH`), and `Err(IdentityConflict)`
    /// if the sidecar inode changed or a socket is occupied.
    fn probe_lock(&self, service: Service) -> Result<Option<(u64, u64)>> {
        let (dir, socket) = Self::service_dir_and_socket(service);
        match self
            .dir
            .probe_service_lock_state(dir, &self.id.to_string())
            .map_err(|err| classify_platform(&err))?
        {
            (inode, efferian_platform::ServiceLockState::Locked) => {
                self.record_lock_inode(service, inode)?;
                Ok(Some(inode))
            }
            (inode, efferian_platform::ServiceLockState::Unlocked(shared_lock)) => {
                if let Err(err) = self.record_lock_inode(service, inode) {
                    drop(shared_lock);
                    return Err(err);
                }
                let check = self
                    .dir
                    .check_socket_available(socket)
                    .map_err(|err| classify_platform(&err));
                drop(shared_lock);
                check?;
                Ok(None)
            }
        }
    }

    fn pin_live_lock(&self, service: Service) -> Result<Option<(u64, u64)>> {
        self.probe_lock(service)
    }

    fn sidecar_free(&self, service: Service) -> Result<bool> {
        Ok(self.probe_lock(service)?.is_none())
    }

    fn recheck_lock_conflict(&self, service: Service) -> Result<()> {
        if matches!(self.pin_live_lock(service), Err(Reason::IdentityConflict)) {
            return Err(Reason::IdentityConflict);
        }
        Ok(())
    }

    fn pinned_services(&self) -> (bool, bool) {
        let guard = self
            .pins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (guard.hub_lock.is_some(), guard.node_lock.is_some())
    }

    fn verify_pinned_locks(&self) -> Result<()> {
        let (hub, node) = self.pinned_services();
        if hub {
            self.pin_live_lock(Service::Hub)?;
        }
        if node {
            self.pin_live_lock(Service::Node)?;
        }
        Ok(())
    }

    fn has_lock_pin(&self, service: Service) -> bool {
        let (hub, node) = self.pinned_services();
        match service {
            Service::Hub => hub,
            Service::Node => node,
        }
    }

    fn recheck_pinned_lock(&self, service: Service) -> Result<()> {
        if self.has_lock_pin(service) {
            self.recheck_lock_conflict(service)?;
        }
        Ok(())
    }

    fn recheck_pinned_locks(&self) -> Result<()> {
        let (hub, node) = self.pinned_services();
        if hub {
            self.recheck_lock_conflict(Service::Hub)?;
        }
        if node {
            self.recheck_lock_conflict(Service::Node)?;
        }
        Ok(())
    }

    fn escalate_lock_conflict<T>(&self, result: Result<T>) -> Result<T> {
        if let Err(reason) = result
            && reason != Reason::IdentityConflict
        {
            self.recheck_pinned_locks()?;
        }
        result
    }

    fn finalize_pinned_locks<T>(&self, result: Result<T>) -> Result<T> {
        match result {
            Ok(value) => {
                self.verify_pinned_locks()?;
                Ok(value)
            }
            Err(reason) => self.escalate_lock_conflict(Err(reason)),
        }
    }

    fn verify_socket(&self, service: Service) -> Result<PathBuf> {
        let (_, name) = Self::service_paths(service);
        self.dir.verify_socket(name).map_err(|error| match error {
            PlatformError::Io { source, .. } if source.kind() == io::ErrorKind::NotFound => {
                match service {
                    Service::Hub => Reason::Unavailable,
                    Service::Node => Reason::NodeUnavailable,
                }
            }
            ref err => classify_platform(err),
        })
    }

    async fn runtime(&self, state: &Installation, output: Output) -> Result<Runtime> {
        let result = self.runtime_inner(state, output).await;
        self.finalize_pinned_locks(result)
    }

    async fn runtime_inner(&self, state: &Installation, output: Output) -> Result<Runtime> {
        let pins = state.hub.ok_or(Reason::Unavailable)?;
        let socket = self.verify_socket(Service::Hub)?;
        let inspect = self.inspect(state, Service::Hub).await;
        self.state_for_after(state, matches!(inspect, Err(Reason::IdentityConflict)))?;
        let verified = inspect?;
        if !verified.ready {
            return Err(Reason::Unavailable);
        }
        let owner = self.dir.root().join("owner.token");
        let file = open_private_file_0600(&owner).map_err(|_| Reason::OwnerUnavailable)?;
        let initial = file
            .metadata()
            .ok()
            .and_then(|meta| usize::try_from(meta.len()).ok())
            .unwrap_or(0);
        let bytes = crate::support::read_bounded(file, MAX_BEARER_BYTES + 2, initial)
            .map_err(|_| Reason::OwnerUnavailable)?;
        let token = parse_bearer(bytes.as_slice()).map_err(|_| Reason::OwnerUnavailable)?;
        let token = ApiToken::from_secret(token).map_err(|_| Reason::OwnerUnavailable)?;
        let client = HubClient::builder(&state.endpoint)
            .unix_socket(socket)
            .hub_id(pins.hub_id)
            .history_id(pins.history_id)
            .build()
            .map_err(|_| Reason::VerificationFailed)?
            .with_api_token(token);
        let context = Context::local(state.endpoint.clone(), pins);
        let local_config_dir = self.dir.root().parent().map(Path::to_path_buf);
        Ok(Runtime {
            client,
            context,
            output,
            local: true,
            local_config_dir,
        })
    }
}

pub(super) async fn connect(config: &Path, output: Output) -> crate::Result<Runtime> {
    let connect = async {
        let location = Location::resolve(config)?;
        let (instance, state) = location.open()?;
        instance.runtime(&state, output).await
    };
    connect.await.map_err(|reason| {
        CliError::message(match reason {
            Reason::OwnerUnavailable => "local owner credential unavailable",
            _ => "cannot verify the local Hub. Run local status",
        })
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use efferian_client::ClientError;
    use efferian_protocol::{ProblemDetails, TraceId, error_codes};
    use reqwest::StatusCode;

    fn problem(status: StatusCode, code: &str) -> ClientError {
        ClientError::Problem {
            status,
            problem: Box::new(ProblemDetails {
                problem_type: "about:blank".into(),
                title: code.into(),
                status: status.as_u16(),
                code: code.into(),
                detail: None,
                instance: None,
                trace_id: TraceId::new(),
                retryable: false,
                extensions: Default::default(),
            }),
        }
    }

    #[test]
    fn map_client_error_classifies_auth_identity_contract_and_timeout() {
        assert_eq!(
            map_client_error(&ClientError::InvalidCredential, Reason::PreparationFailed),
            Reason::OwnerUnavailable
        );
        assert_eq!(
            map_client_error(
                &problem(StatusCode::UNAUTHORIZED, error_codes::UNAUTHENTICATED),
                Reason::PreparationFailed
            ),
            Reason::OwnerUnavailable
        );
        assert_eq!(
            map_client_error(
                &problem(StatusCode::FORBIDDEN, error_codes::FORBIDDEN),
                Reason::Unavailable
            ),
            Reason::OwnerUnavailable
        );
        assert_eq!(
            map_client_error(
                &problem(StatusCode::CONFLICT, error_codes::NODE_NAME_IN_USE),
                Reason::Unavailable
            ),
            Reason::IdentityConflict
        );
        assert_eq!(
            map_client_error(
                &problem(StatusCode::CONFLICT, error_codes::QUOTA_EXCEEDED),
                Reason::Unavailable
            ),
            Reason::Unavailable
        );
        assert_eq!(
            map_client_error(
                &problem(
                    StatusCode::UPGRADE_REQUIRED,
                    error_codes::INCOMPATIBLE_CONTRACT
                ),
                Reason::PreparationFailed
            ),
            Reason::IdentityConflict
        );
        assert_eq!(
            map_client_error(
                &ClientError::Timeout("request timed out"),
                Reason::PreparationFailed
            ),
            Reason::Timeout
        );
    }

    #[test]
    fn read_tolerates_concurrent_enrolling_to_exchanging_and_rejects_rollback()
    -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let base = std::env::temp_dir().join(format!("efferian-cli-read-{}", LocalId::new()));
        let _cleanup = Cleanup(base.clone());
        let config = base.join("config");
        let work = base.join("work");
        fs::create_dir_all(&work)?;
        let work = fs::canonicalize(&work)?;
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
            listener.local_addr()?.port()
        };
        let location = Location::resolve(&config).map_err(|r| format!("resolve: {r:?}"))?;
        let mut absent = false;
        let (_lock, instance, mut state) = location
            .create(port, None, None, &mut absent)
            .map_err(|r| format!("create: {r:?}"))?;
        state.phase = Phase::Open;
        state.hub = Some(HubPins {
            hub_id: efferian_protocol::HubId::new(),
            history_id: efferian_protocol::HistoryId::new(),
        });
        let enrolling_node = LocalNode {
            launch_id: LocalId::new(),
            work_root: work,
            registration: Registration::Enrolling,
        };
        let mut enrolling = state.clone();
        enrolling.node = Some(enrolling_node);
        let mut exchanging = enrolling.clone();
        if let Some(node) = &mut exchanging.node {
            node.registration = Registration::Exchanging;
        }
        let enrolling_bytes = enrolling.encode()?;
        let exchanging_bytes = exchanging.encode()?;
        instance.dir.lock()?.write(&enrolling_bytes)?;

        let node_dir = location.root.join("node");
        let db = node_dir.join("node.sqlite3");
        let mut saw_enrolling = 0usize;
        let mut saw_exchanging = 0usize;
        for _ in 0..25 {
            // Synchronize reader entry with the monotonic real-world transition
            // (Enrolling -> Exchanging -> create node.sqlite3) via a channel
            // with timeout so an early reader failure surfaces immediately
            // instead of deadlocking on a barrier.
            let (ready_tx, ready_rx) =
                std::sync::mpsc::sync_channel::<std::result::Result<(), String>>(1);
            let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let reader_done = std::sync::Arc::clone(&done);
            let reader_dir = LocalDir::open(&location.root)?;
            let reader =
                std::thread::spawn(move || -> std::result::Result<(usize, usize), String> {
                    let mut enrolling_reads = 0usize;
                    let mut exchanging_reads = 0usize;
                    // Observe Enrolling before releasing the writer to advance.
                    let first = match read(&reader_dir) {
                        Ok(state) => state,
                        Err(reason) => {
                            let msg = format!("initial enrolling read failed: {reason:?}");
                            let _ = ready_tx.send(Err(msg.clone()));
                            return Err(msg);
                        }
                    };
                    if first.node.as_ref().map(|n| n.registration) != Some(Registration::Enrolling)
                    {
                        let msg =
                            format!("expected Enrolling before release, got {:?}", first.node);
                        let _ = ready_tx.send(Err(msg.clone()));
                        return Err(msg);
                    }
                    enrolling_reads += 1;
                    let _ = ready_tx.send(Ok(()));
                    loop {
                        let observed = read(&reader_dir)
                            .map_err(|r| format!("concurrent enroll read failed: {r:?}"))?;
                        match observed.node.map(|n| n.registration) {
                            Some(Registration::Enrolling) => enrolling_reads += 1,
                            Some(Registration::Exchanging) => {
                                exchanging_reads += 1;
                                if reader_done.load(std::sync::atomic::Ordering::Acquire) {
                                    break;
                                }
                            }
                            other => return Err(format!("unexpected registration: {other:?}")),
                        }
                    }
                    Ok((enrolling_reads, exchanging_reads))
                });

            ready_rx
                .recv_timeout(Duration::from_secs(5))
                .map_err(|e| format!("reader failed to become ready: {e}"))??;
            instance.dir.lock()?.write(&exchanging_bytes)?;
            PrivateFs::write_private_file_atomic(&node_dir, "node.sqlite3", b"stub")?;
            done.store(true, std::sync::atomic::Ordering::Release);
            let (e1, e2) = reader
                .join()
                .map_err(|_| "reader thread panicked".to_owned())??;
            saw_enrolling += e1;
            saw_exchanging += e2;

            fs::remove_file(&db)?;
            instance.dir.lock()?.write(&enrolling_bytes)?;
        }
        assert!(saw_enrolling >= 25 && saw_exchanging >= 25);

        // Static rollback: Enrolling or Hub-only record with leftover Node db fails closed.
        PrivateFs::write_private_file_atomic(&node_dir, "node.sqlite3", b"stub")?;
        assert_eq!(read(&instance.dir), Err(Reason::IdentityConflict));
        let hub_only_bytes = state.encode()?;
        instance.dir.lock()?.write(&hub_only_bytes)?;
        assert_eq!(read(&instance.dir), Err(Reason::IdentityConflict));
        Ok(())
    }

    #[tokio::test]
    async fn down_rejects_reopening_observed_before_coordinate_even_if_hub_publishes_open()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let base = std::env::temp_dir().join(format!("efferian-cli-down-{}", LocalId::new()));
        let _cleanup = Cleanup(base.clone());
        let config = base.join("config");
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
            listener.local_addr()?.port()
        };
        let location = Location::resolve(&config).map_err(|r| format!("resolve: {r:?}"))?;
        let mut absent = false;
        let (coordinator, instance, mut state) = location
            .create(port, None, None, &mut absent)
            .map_err(|r| format!("create: {r:?}"))?;
        assert!(!absent);
        state.hub = Some(HubPins {
            hub_id: efferian_protocol::HubId::new(),
            history_id: efferian_protocol::HistoryId::new(),
        });
        state.phase = Phase::Reopening {
            attempt_id: LocalId::new(),
        };
        let reopening_bytes = state.encode()?;
        instance.dir.lock()?.write(&reopening_bytes)?;
        drop(coordinator);

        let mut open_state = state;
        open_state.phase = Phase::Open;
        let open_bytes = open_state.encode()?;

        // 1) Directly observe Phase::Reopening via self.open(), then advance
        // local.json to Phase::Open before self.coordinate() (simulating a
        // detached CompleteReopen finishing in that exact window) with zero
        // sleep or thread races.
        let (opened_instance, observed) = location.open().map_err(|r| format!("open: {r:?}"))?;
        assert!(matches!(observed.phase, Phase::Reopening { .. }));
        instance.dir.lock()?.write(&open_bytes)?;
        let mut active_coordinator = None;
        let mut active_session = None;
        let result = location
            .down_after_open(
                opened_instance,
                observed,
                &mut active_coordinator,
                &mut active_session,
            )
            .await;
        assert_eq!(result, Err(Reason::Interrupted));
        assert!(active_coordinator.is_some());
        assert_eq!(
            instance.state().map_err(|r| format!("state: {r:?}"))?.phase,
            Phase::Open
        );
        drop(active_coordinator);

        // 2) Full Location::down() on Phase::Reopening rejects with Interrupted
        // when local.lock is free, and preserves Busy while local.lock is held.
        instance.dir.lock()?.write(&reopening_bytes)?;
        let held = FileLock::acquire_exclusive(&location.root.join("local.lock"))?;
        let mut busy_coordinator = None;
        let mut busy_session = None;
        let mut busy_absent = false;
        assert_eq!(
            location
                .down(&mut busy_coordinator, &mut busy_session, &mut busy_absent)
                .await,
            Err(Reason::Busy)
        );
        assert!(busy_coordinator.is_none());
        assert!(!busy_absent);
        drop(held);
        let mut direct_coordinator = None;
        let mut direct_session = None;
        let mut direct_absent = false;
        assert_eq!(
            location
                .down(
                    &mut direct_coordinator,
                    &mut direct_session,
                    &mut direct_absent
                )
                .await,
            Err(Reason::Interrupted)
        );
        assert!(direct_coordinator.is_some());
        assert!(!direct_absent);
        Ok(())
    }

    #[test]
    fn concurrent_create_serializes_port_check_and_leaves_clean_absent_config_on_busy_port()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use std::sync::{Arc, Barrier};

        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let base = std::env::temp_dir().join(format!("efferian-cli-create-{}", LocalId::new()));
        let _cleanup = Cleanup(base.clone());

        // 1) Busy port on a non-existent config dir returns AddressInUse without
        //    leaving an empty config dir behind.
        let busy_listener = TcpListener::bind("127.0.0.1:0")?;
        let busy_port = busy_listener.local_addr()?.port();
        let busy_cfg = base.join("busy-config");
        let busy_loc = Location::resolve(&busy_cfg).map_err(|r| format!("{r:?}"))?;
        let mut busy_absent = false;
        assert_eq!(
            busy_loc
                .create(busy_port, None, None, &mut busy_absent)
                .map(|_| ()),
            Err(Reason::AddressInUse)
        );
        assert!(busy_absent);
        assert!(!busy_cfg.exists());
        assert!(!base.exists());

        // 2) Concurrent resolve() + create() on a non-existent config dir
        //    inside a pre-existing parent with all contenders hitting a busy
        //    port leaves no empty config dir, preserves the pre-existing
        //    parent, and never reports false IdentityConflict or InvalidRoot.
        let race_parent = base.join("busy-race-parent");
        fs::create_dir_all(&race_parent)?;
        let busy_race_cfg = race_parent.join("config");
        let busy_barrier = Arc::new(Barrier::new(4));
        let mut busy_handles = Vec::new();
        for _ in 0..4 {
            let cfg = busy_race_cfg.clone();
            let barrier = Arc::clone(&busy_barrier);
            busy_handles.push(std::thread::spawn(move || {
                barrier.wait();
                let loc = Location::resolve(&cfg)?;
                let mut absent = false;
                loc.create(busy_port, None, None, &mut absent).map(|_| ())
            }));
        }
        for handle in busy_handles {
            assert_eq!(
                handle.join().map_err(|_| "thread panicked")?,
                Err(Reason::AddressInUse)
            );
        }
        assert!(!busy_race_cfg.exists());
        assert!(race_parent.exists());

        // 3) Mixed concurrent resolve() + check_root() + create() on a
        //    non-existent config dir: contenders on a busy port removing the
        //    empty dir must not fail a valid contender on a free port with
        //    IdentityConflict or InvalidRoot.
        let mixed_free_port = {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            listener.local_addr()?.port()
        };
        let mixed_cfg = base.join("mixed-race-config");
        let mixed_work = base.join("mixed-work");
        fs::create_dir_all(&mixed_work)?;
        let mixed_barrier = Arc::new(Barrier::new(5));
        let mut mixed_handles = Vec::new();
        for idx in 0..5 {
            let cfg = mixed_cfg.clone();
            let work = mixed_work.clone();
            let barrier = Arc::clone(&mixed_barrier);
            let port = if idx == 0 { mixed_free_port } else { busy_port };
            mixed_handles.push(std::thread::spawn(move || {
                barrier.wait();
                let loc = Location::resolve(&cfg)?;
                loc.check_root(&work)?;
                let mut absent = false;
                loc.create(port, None, None, &mut absent).map(|_| ())
            }));
        }
        let mut mixed_winners = 0usize;
        for (idx, handle) in mixed_handles.into_iter().enumerate() {
            let res = handle.join().map_err(|_| "thread panicked")?;
            if idx == 0 {
                assert_eq!(res, Ok(()));
                mixed_winners += 1;
            } else {
                assert!(
                    matches!(res, Err(Reason::AddressInUse | Reason::AlreadyInitialized)),
                    "unexpected busy contender outcome: {res:?}"
                );
            }
        }
        assert_eq!(mixed_winners, 1);
        assert!(mixed_cfg.join("local/local.json").exists());
        drop(busy_listener);

        // 4) Concurrent resolve() + create() on the same config dir and free
        //    port produces exactly one winner and N-1 AlreadyInitialized
        //    losers, never failing the winner's subsequent check_address(port).
        let free_port = {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            listener.local_addr()?.port()
        };
        let race_cfg = base.join("race-config");
        let barrier = Arc::new(Barrier::new(8));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let cfg = race_cfg.clone();
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                let loc = Location::resolve(&cfg)?;
                let mut absent = false;
                let res = loc.create(free_port, None, None, &mut absent);
                if res.is_ok() {
                    check_address(free_port)?;
                }
                res.map(|_| ())
            }));
        }
        let mut winners = 0usize;
        let mut already = 0usize;
        for handle in handles {
            match handle.join().map_err(|_| "thread panicked")? {
                Ok(()) => winners += 1,
                Err(Reason::AlreadyInitialized) => already += 1,
                Err(other) => return Err(format!("unexpected create result: {other:?}").into()),
            }
        }
        assert_eq!(winners, 1);
        assert_eq!(already, 7);
        Ok(())
    }

    #[tokio::test]
    async fn pre_init_address_in_use_report_never_blames_concurrent_winner_endpoint()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let base = std::env::temp_dir().join(format!("efferian-cli-addr-{}", LocalId::new()));
        let _cleanup = Cleanup(base.clone());
        let cfg = base.join("config");
        let winner_port = {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            listener.local_addr()?.port()
        };
        let location = Location::resolve(&cfg).map_err(|r| format!("{r:?}"))?;
        let mut created_absent = false;
        let (_lock, instance, mut state) = location
            .create(winner_port, None, None, &mut created_absent)
            .map_err(|r| format!("{r:?}"))?;
        assert!(!created_absent);
        state.hub = Some(HubPins {
            hub_id: efferian_protocol::HubId::new(),
            history_id: efferian_protocol::HistoryId::new(),
        });
        state.phase = Phase::Open;
        instance.dir.lock()?.write(&state.encode()?)?;

        // A pre-init dir-lock timeout in Location::create marks `absent = true`
        // so finish_report never reads a concurrent winner's installation.
        let held_dir_lock =
            FileLock::acquire_private_dir_within(&location.config, Duration::from_millis(50))?;
        let mut create_busy_absent = false;
        assert_eq!(
            location
                .create_within(
                    winner_port,
                    Duration::from_millis(20),
                    None,
                    None,
                    &mut create_busy_absent
                )
                .map(|_| ()),
            Err(Reason::Busy)
        );
        assert!(create_busy_absent);
        drop(held_dir_lock);

        let mut already_absent = false;
        assert_eq!(
            location
                .create(winner_port, None, None, &mut already_absent)
                .map(|_| ()),
            Err(Reason::AlreadyInitialized)
        );
        assert!(!already_absent);

        // If `config_dir` creation reveals an `--out` collision (e.g. NFC/NFD
        // equivalence on a casefold filesystem), `Location::create_within` must
        // fail with `PreparationFailed`, mark `absent = true`, and remove every
        // empty config directory it just created.
        let nested_cfg = base.join("nested-a/nested-b");
        let nested_location = Location::resolve(&nested_cfg).map_err(|r| format!("{r:?}"))?;
        let deploy_dir = base.join("deploy-src");
        fs::create_dir(&deploy_dir)?;
        fs::write(
            deploy_dir.join("deploy.yaml"),
            r#"{"operations":["one.yaml"],"bindings":{"interpreter":"/bin/sh","work":"/srv/worker"}}"#,
        )?;
        fs::write(
            deploy_dir.join("one.yaml"),
            r#"{"name":"one","description":"one","input":"schema.json","example":"example.json","runtime_ms":1000,"max_output_bytes":4096,"selector":{"kind":"tag","tag":"local"},"script":{"interpreter":"interpreter","file":"script.sh","cwd":"work","io":"text"}}"#,
        )?;
        fs::write(deploy_dir.join("schema.json"), r#"{"type":"object"}"#)?;
        fs::write(deploy_dir.join("example.json"), "{}")?;
        fs::write(deploy_dir.join("script.sh"), "echo ok\n")?;
        let colliding_prep = LocalPreparation::check(
            &deploy_dir.join("deploy.yaml"),
            &base.join("nested-a"),
            &base.join("other-cfg"),
            None,
        )?;
        let mut prep_absent = false;
        assert_eq!(
            nested_location
                .create(winner_port, None, Some(&colliding_prep), &mut prep_absent)
                .map(|_| ()),
            Err(Reason::PreparationFailed)
        );
        assert!(prep_absent);
        assert!(!nested_cfg.exists());
        assert!(!base.join("nested-a").exists());
        assert!(!nested_location.root.exists());
        drop(colliding_prep);

        // If `config_dir` creation reveals a `--work-root` overlap,
        // `Location::create_within` must fail with `InvalidRoot`, mark
        // `absent = true`, and remove only the empty dirs it created.
        let root_cfg = base.join("root-a/root-b");
        let root_location = Location::resolve(&root_cfg).map_err(|r| format!("{r:?}"))?;
        let mut root_absent = false;
        assert_eq!(
            root_location
                .create(winner_port, Some(&base), None, &mut root_absent)
                .map(|_| ()),
            Err(Reason::InvalidRoot)
        );
        assert!(root_absent);
        assert!(!root_cfg.exists());
        assert!(!base.join("root-a").exists());
        assert!(base.exists());

        // A contender that JUST created `config_dir` (non-empty `created_dirs`
        // including the leaf) and then hits `LockContended` must never delete
        // the directory while the active lock holder owns it.
        let held_empty_cfg = base.join("held-parent/held-empty-cfg");
        let held_loc = Location::resolve(&held_empty_cfg).map_err(|r| format!("{r:?}"))?;
        let mut held_absent = false;
        let mut holder_lock: Option<FileLock> = None;
        let mut created_leaf_id = None;
        assert_eq!(
            held_loc
                .create_within_with_hook(
                    winner_port,
                    Duration::from_millis(20),
                    None,
                    None,
                    &mut held_absent,
                    |created_cfg| {
                        let lock = FileLock::acquire_private_dir_within(
                            created_cfg,
                            Duration::from_millis(50),
                        )
                        .ok();
                        created_leaf_id = lock.as_ref().and_then(|l| l.inode().ok());
                        holder_lock = lock;
                    },
                )
                .map(|_| ()),
            Err(Reason::Busy)
        );
        assert!(held_absent);
        assert!(holder_lock.is_some());
        let after_meta = fs::symlink_metadata(&held_empty_cfg)?;
        assert_eq!(
            Some((after_meta.dev(), after_meta.ino())),
            created_leaf_id,
            "LockContended contender must never remove leaf it just created"
        );
        drop(holder_lock);

        // Replacing an ancestor with a symlink to a foreign 0700 directory
        // between `ensure_private_dir_status` and `acquire_private_dir_within`
        // must reject with IdentityConflict without deleting the foreign dir.
        let victim_parent = PrivateFs::create_exclusive_private_dir(&base.join("victim-parent"))?;
        let victim_leaf = PrivateFs::create_exclusive_private_dir(&victim_parent.join("leaf"))?;
        let victim_meta = fs::symlink_metadata(&victim_leaf)?;
        let victim_id = (victim_meta.dev(), victim_meta.ino());
        let swap_parent = base.join("swap-parent");
        let swap_leaf = swap_parent.join("leaf");
        let swap_loc = Location::resolve(&swap_leaf).map_err(|r| format!("{r:?}"))?;
        let mut swap_absent = false;
        assert_eq!(
            swap_loc
                .create_within_with_hook(
                    winner_port,
                    Duration::from_millis(20),
                    None,
                    None,
                    &mut swap_absent,
                    |_| {
                        let _ = fs::remove_dir(&swap_leaf);
                        let _ = fs::remove_dir(&swap_parent);
                        let _ = std::os::unix::fs::symlink(&victim_parent, &swap_parent);
                    },
                )
                .map(|_| ()),
            Err(Reason::IdentityConflict)
        );
        let victim_after = fs::symlink_metadata(&victim_leaf)?;
        assert_eq!(
            (victim_after.dev(), victim_after.ino()),
            victim_id,
            "ancestor symlink swap must never delete foreign target directory"
        );

        let (pre_init, failure) = finish_report(
            &location,
            Err(Reason::AddressInUse),
            false,
            None,
            true,
            false,
        )
        .await;
        assert_eq!(failure, Some(Reason::AddressInUse));
        let pre_init_json = serde_json::to_value(&pre_init)?;
        assert_eq!(pre_init_json["state"], "conflict");
        assert_eq!(pre_init_json["reason"], "address_in_use");
        assert!(pre_init_json["installation_id"].is_null());
        assert!(pre_init_json["endpoint"].is_null());
        assert_eq!(
            pre_init_json["next"],
            "choose a free port, then run local up --init"
        );

        for (reason, expected_reason, expected_next) in [
            (Reason::InitRequired, "init_required", "local up --init"),
            (
                Reason::Busy,
                "busy",
                "wait for pending operations, then retry",
            ),
            (
                Reason::InvalidRoot,
                "invalid_root",
                "check --config-dir and use a separate absolute --work-root",
            ),
            (
                Reason::PreparationFailed,
                "preparation_failed",
                "check the deployment, local target and unused --out path",
            ),
            (
                Reason::Unavailable,
                "unavailable",
                "check the local binaries and permissions, then run local up --init",
            ),
        ] {
            let (report, err) =
                finish_report(&location, Err(reason), false, None, true, false).await;
            assert_eq!(err, Some(reason));
            let json = serde_json::to_value(&report)?;
            assert_eq!(json["state"], "absent", "{expected_reason}");
            assert_eq!(json["reason"], expected_reason);
            assert!(json["installation_id"].is_null(), "{expected_reason}");
            assert!(json["endpoint"].is_null(), "{expected_reason}");
            assert_eq!(json["next"], expected_next);
        }

        let (absent_down, down_err) =
            finish_report(&location, Ok(()), false, None, true, true).await;
        assert_eq!(down_err, None);
        let absent_down_json = serde_json::to_value(&absent_down)?;
        assert_eq!(absent_down_json["state"], "absent");
        assert!(absent_down_json["reason"].is_null());
        assert!(absent_down_json["installation_id"].is_null());
        assert!(absent_down_json["endpoint"].is_null());

        for existing_reason in [Reason::AlreadyInitialized, Reason::Busy] {
            let (existing_report, existing_err) =
                finish_report(&location, Err(existing_reason), false, None, false, false).await;
            assert_eq!(existing_err, Some(existing_reason));
            let existing_json = serde_json::to_value(&existing_report)?;
            assert_eq!(
                existing_json["installation_id"],
                state.installation_id.to_string()
            );
            assert_eq!(existing_json["endpoint"], state.endpoint.as_str());
        }

        let (owned, _) = finish_report(
            &location,
            Err(Reason::AddressInUse),
            true,
            None,
            false,
            false,
        )
        .await;
        let owned_json = serde_json::to_value(&owned)?;
        assert_eq!(owned_json["state"], "conflict");
        assert_eq!(owned_json["reason"], "address_in_use");
        assert_eq!(
            owned_json["installation_id"],
            state.installation_id.to_string()
        );
        assert_eq!(owned_json["endpoint"], state.endpoint.as_str());
        assert_eq!(
            owned_json["next"],
            "free the configured loopback address, then run local up"
        );

        // Post-publish verification inside Location::create must reject both
        // replacement with a different valid installation R2 and replacement of
        // local.lock alone, and finish_report on pre-session IdentityConflict
        // must never pull foreign R2 metadata into its report.
        let r2_cfg = base.join("post-pub-r2-src");
        let r2_loc = Location::resolve(&r2_cfg).map_err(|r| format!("{r:?}"))?;
        let mut r2_absent = false;
        let (r2_lock, _r2_inst, r2_state) = r2_loc
            .create(winner_port, None, None, &mut r2_absent)
            .map_err(|r| format!("{r:?}"))?;
        drop(r2_lock);

        let swap_r2_cfg = base.join("post-pub-swap-r2");
        let swap_r2_loc = Location::resolve(&swap_r2_cfg).map_err(|r| format!("{r:?}"))?;
        let displaced_r1 = base.join("post-pub-displaced-r1");
        let mut swap_r2_absent = false;
        assert_eq!(
            swap_r2_loc
                .create_within_with_hooks(
                    winner_port,
                    Duration::from_millis(50),
                    None,
                    None,
                    &mut swap_r2_absent,
                    |_| {},
                    |published_root| {
                        let _ = fs::rename(published_root, &displaced_r1);
                        let _ = fs::rename(&r2_loc.root, published_root);
                        let mut fixed = r2_state.clone();
                        fixed.root = published_root.to_path_buf();
                        if let Ok(bytes) = fixed.encode() {
                            let _ = PrivateFs::write_private_file_atomic(
                                published_root,
                                "local.json",
                                &bytes,
                            );
                        }
                    },
                )
                .map(|_| ()),
            Err(Reason::IdentityConflict)
        );
        let (conflict_report, conflict_err) = finish_report(
            &swap_r2_loc,
            Err(Reason::IdentityConflict),
            false,
            None,
            swap_r2_absent,
            false,
        )
        .await;
        assert_eq!(conflict_err, Some(Reason::IdentityConflict));
        let conflict_json = serde_json::to_value(&conflict_report)?;
        assert_eq!(conflict_json["state"], "conflict");
        assert_eq!(conflict_json["reason"], "identity_conflict");
        assert!(conflict_json["installation_id"].is_null());
        assert!(conflict_json["endpoint"].is_null());
        assert!(conflict_json["hub_id"].is_null());

        let swap_lock_cfg = base.join("post-pub-swap-lock");
        let swap_lock_loc = Location::resolve(&swap_lock_cfg).map_err(|r| format!("{r:?}"))?;
        let mut swap_lock_absent = false;
        assert_eq!(
            swap_lock_loc
                .create_within_with_hooks(
                    winner_port,
                    Duration::from_millis(50),
                    None,
                    None,
                    &mut swap_lock_absent,
                    |_| {},
                    |published_root| {
                        let ll = published_root.join("local.lock");
                        let old = published_root.join("local.lock.old");
                        if fs::rename(&ll, &old).is_ok() {
                            let _ = fs::write(&ll, b"");
                            let _ = fs::set_permissions(&ll, fs::Permissions::from_mode(0o600));
                        }
                    },
                )
                .map(|_| ()),
            Err(Reason::IdentityConflict)
        );
        Ok(())
    }
}
