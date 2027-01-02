//! Control of one already-locked Hub over its private Unix socket.

mod control;
mod transport;

use std::{
    path::Path,
    sync::{Arc, OnceLock},
    time::Duration,
};

use efferian_platform::{LocalDir, PlatformError};
use efferian_protocol::local::{Installation, LocalId, Phase, Reason, Registration};
use tokio::sync::{Mutex, Semaphore};

use crate::{
    http::AppState,
    node_bridge::LiveNodeBridge,
    operations::OperationError,
    storage::{ShutdownReport, StorageError},
};

pub(crate) const CONTROL_IO: Duration = Duration::from_secs(2);
const VERIFY_TIMEOUT: Duration = Duration::from_secs(10);

/// Captured before taking hub.lock. The holder must revalidate this snapshot
/// under that lock before initializing, opening SQLite, or binding a socket.
pub(crate) struct Launch {
    pub dir: LocalDir,
    pub initial: Installation,
}

impl Launch {
    pub fn new(root: &Path, launch_id: LocalId, state_dir: &Path) -> Result<Self, OperationError> {
        let dir = LocalDir::open(root)?;
        if state_dir != dir.root().join("hub") {
            return Err(OperationError::ManagedState);
        }
        // Check absence of Node enrollment artifacts before reading local.json:
        // writers advance local.json to Exchanging before creating files under
        // R/node/, preventing a torn read while failing closed on rollback.
        let unconfigured = dir.ensure_node_unconfigured();
        let initial = Installation::decode(&dir.read()?, dir.root())?;
        if initial.hub_launch_id != launch_id {
            return Err(OperationError::ManagedState);
        }
        dir.verify_service("hub", &initial.installation_id.to_string())?;
        if initial
            .node
            .as_ref()
            .is_none_or(|n| n.registration == Registration::Enrolling)
        {
            unconfigured?;
        }
        Ok(Self { dir, initial })
    }

    fn current(&self, lock_inode: (u64, u64)) -> Result<Installation, OperationError> {
        LocalDir::open(self.dir.root())?;
        self.dir.verify_service_locked(
            "hub",
            &self.initial.installation_id.to_string(),
            lock_inode,
        )?;
        let unconfigured = self.dir.ensure_node_unconfigured();
        let state = Installation::decode(&self.dir.read()?, self.dir.root())?;
        if state.installation_id != self.initial.installation_id
            || state.hub_launch_id != self.initial.hub_launch_id
            || state.hub != self.initial.hub
            || state.endpoint != self.initial.endpoint
        {
            return Err(OperationError::ManagedState);
        }
        if state
            .node
            .as_ref()
            .is_none_or(|n| n.registration == Registration::Enrolling)
        {
            unconfigured?;
        }
        Ok(state)
    }

    pub fn check_start(&self, lock_inode: (u64, u64)) -> Result<(), OperationError> {
        if self.current(lock_inode)? != self.initial {
            return Err(OperationError::ManagedState);
        }
        self.dir.sync()?;
        Ok(())
    }

    pub fn replace(
        &self,
        lock_inode: (u64, u64),
        expected: &Installation,
        next: &Installation,
    ) -> Result<(), OperationError> {
        let lock = self.dir.lock()?;
        if &self.current(lock_inode)? != expected {
            return Err(OperationError::ManagedState);
        }
        lock.write(&next.encode()?)?;
        Ok(())
    }

    fn replace_with(
        &self,
        lock_inode: (u64, u64),
        next: &Installation,
        verify: impl FnOnce(&Installation) -> Result<(), Reason>,
        on_durable: impl FnOnce(),
    ) -> Result<(), ReplaceError> {
        let lock = self.dir.lock().map_err(|err| {
            if err.is_transient_io() || matches!(err, PlatformError::LockContended { .. }) {
                ReplaceError::Reason(Reason::VerificationFailed)
            } else {
                ReplaceError::Reason(Reason::IdentityConflict)
            }
        })?;
        let current = self.current(lock_inode).map_err(|err| match err {
            OperationError::Platform(ref platform) if platform.is_transient_io() => {
                ReplaceError::Reason(Reason::VerificationFailed)
            }
            _ => ReplaceError::Reason(Reason::IdentityConflict),
        })?;
        verify(&current).map_err(ReplaceError::Reason)?;
        let bytes = next
            .encode()
            .map_err(|_| ReplaceError::Reason(Reason::VerificationFailed))?;
        match lock.write(&bytes) {
            Ok(()) => {
                on_durable();
                Ok(())
            }
            Err(PlatformError::Io {
                operation: "sync_published_parent",
                ..
            }) => Err(ReplaceError::SyncUncertain),
            Err(_) => Err(ReplaceError::Reason(Reason::VerificationFailed)),
        }
    }
}

enum ReplaceError {
    Reason(Reason),
    SyncUncertain,
}

pub(crate) struct Controller {
    launch: Arc<Launch>,
    app: AppState,
    bridge: Arc<LiveNodeBridge>,
    inspect_handlers: Arc<Semaphore>,
    mutation_handlers: Arc<Semaphore>,
    inspect_fs: Arc<Semaphore>,
    mutation_fs: Arc<Semaphore>,
    mutation: Mutex<Option<control::Permit>>,
    decision: OnceLock<Installation>,
    socket_inode: OnceLock<(u64, u64)>,
    #[cfg(test)]
    before_publish: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(test)]
    before_current: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(test)]
    watchdog_waiting: tokio::sync::Notify,
    #[cfg(test)]
    watchdog_exited: tokio::sync::Notify,
}

impl Controller {
    pub fn new(
        launch: Arc<Launch>,
        app: AppState,
        bridge: Arc<LiveNodeBridge>,
    ) -> Result<Arc<Self>, StorageError> {
        let mut permit = None;
        if let Phase::Reopening { attempt_id } = launch.initial.phase {
            app.storage.freeze_admission(attempt_id)?;
            bridge.reopening(launch.initial.node_id());
            permit = Some(control::Permit::reopening(launch.initial.clone()));
        }
        Ok(Arc::new(Self {
            launch,
            app,
            bridge,
            inspect_handlers: Arc::new(Semaphore::new(3)),
            mutation_handlers: Arc::new(Semaphore::new(1)),
            inspect_fs: Arc::new(Semaphore::new(3)),
            mutation_fs: Arc::new(Semaphore::new(1)),
            mutation: Mutex::new(permit),
            decision: OnceLock::new(),
            socket_inode: OnceLock::new(),
            #[cfg(test)]
            before_publish: std::sync::Mutex::new(None),
            #[cfg(test)]
            before_current: std::sync::Mutex::new(None),
            #[cfg(test)]
            watchdog_waiting: tokio::sync::Notify::new(),
            #[cfg(test)]
            watchdog_exited: tokio::sync::Notify::new(),
        }))
    }

    pub(super) fn bind_hub_socket(
        &self,
    ) -> Result<std::os::unix::net::UnixListener, PlatformError> {
        let (socket, inode) = self.launch.dir.bind_socket("hub.sock")?;
        if self.socket_inode.set(inode).is_err() {
            return Err(PlatformError::LockFileChanged {
                path: self.launch.dir.root().join("hub.sock"),
            });
        }
        Ok(socket)
    }

    #[cfg(test)]
    pub(super) fn set_before_publish(&self, hook: impl FnOnce() + Send + 'static) {
        if let Ok(mut slot) = self.before_publish.lock() {
            *slot = Some(Box::new(hook));
        }
    }

    #[cfg(test)]
    pub(super) fn take_before_publish(&self) -> Option<Box<dyn FnOnce() + Send>> {
        self.before_publish
            .lock()
            .ok()
            .and_then(|mut slot| slot.take())
    }

    #[cfg(test)]
    pub(super) fn set_before_current(&self, hook: impl FnOnce() + Send + 'static) {
        if let Ok(mut slot) = self.before_current.lock() {
            *slot = Some(Box::new(hook));
        }
    }

    #[cfg(test)]
    pub(super) fn take_before_current(&self) -> Option<Box<dyn FnOnce() + Send>> {
        self.before_current
            .lock()
            .ok()
            .and_then(|mut slot| slot.take())
    }

    /// The HTTP client may have gone away in the middle of a mutation. Wait
    /// for that operation to finish before the writer can release hub.lock.
    pub async fn settle(&self) {
        self.app.stop();
        let _guard = self.mutation.lock().await;
    }

    pub fn before_unlock(&self, report: &ShutdownReport) -> Result<(), StorageError> {
        let Some(expected) = self.decision.get() else {
            return Ok(());
        };
        let Phase::StoppingHub { attempt_id } = expected.phase else {
            return Err(StorageError::IdentityMismatch);
        };
        let mut next = expected.clone();
        match report {
            ShutdownReport::Failed(_) => return Ok(()),
            ShutdownReport::Complete => next.last_failure = None,
            ShutdownReport::WalCheckpointIncomplete { .. } => {
                next.last_failure = Some(Reason::CheckpointIncomplete);
            }
        }
        next.phase = Phase::Stopped { attempt_id };
        let lock = self
            .launch
            .dir
            .lock()
            .map_err(|_| StorageError::QuiescenceUnknown)?;
        let current = self
            .launch
            .current(self.app.storage.lock_inode())
            .map_err(|_| StorageError::IdentityMismatch)?;
        if &current != expected {
            return Err(StorageError::QuiescenceUnknown);
        }
        let bytes = next.encode().map_err(|_| StorageError::QuiescenceUnknown)?;
        lock.write(&bytes)
            .map_err(|_| StorageError::QuiescenceUnknown)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
