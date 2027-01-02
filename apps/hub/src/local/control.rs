use std::{sync::Arc, time::Duration};

use efferian_platform::{FileLock, MonotonicClock, PlatformError, ServiceLockState};
use efferian_protocol::{
    HubMode, NodeId,
    local::{
        Admission, Control, ControlReply, ControlRequest, Installation, LocalId, NodePins, Phase,
        Reason, Service, SessionProof,
    },
};
use rusqlite::{OptionalExtension, params};
use tokio::{
    sync::{Semaphore, oneshot},
    task::spawn_blocking,
    time::{Instant, sleep, timeout_at},
};

use super::{Controller, ReplaceError, VERIFY_TIMEOUT};
use crate::{node_bridge::NodeDispatcher, operations::OperationError, storage::StorageError};

const LEASE: Duration = Duration::from_secs(30);
type Result<T> = std::result::Result<T, Reason>;
type Session = Option<(NodeId, u64)>;

/// An on-disk phase alone is insufficient authority to finish a shutdown.
/// Preserve the exact launches and session observed by this running owner.
pub(super) struct Permit {
    snapshot: Installation,
    _watchdog: Option<oneshot::Sender<()>>,
}

impl Permit {
    pub fn reopening(snapshot: Installation) -> Self {
        Self {
            snapshot,
            _watchdog: None,
        }
    }

    fn frozen_session(&self, state: &Installation) -> Result<Session> {
        let Phase::Frozen {
            attempt_id,
            session,
            ..
        } = self.snapshot.phase
        else {
            return Err(Reason::IdentityConflict);
        };
        if state.phase.attempt() != Some(attempt_id) || self.snapshot.node != state.node {
            return Err(Reason::IdentityConflict);
        }
        Ok(state.node_id().zip(session.map(|s| s.epoch)))
    }
}

fn now_ns() -> Result<u64> {
    Ok(MonotonicClock::now()
        .map_err(|_| Reason::VerificationFailed)?
        .as_nanos())
}

fn valid_until(expires_ns: u64) -> bool {
    now_ns().is_ok_and(|now| now < expires_ns)
}

async fn until<T>(deadline: Instant, work: impl Future<Output = Result<T>>) -> Result<T> {
    timeout_at(deadline, work)
        .await
        .map_err(|_| Reason::Timeout)?
}

pub(super) fn classify_platform(err: &PlatformError) -> Reason {
    if err.is_transient_io() {
        Reason::VerificationFailed
    } else {
        Reason::IdentityConflict
    }
}

pub(super) fn classify_current(err: &OperationError) -> Reason {
    match err {
        OperationError::Platform(platform) if platform.is_transient_io() => {
            Reason::VerificationFailed
        }
        _ => Reason::IdentityConflict,
    }
}

enum ReopenNodeCheck {
    Ready(Option<FileLock>),
    TransientIo,
    Failed(Reason),
}

impl Controller {
    fn verify_hub_sockets_raw(&self) -> std::result::Result<(), PlatformError> {
        let Some(expected_inode) = self.socket_inode.get().copied() else {
            return Err(PlatformError::LockFileChanged {
                path: self.launch.dir.root().join("hub.sock"),
            });
        };
        let (path, inode) = self.launch.dir.verify_socket_with_inode("hub.sock")?;
        if inode != expected_inode {
            return Err(PlatformError::LockFileChanged { path });
        }
        self.launch.dir.check_staging_socket_available("hub.sock")
    }

    fn lock_free_node_sidecar(
        &self,
        installation_id: &str,
    ) -> std::result::Result<FileLock, PlatformError> {
        match self
            .launch
            .dir
            .probe_service_lock_state("node", installation_id)?
        {
            (_, ServiceLockState::Locked) => Err(PlatformError::LockContended {
                path: self.launch.dir.root().join("node/node.lock"),
            }),
            (_, ServiceLockState::Unlocked(shared)) => Ok(shared),
        }
    }

    fn verify_reopen_node_ownership(
        &self,
        before: &Installation,
        expected_node_pins: Option<NodePins>,
    ) -> ReopenNodeCheck {
        let classify = |err: PlatformError| {
            if err.is_transient_io() {
                ReopenNodeCheck::TransientIo
            } else {
                ReopenNodeCheck::Failed(Reason::IdentityConflict)
            }
        };
        if before.node.is_some() {
            let Some(expected_pins) = expected_node_pins else {
                return ReopenNodeCheck::Failed(Reason::IdentityConflict);
            };
            let expected_lock = (expected_pins.lock.dev, expected_pins.lock.ino);
            match self.launch.dir.check_service_lock(
                "node",
                &before.installation_id.to_string(),
                expected_lock,
            ) {
                Ok(ServiceLockState::Locked) => {}
                Ok(ServiceLockState::Unlocked(shared_lock)) => {
                    let check = self.launch.dir.check_socket_available("node.sock");
                    drop(shared_lock);
                    if let Err(err) = check {
                        return classify(err);
                    }
                    return ReopenNodeCheck::Failed(Reason::NodeUnavailable);
                }
                Err(err) => return classify(err),
            }
            let (_, socket_inode) = match self.launch.dir.verify_socket_with_inode("node.sock") {
                Ok(verified) => verified,
                Err(err) => return classify(err),
            };
            if socket_inode != (expected_pins.socket.dev, expected_pins.socket.ino) {
                return ReopenNodeCheck::Failed(Reason::IdentityConflict);
            }
            if let Err(err) = self.launch.dir.check_staging_socket_available("node.sock") {
                return classify(err);
            }
            ReopenNodeCheck::Ready(None)
        } else {
            if expected_node_pins.is_some() {
                return ReopenNodeCheck::Failed(Reason::IdentityConflict);
            }
            // Re-acquire LOCK_SH on the current node.lock inode under
            // state.lock in a single sidecar open so replacing node.lock while
            // waiting on state.lock cannot hide LOCK_EX.
            let fresh = match self.lock_free_node_sidecar(&before.installation_id.to_string()) {
                Ok(lock) => lock,
                Err(err) => return classify(err),
            };
            if let Err(err) = self.launch.dir.check_socket_available("node.sock") {
                return classify(err);
            }
            ReopenNodeCheck::Ready(Some(fresh))
        }
    }

    pub(super) async fn execute(self: &Arc<Self>, request: ControlRequest) -> Result<ControlReply> {
        let deadline = Instant::now() + VERIFY_TIMEOUT;
        let mut lock = if request.command == Control::Inspect {
            None
        } else {
            let guard = timeout_at(deadline, self.mutation.lock())
                .await
                .map_err(|_| Reason::Timeout)?;
            if !self.app.is_accepting() {
                return Err(Reason::Unavailable);
            }
            Some(guard)
        };
        let fs_slots = if request.command == Control::Inspect {
            &self.inspect_fs
        } else {
            &self.mutation_fs
        };
        let mut state = self.current_in(fs_slots, deadline).await?;
        let identity = state
            .identity(Service::Hub)
            .map_err(|_| Reason::IdentityConflict)?;
        if identity != request.identity {
            return Err(Reason::IdentityConflict);
        }
        let mut error = None;
        if let Some(permit) = lock.as_deref_mut() {
            if !self.app.is_accepting() {
                return Err(Reason::Unavailable);
            }
            error = self
                .mutate(permit, &state, request.command, deadline)
                .await
                .err();
            state = match self.decision.get() {
                Some(stopping)
                    if error.is_none() && matches!(request.command, Control::Finish { .. }) =>
                {
                    stopping.clone()
                }
                _ if !self.app.is_accepting() => {
                    return Err(match error {
                        Some(Reason::IdentityConflict) => Reason::IdentityConflict,
                        _ => Reason::Unavailable,
                    });
                }
                _ => match self.current().await {
                    Ok(latest) => latest,
                    Err(current_err) => {
                        return Err(if error == Some(Reason::IdentityConflict) {
                            Reason::IdentityConflict
                        } else {
                            current_err
                        });
                    }
                },
            };
        }
        let ready = self.app.is_accepting() && self.app.storage.hub_mode() == HubMode::Live;
        let admission = if ready && self.app.storage.admission_open() {
            Admission::Open
        } else {
            Admission::Closed
        };
        Ok(ControlReply {
            identity: state
                .identity(Service::Hub)
                .map_err(|_| Reason::IdentityConflict)?,
            endpoint: state.endpoint.clone(),
            phase: state.phase,
            admission,
            reopen_required: matches!(state.phase, Phase::NodeStopped { attempt_id }
                if !self.app.storage.can_verify_freeze(attempt_id)),
            ready,
            epoch: state
                .node_id()
                .and_then(|id| self.bridge.ready_node(id))
                .map(|n| n.epoch),
            error,
        })
    }

    async fn current(self: &Arc<Self>) -> Result<Installation> {
        self.current_in(&self.mutation_fs, Instant::now() + VERIFY_TIMEOUT)
            .await
    }

    pub(super) async fn current_in(
        self: &Arc<Self>,
        fs_slots: &Arc<Semaphore>,
        deadline: Instant,
    ) -> Result<Installation> {
        let permit = timeout_at(deadline, Arc::clone(fs_slots).acquire_owned())
            .await
            .map_err(|_| Reason::Timeout)?
            .map_err(|_| Reason::Unavailable)?;
        #[cfg(test)]
        let hook = self.take_before_current();
        let this = Arc::clone(self);
        let lock_inode = self.app.storage.lock_inode();
        let read = spawn_blocking(move || {
            let _permit = permit;
            #[cfg(test)]
            if let Some(hook) = hook {
                hook();
            }
            let state = this
                .launch
                .current(lock_inode)
                .map_err(|err| classify_current(&err))?;
            this.verify_hub_sockets_raw()
                .map_err(|err| classify_platform(&err))?;
            Ok(state)
        });
        timeout_at(deadline, read)
            .await
            .map_err(|_| Reason::Timeout)?
            .map_err(|_| Reason::VerificationFailed)?
    }

    /// The sidecar, when needed, precedes state.lock. All I/O and waits for
    /// SQLite or the bridge have finished before taking either lock.
    async fn publish(
        self: &Arc<Self>,
        before: &Installation,
        next: &Installation,
        verify: impl FnOnce(&Self) -> bool + Send + 'static,
    ) -> Result<()> {
        self.publish_with(before, next, None, verify, |_| true, |_| {})
            .await
    }

    async fn publish_with(
        self: &Arc<Self>,
        before: &Installation,
        next: &Installation,
        expected_node_pins: Option<NodePins>,
        verify: impl FnOnce(&Self) -> bool + Send + 'static,
        reverify: impl Fn(&Self) -> bool + Send + 'static,
        on_durable: impl FnOnce(&Self) + Send + 'static,
    ) -> Result<()> {
        let fs_permit = Arc::clone(&self.mutation_fs)
            .acquire_owned()
            .await
            .map_err(|_| Reason::Unavailable)?;
        let this = Arc::clone(self);
        let before = before.clone();
        let next = next.clone();
        spawn_blocking(move || {
            let _fs_permit = fs_permit;
            let stopping = matches!(
                before.phase,
                Phase::StoppingNode { .. } | Phase::NodeStopped { .. }
            );
            let reopening = matches!(before.phase, Phase::Reopening { .. });
            let hub_only_node_free = before.node.is_none()
                && (reopening || matches!(next.phase, Phase::StoppingHub { .. }));
            if stopping {
                this.launch
                    .dir
                    .verify_service("node", &before.installation_id.to_string())
                    .map_err(|err| classify_platform(&err))?;
            }
            let mut stopping_inode = None;
            let sidecar = if stopping {
                match FileLock::acquire_existing_if_unowned(
                    &before.root.join("node/node.lock"),
                    Duration::from_millis(250),
                ) {
                    Ok(lock) => {
                        stopping_inode = Some(lock.inode().map_err(|err| classify_platform(&err))?);
                        Some(lock)
                    }
                    Err(PlatformError::LockContended { .. }) => {
                        return Err(Reason::NodeUnavailable);
                    }
                    Err(err) => return Err(classify_platform(&err)),
                }
            } else if hub_only_node_free {
                // Hold LOCK_SH (not LOCK_EX) across replace_with in a single
                // sidecar open so no outsider Node can acquire LOCK_EX while
                // concurrent `local status` and CLI retry probes (`LOCK_SH`)
                // do not see a false conflict.
                let lock = this
                    .lock_free_node_sidecar(&before.installation_id.to_string())
                    .map_err(|err| classify_platform(&err))?;
                Some(lock)
            } else {
                None
            };
            #[cfg(test)]
            if let Some(hook) = this.take_before_publish() {
                hook();
            }
            let mut current_sidecar = None;
            let mut on_durable = Some(on_durable);
            let result = this.launch.replace_with(
                this.app.storage.lock_inode(),
                &next,
                |current| {
                    if !this.app.is_accepting() {
                        return Err(Reason::Unavailable);
                    }
                    // Verify live and staging Hub sockets under state.lock
                    // before checking phase or deadlines so ownership conflicts
                    // are never masked as VerificationFailed or Timeout.
                    this.verify_hub_sockets_raw()
                        .map_err(|err| classify_platform(&err))?;
                    if current != &before {
                        return Err(Reason::VerificationFailed);
                    }
                    if let Some(node_lock_inode) = stopping_inode {
                        this.launch
                            .dir
                            .verify_service_locked(
                                "node",
                                &before.installation_id.to_string(),
                                node_lock_inode,
                            )
                            .and_then(|()| this.launch.dir.check_socket_available("node.sock"))
                            .map_err(|err| classify_platform(&err))?;
                    }
                    if reopening || hub_only_node_free {
                        match this.verify_reopen_node_ownership(&before, expected_node_pins) {
                            ReopenNodeCheck::Ready(lock) => current_sidecar = lock,
                            ReopenNodeCheck::TransientIo => {
                                return Err(Reason::VerificationFailed);
                            }
                            ReopenNodeCheck::Failed(reason) => return Err(reason),
                        }
                    }
                    if !verify(&this) {
                        return Err(Reason::VerificationFailed);
                    }
                    Ok(())
                },
                || {
                    if let Some(effect) = on_durable.take() {
                        effect(&this);
                    }
                },
            );
            drop(current_sidecar);
            drop(sidecar);
            match result {
                Ok(()) => Ok(()),
                // A failed freeze is explicitly revoked by the caller.
                // The other transitions need a durable record before their
                // effects (opening admission or stopping the Hub) can run.
                Err(ReplaceError::SyncUncertain) if !matches!(next.phase, Phase::Frozen { .. }) => {
                    this.confirm_publication_with(
                        &before,
                        &next,
                        expected_node_pins,
                        reverify,
                        |controller| {
                            if let Some(effect) = on_durable.take() {
                                effect(controller);
                            }
                        },
                    )
                }
                Err(ReplaceError::SyncUncertain) => Err(Reason::VerificationFailed),
                Err(ReplaceError::Reason(reason)) => Err(reason),
            }
        })
        .await
        .map_err(|_| Reason::VerificationFailed)?
    }

    // The rename is visible. Keep the existing mutation serialized while
    // the disk is unavailable, but let status, the writer and shutdown run.
    // Never hold state.lock or a service sidecar over the retry delay.
    #[cfg(test)]
    pub(super) fn confirm_publication(&self, proposed: &Installation) -> Result<()> {
        self.confirm_publication_with(&self.launch.initial, proposed, None, |_| true, |_| {})
    }

    #[cfg(test)]
    pub(super) fn confirm_publication_for(
        &self,
        before: &Installation,
        proposed: &Installation,
        expected_node_pins: Option<NodePins>,
        reverify: impl Fn(&Self) -> bool,
        on_durable: impl FnOnce(&Self),
    ) -> Result<()> {
        self.confirm_publication_with(before, proposed, expected_node_pins, reverify, on_durable)
    }

    fn confirm_publication_with(
        &self,
        before: &Installation,
        proposed: &Installation,
        expected_node_pins: Option<NodePins>,
        reverify: impl Fn(&Self) -> bool,
        on_durable: impl FnOnce(&Self),
    ) -> Result<()> {
        let mut on_durable = Some(on_durable);
        let stopping_hub = matches!(proposed.phase, Phase::StoppingHub { .. });
        let reopening = matches!(before.phase, Phase::Reopening { .. });
        while self.app.is_accepting() {
            // Keep `state.lock` and any `node.lock` guard strictly inside this
            // match arm so both always drop before the retry sleep below.
            let outcome = match self.launch.dir.lock() {
                Ok(_lock) => (|| -> Option<Result<()>> {
                    let current = match self.launch.current(self.app.storage.lock_inode()) {
                        Ok(current) => current,
                        Err(OperationError::Platform(ref err)) if err.is_transient_io() => {
                            return None;
                        }
                        Err(_) => {
                            // Ownership is permanently lost after a visible
                            // rename: stop without setting `decision` so
                            // before_unlock does not publish Stopped and Hub
                            // never remains stranded in split-brain.
                            self.app.stop();
                            return Some(Err(Reason::IdentityConflict));
                        }
                    };
                    let compatible = match proposed.phase {
                        Phase::Open
                            if matches!(before.phase, Phase::Checking { .. })
                                && self.app.storage.admission_open() =>
                        {
                            current.phase == Phase::Open
                                && proposed.node_id().is_none_or(|id| {
                                    current.node_id() == Some(id)
                                        && current.node.as_ref().map(|n| &n.work_root)
                                            == proposed.node.as_ref().map(|n| &n.work_root)
                                })
                        }
                        Phase::Reopening { .. } => {
                            current.phase == proposed.phase
                                && current.last_failure == proposed.last_failure
                                && current
                                    .node
                                    .as_ref()
                                    .zip(proposed.node.as_ref())
                                    .is_some_and(|(cur, prop)| {
                                        cur.registration == prop.registration
                                            && cur.work_root == prop.work_root
                                            && before
                                                .node
                                                .as_ref()
                                                .is_none_or(|prev| cur.launch_id != prev.launch_id)
                                    })
                        }
                        _ => current == *proposed,
                    };
                    if !compatible {
                        if reopening || stopping_hub || !self.app.storage.admission_open() {
                            self.app.stop();
                        }
                        return Some(Err(Reason::IdentityConflict));
                    }
                    if !stopping_hub {
                        match self.verify_hub_sockets_raw() {
                            Ok(()) => {}
                            Err(ref err) if err.is_transient_io() => return None,
                            Err(_) => {
                                self.app.stop();
                                return Some(Err(Reason::IdentityConflict));
                            }
                        }
                    }
                    let _node_lock = if reopening {
                        let lock =
                            match self.verify_reopen_node_ownership(before, expected_node_pins) {
                                ReopenNodeCheck::Ready(lock) => lock,
                                ReopenNodeCheck::TransientIo => return None,
                                ReopenNodeCheck::Failed(reason) => {
                                    self.app.stop();
                                    return Some(Err(reason));
                                }
                            };
                        if !reverify(self) {
                            self.app.stop();
                            return Some(Err(Reason::NodeUnavailable));
                        }
                        lock
                    } else {
                        if !reverify(self) {
                            self.app.stop();
                            return Some(Err(Reason::VerificationFailed));
                        }
                        None
                    };
                    match self.launch.dir.sync() {
                        Ok(()) => {
                            if let Some(effect) = on_durable.take() {
                                effect(self);
                            }
                            Some(Ok(()))
                        }
                        Err(ref err) if err.is_transient_io() => None,
                        Err(_) => {
                            self.app.stop();
                            Some(Err(Reason::IdentityConflict))
                        }
                    }
                })(),
                Err(ref err)
                    if err.is_transient_io()
                        || matches!(err, PlatformError::LockContended { .. }) =>
                {
                    None
                }
                Err(_) => {
                    self.app.stop();
                    Some(Err(Reason::IdentityConflict))
                }
            };
            if let Some(result) = outcome {
                return result;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        Err(Reason::Unavailable)
    }

    async fn mutate(
        self: &Arc<Self>,
        permit: &mut Option<Permit>,
        state: &Installation,
        command: Control,
        deadline: Instant,
    ) -> Result<()> {
        match command {
            Control::Freeze { expected } if expected == state.phase && permit.is_none() => {
                self.freeze(permit, state, deadline).await
            }
            Control::AbortCheck { expected, reason } if expected == state.phase => {
                self.abort(permit, state, reason).await
            }
            Control::BeginReopen {
                expected,
                new_attempt,
                new_launch,
            } if expected == state.phase => {
                self.begin_reopen(permit, state, new_attempt, new_launch, deadline)
                    .await
            }
            Control::CompleteReopen {
                expected,
                epoch,
                node_launch,
                node_pins,
            } if expected == state.phase
                && state.node.as_ref().map(|n| n.launch_id) == node_launch =>
            {
                self.complete_reopen(permit, state, epoch, node_pins, deadline)
                    .await
            }
            Control::Finish { expected }
                if expected == state.phase
                    && matches!(
                        expected,
                        Phase::NodeStopped { .. } | Phase::Frozen { session: None, .. }
                    ) =>
            {
                let proof = permit.as_ref().ok_or(Reason::IdentityConflict)?;
                let result = self.finish(proof, state, deadline).await;
                if let Err(reason) = result
                    && reason != Reason::IdentityConflict
                    && self.app.is_accepting()
                    && matches!(expected, Phase::Frozen { .. })
                {
                    self.abort(permit, state, reason).await?;
                }
                result
            }
            _ => Err(Reason::IdentityConflict),
        }
    }

    /// The mailbox fence admits no new exchange, but a previous one may
    /// already have entered the writer. Compare both snapshots to the same
    /// registry epoch so that a rotation cannot silently change the target.
    pub(super) async fn verify_session(&self, session: Session) -> Result<()> {
        let hub = self.launch.initial.hub.ok_or(Reason::IdentityConflict)?;
        self.app
            .storage
            .read_control_snapshot(move |conn| {
                let live_hub: bool = conn
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM hub_meta h
                     WHERE h.id=1 AND h.mode='live' AND h.hub_id=?1 AND h.history_id=?2)",
                        params![hub.hub_id.to_string(), hub.history_id.to_string()],
                        |row| row.get(0),
                    )
                    .map_err(StorageError::from)?;
                if !live_hub {
                    return Ok(Err(Reason::IdentityConflict));
                }
                let Some((node, expected_epoch)) = session else {
                    return Ok(Ok(()));
                };
                let actual_epoch: Option<i64> = conn
                    .query_row(
                        "SELECT session_epoch FROM nodes
                     WHERE node_id=?1 AND history_id=?2
                     AND revoked_at_ms IS NULL AND managed_by_principal_id IS NULL",
                        params![node.to_string(), hub.history_id.to_string()],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(StorageError::from)?;
                match actual_epoch {
                    None => Ok(Err(Reason::IdentityConflict)),
                    Some(epoch) if u64::try_from(epoch).ok() != Some(expected_epoch) => {
                        Ok(Err(Reason::NodeUnavailable))
                    }
                    Some(_) => Ok(Ok(())),
                }
            })
            .await
            .map_err(|_: StorageError| Reason::VerificationFailed)?
    }

    async fn idle_writer(&self, attempt: LocalId) -> Result<()> {
        match self.app.storage.verify_quiescent(attempt).await {
            Ok(true) => Ok(()),
            Ok(false) => Err(Reason::Busy),
            Err(_) => Err(Reason::VerificationFailed),
        }
    }

    async fn proof(&self, state: &Installation, attempt: LocalId) -> Result<Option<SessionProof>> {
        let session = state
            .node_id()
            .map(|id| {
                self.bridge
                    .ready_node(id)
                    .map(|node| (id, node.epoch))
                    .ok_or(Reason::NodeUnavailable)
            })
            .transpose()?;
        self.verify_session(session).await?;
        self.idle_writer(attempt).await?;
        let enqueued = self.bridge.freeze(session)?;
        self.verify_session(session).await?;
        Ok(session
            .zip(enqueued)
            .map(|((_, epoch), enqueued)| SessionProof { epoch, enqueued }))
    }

    pub(super) async fn freeze(
        self: &Arc<Self>,
        permit: &mut Option<Permit>,
        state: &Installation,
        deadline: Instant,
    ) -> Result<()> {
        let Phase::Checking { attempt_id } = state.phase else {
            return Err(Reason::IdentityConflict);
        };
        let expires_ns = MonotonicClock::now()
            .map_err(|_| Reason::VerificationFailed)?
            .checked_add(LEASE)
            .ok_or(Reason::VerificationFailed)?
            .as_nanos();
        // A delayed request must not even close the mailbox for another
        // attempt. Keep the compare and the synchronous fence together.
        let fs_permit = timeout_at(deadline, Arc::clone(&self.mutation_fs).acquire_owned())
            .await
            .map_err(|_| Reason::Timeout)?
            .map_err(|_| Reason::Unavailable)?;
        let this = Arc::clone(self);
        let checking = state.clone();
        spawn_blocking(move || {
            let _fs_permit = fs_permit;
            let _guard = this.launch.dir.lock().map_err(|err| {
                if err.is_transient_io() || matches!(err, PlatformError::LockContended { .. }) {
                    Reason::VerificationFailed
                } else {
                    Reason::IdentityConflict
                }
            })?;
            if !this.app.is_accepting() {
                return Err(Reason::Unavailable);
            }
            if Instant::now() >= deadline {
                return Err(Reason::Timeout);
            }
            let current = this
                .launch
                .current(this.app.storage.lock_inode())
                .map_err(|err| classify_current(&err))?;
            this.verify_hub_sockets_raw()
                .map_err(|err| classify_platform(&err))?;
            if current != checking {
                return Err(Reason::IdentityConflict);
            }
            this.app
                .storage
                .freeze_admission(attempt_id)
                .map_err(|_| Reason::VerificationFailed)
        })
        .await
        .map_err(|_| Reason::VerificationFailed)??;
        *permit = Some(self.watch(state.clone(), expires_ns));
        let mut proposed = None;
        let check = async {
            let session = until(deadline, self.proof(state, attempt_id)).await?;
            let expected = state.node_id().zip(session.map(|s| s.epoch));
            let mut next = state.clone();
            next.phase = Phase::Frozen {
                attempt_id,
                expires_ns,
                session,
            };
            proposed = Some(next.clone());
            self.publish(state, &next, move |this| {
                Instant::now() < deadline
                    && valid_until(expires_ns)
                    && this.app.storage.verified_freeze(attempt_id)
                    && this.bridge.unchanged(expected)
            })
            .await?;
            *permit = Some(self.watch(next, expires_ns));
            Ok(())
        }
        .await;
        if let Err(reason) = check {
            let preserve_conflict = |err: Reason| {
                if reason == Reason::IdentityConflict {
                    Reason::IdentityConflict
                } else {
                    err
                }
            };
            if !self.app.is_accepting() {
                return Err(preserve_conflict(Reason::Unavailable));
            }
            // A directory sync error may leave the new value visible. Keep the
            // Frozen permit aligned with disk so a concurrent Node stop can
            // still finish or reopen and a stranded Frozen keeps session_lost.
            let observed = self.current().await.map_err(preserve_conflict)?;
            if !self.app.is_accepting() {
                return Err(preserve_conflict(Reason::Unavailable));
            }
            if observed.phase.attempt() == Some(attempt_id) {
                match observed.phase {
                    Phase::Checking { .. } => {
                        self.abort(permit, &observed, reason)
                            .await
                            .map_err(preserve_conflict)?;
                    }
                    Phase::Frozen { .. } => {
                        *permit = Some(self.watch(observed.clone(), expires_ns));
                        self.abort(permit, &observed, reason)
                            .await
                            .map_err(preserve_conflict)?;
                    }
                    Phase::StoppingNode { .. } | Phase::NodeStopped { .. } => {
                        if let Some(frozen) = proposed {
                            *permit = Some(Permit::reopening(frozen));
                        }
                    }
                    _ => {}
                }
            }
        }
        check
    }

    async fn abort(
        self: &Arc<Self>,
        permit: &mut Option<Permit>,
        state: &Installation,
        reason: Reason,
    ) -> Result<()> {
        let (Phase::Checking { attempt_id } | Phase::Frozen { attempt_id, .. }) = state.phase
        else {
            return Err(Reason::IdentityConflict);
        };
        if let Some(proof) = permit.as_ref() {
            if proof.snapshot.phase.attempt() != Some(attempt_id)
                || proof.snapshot.node != state.node
            {
                return Err(Reason::IdentityConflict);
            }
        } else if !matches!(state.phase, Phase::Checking { .. })
            || !self.app.storage.admission_open()
        {
            return Err(Reason::IdentityConflict);
        }
        let mut next = state.clone();
        next.phase = Phase::Open;
        next.last_failure = Some(reason);
        self.publish_with(
            state,
            &next,
            None,
            |_| true,
            |_| true,
            move |this| this.resume_in_memory(attempt_id),
        )
        .await?;
        if !self.app.storage.admission_open() {
            return Err(Reason::VerificationFailed);
        }
        *permit = None;
        Ok(())
    }

    fn resume_in_memory(&self, attempt: LocalId) {
        // Allow dispatch before permitting new work in the next generation.
        self.bridge.resume();
        if !self.app.storage.admission_open() {
            let _ = self.app.storage.resume_admission(attempt);
        }
    }

    /// The owner, not the CLI or request future, expires preliminary checks.
    /// The same state.lock CAS decides a race with the Node's stop decision.
    pub(super) fn watch(self: &Arc<Self>, snapshot: Installation, expires_ns: u64) -> Permit {
        let (cancel, mut canceled) = oneshot::channel();
        let owner = Arc::downgrade(self);
        let mut stopped = self.app.shutdown_receiver();
        let bridge = Arc::clone(&self.bridge);
        let storage = self.app.storage.clone();
        let phase = snapshot.phase;
        let node = snapshot.node_id();
        tokio::spawn(async move {
            let lost = async {
                if let (
                    Phase::Frozen {
                        session: Some(session),
                        ..
                    },
                    Some(id),
                ) = (phase, node)
                {
                    bridge.session_lost(id, session.epoch).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            let invalidated = async {
                if let Phase::Frozen { attempt_id, .. } = phase {
                    storage.freeze_invalidated(attempt_id).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            let expired = async {
                while let Ok(now) = now_ns() {
                    if now >= expires_ns {
                        return;
                    }
                    // The system clock also advances during suspend.
                    sleep(Duration::from_nanos(expires_ns - now).min(Duration::from_secs(1))).await;
                }
            };
            let reason = tokio::select! {
                _ = stopped.changed() => return,
                _ = &mut canceled => return,
                () = lost => Reason::NodeUnavailable,
                () = invalidated => Reason::VerificationFailed,
                () = expired => Reason::Timeout,
            };
            // A contended state.lock must not strand the gate after the
            // coordinator is gone. Recheck ownership and the decision before
            // every retry, including after an uncertain directory sync.
            #[cfg(test)]
            if let Some(this) = owner.upgrade() {
                this.watchdog_waiting.notify_one();
            }
            while let Some(this) = owner.upgrade() {
                let mut permit = this.mutation.lock().await;
                if !this.app.is_accepting() {
                    #[cfg(test)]
                    this.watchdog_exited.notify_one();
                    return;
                }
                let state = match this.current().await {
                    Ok(state) => state,
                    Err(_) => {
                        if !this.app.is_accepting()
                            || permit
                                .as_ref()
                                .and_then(|entry| entry.snapshot.phase.attempt())
                                != phase.attempt()
                        {
                            return;
                        }
                        drop(permit);
                        tokio::select! {
                            _ = stopped.changed() => return,
                            _ = &mut canceled => return,
                            () = sleep(Duration::from_secs(1)) => continue,
                        }
                    }
                };
                if !this.app.is_accepting()
                    || state.phase.attempt() != phase.attempt()
                    || !matches!(state.phase, Phase::Checking { .. } | Phase::Frozen { .. })
                {
                    return;
                }
                if this.abort(&mut permit, &state, reason).await != Err(Reason::VerificationFailed)
                {
                    return;
                }
                drop(permit);
                tokio::select! {
                    _ = stopped.changed() => return,
                    _ = &mut canceled => return,
                    () = sleep(Duration::from_secs(1)) => {}
                }
            }
        });
        Permit {
            snapshot,
            _watchdog: Some(cancel),
        }
    }

    /// The socket task may still be recording disconnect after the Node
    /// releases its sidecar. Never infer absence from the socket alone.
    async fn wait_disconnected(&self) -> Result<()> {
        while !self.bridge.idle() {
            if !self.app.is_accepting() {
                return Err(Reason::Unavailable);
            }
            sleep(Duration::from_millis(10)).await;
        }
        Ok(())
    }

    async fn begin_reopen(
        self: &Arc<Self>,
        permit: &mut Option<Permit>,
        state: &Installation,
        new_attempt: LocalId,
        new_launch: LocalId,
        deadline: Instant,
    ) -> Result<()> {
        let (Phase::StoppingNode { attempt_id } | Phase::NodeStopped { attempt_id }) = state.phase
        else {
            return Err(Reason::IdentityConflict);
        };
        let session = permit
            .as_ref()
            .ok_or(Reason::IdentityConflict)?
            .frozen_session(state)?;
        let mut next = state.clone();
        let node = next.node.as_mut().ok_or(Reason::IdentityConflict)?;
        if attempt_id == new_attempt || node.launch_id == new_launch || session.is_none() {
            return Err(Reason::IdentityConflict);
        }
        node.launch_id = new_launch;
        next.phase = Phase::Reopening {
            attempt_id: new_attempt,
        };
        until(deadline, self.wait_disconnected()).await?;
        until(deadline, self.verify_session(session)).await?;
        let next_node_id = next.node_id();
        self.publish_with(
            state,
            &next,
            None,
            move |this| {
                Instant::now() < deadline
                    && this.bridge.idle()
                    && this.app.storage.is_frozen(attempt_id)
            },
            move |this| this.bridge.idle() && this.app.storage.is_frozen(attempt_id),
            move |this| {
                if this
                    .app
                    .storage
                    .refreeze_admission(attempt_id, new_attempt)
                    .is_ok()
                {
                    this.bridge.reopening(next_node_id);
                }
            },
        )
        .await?;
        if !self.app.storage.is_frozen(new_attempt) {
            return Err(Reason::VerificationFailed);
        }
        *permit = Some(Permit::reopening(next));
        Ok(())
    }

    async fn complete_reopen(
        self: &Arc<Self>,
        permit: &mut Option<Permit>,
        state: &Installation,
        epoch: Option<u64>,
        node_pins: Option<NodePins>,
        deadline: Instant,
    ) -> Result<()> {
        let Phase::Reopening { attempt_id } = state.phase else {
            return Err(Reason::IdentityConflict);
        };
        let saved = &permit.as_ref().ok_or(Reason::IdentityConflict)?.snapshot;
        if saved.phase != state.phase
            || saved.node_id() != state.node_id()
            || saved.node.as_ref().map(|n| (&n.work_root, n.registration))
                != state.node.as_ref().map(|n| (&n.work_root, n.registration))
            || state.node_id().is_some() != epoch.is_some()
            || state.node_id().is_some() != node_pins.is_some()
        {
            return Err(Reason::IdentityConflict);
        }
        let expected = state.node_id().zip(epoch);
        until(deadline, self.verify_session(expected)).await?;
        self.bridge.verify_reopen(expected)?;
        let mut next = state.clone();
        next.phase = Phase::Open;
        let result = self
            .publish_with(
                state,
                &next,
                node_pins,
                move |this| {
                    Instant::now() < deadline
                        && this.bridge.unchanged_reopen(expected)
                        && this.app.storage.is_frozen(attempt_id)
                },
                move |this| {
                    this.bridge.unchanged_reopen(expected) && this.app.storage.is_frozen(attempt_id)
                },
                move |this| this.resume_in_memory(attempt_id),
            )
            .await;
        if result.is_err() {
            self.bridge.reopening(state.node_id());
        }
        result?;
        if !self.app.storage.admission_open() {
            return Err(Reason::VerificationFailed);
        }
        *permit = None;
        Ok(())
    }

    async fn finish(
        self: &Arc<Self>,
        permit: &Permit,
        state: &Installation,
        deadline: Instant,
    ) -> Result<()> {
        let session = permit.frozen_session(state)?;
        let (attempt_id, expiry) = match state.phase {
            Phase::Frozen {
                attempt_id,
                expires_ns,
                session: None,
            } if state == &permit.snapshot && session.is_none() => {
                if !valid_until(expires_ns) {
                    return Err(Reason::Timeout);
                }
                (attempt_id, Some(expires_ns))
            }
            Phase::NodeStopped { attempt_id } if session.is_some() => {
                until(deadline, self.wait_disconnected()).await?;
                (attempt_id, None)
            }
            _ => return Err(Reason::IdentityConflict),
        };
        until(deadline, self.idle_writer(attempt_id)).await?;
        until(deadline, self.verify_session(session)).await?;
        let mut next = state.clone();
        next.phase = Phase::StoppingHub { attempt_id };
        self.publish(state, &next, move |this| {
            Instant::now() < deadline
                && expiry.is_none_or(valid_until)
                && this.app.storage.verified_freeze(attempt_id)
                && this.bridge.idle()
        })
        .await
        .map_err(|reason| {
            if reason == Reason::VerificationFailed && expiry.is_some_and(|e| !valid_until(e)) {
                Reason::Timeout
            } else {
                reason
            }
        })?;
        self.decision
            .set(next)
            .map_err(|_| Reason::VerificationFailed)?;
        // The supervisor owns the drain and marker. Waiting for the HTTP
        // response here would make graceful shutdown wait on itself.
        self.app.stop();
        Ok(())
    }
}
