//! Ownership of a Node launched from a private installation. All accesses
//! to the live registration and all transitions occur under node.lock.
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock, PoisonError},
};

use efferian_platform::{
    LocalDir, PlatformError, PrivateFs, ServiceLockState, verify_private_file_0600,
};
use efferian_protocol::{
    LocalId, NodeId,
    local::{HubPins, Installation, Phase, Registration},
};

use crate::{
    Error,
    storage::{self, Identity, LockedState},
};

pub(crate) type Launch = (PathBuf, LocalId);

pub(crate) const CONFLICT: Error = Error::Invalid("managed Node ownership conflict");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ManagedHub {
    pub launch_id: LocalId,
    pub lock_inode: (u64, u64),
    pub socket_inode: (u64, u64),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct HubPinState {
    lock_inode: Option<(u64, u64)>,
    confirmed_socket: Option<(LocalId, (u64, u64))>,
}

#[derive(Clone)]
pub(crate) struct Owner {
    pub dir: LocalDir,
    pub endpoint: String,
    pub pins: HubPins,
    pub work_root: PathBuf,
    installation: LocalId,
    launch: LocalId,
    enrolled: Arc<OnceLock<NodeId>>,
    pinned_hub: Arc<Mutex<HubPinState>>,
    lock_inode: (u64, u64),
}

impl Owner {
    pub fn acquire((root, launch): Launch) -> Result<(Self, LockedState), Error> {
        let dir = LocalDir::open(&root)?;
        let record = Installation::decode(&dir.read()?, &root).map_err(|_| CONFLICT)?;
        let enrolled = Arc::new(OnceLock::new());
        if let Some(node_id) = record.node_id() {
            let _ = enrolled.set(node_id);
        }
        let node = record.node.ok_or(CONFLICT)?;
        if node.launch_id != launch {
            return Err(CONFLICT);
        }
        dir.verify_service("node", &record.installation_id.to_string())?;
        let state = LockedState::acquire_managed(root.join("node"))?;
        let lock_inode = state.lock_inode()?;
        let owner = Self {
            dir,
            endpoint: record.endpoint,
            pins: record.hub.ok_or(CONFLICT)?,
            work_root: node.work_root,
            installation: record.installation_id,
            launch,
            enrolled,
            pinned_hub: Arc::new(Mutex::new(HubPinState::default())),
            lock_inode,
        };
        let work = PrivateFs::validate_path_within_roots(
            &owner.work_root,
            std::slice::from_ref(&owner.work_root),
            &[owner.config_dir()?.to_owned()],
            true,
        )?;
        if work.as_os_str() != owner.work_root.as_os_str() {
            return Err(CONFLICT);
        }
        let snapshot = owner.snapshot()?;
        if !allowed_start_phase(snapshot.phase, snapshot.node_id().is_some()) {
            return Err(CONFLICT);
        }
        owner.dir.sync()?;
        Ok((owner, state))
    }

    pub fn config_dir(&self) -> Result<&Path, Error> {
        self.dir.root().parent().ok_or(CONFLICT)
    }

    pub fn snapshot(&self) -> Result<Installation, Error> {
        LocalDir::open(self.dir.root())?;
        self.dir
            .verify_service_locked("node", &self.installation.to_string(), self.lock_inode)
            .map_err(|err| {
                if err.is_transient_io() {
                    Error::Platform(err)
                } else {
                    CONFLICT
                }
            })?;
        let state =
            Installation::decode(&self.dir.read()?, self.dir.root()).map_err(|_| CONFLICT)?;
        let node = state.node.as_ref().ok_or(CONFLICT)?;
        if state.installation_id != self.installation
            || state.endpoint != self.endpoint
            || state.hub != Some(self.pins)
            || node.launch_id != self.launch
            || node.work_root.as_os_str() != self.work_root.as_os_str()
            || self
                .enrolled
                .get()
                .is_some_and(|&id| state.node_id() != Some(id))
        {
            return Err(CONFLICT);
        }
        Ok(state)
    }

    pub fn inspect(&self, state: &LockedState, max_pages: u32) -> Result<Identity, Error> {
        let record = self.snapshot()?;
        // Even a read-only inspection can recover an interrupted staging
        // directory. Never run it for an unspent enrollment intent.
        if !allowed_start_phase(record.phase, record.node_id().is_some())
            || record.node.as_ref().ok_or(CONFLICT)?.registration == Registration::Enrolling
        {
            return Err(CONFLICT);
        }
        let identity = storage::inspect(state, max_pages)?;
        if record.node_id().is_some_and(|id| id != identity.node_id)
            || self.pins.hub_id != identity.hub_id
            || self.pins.history_id != identity.history_id
            || efferian_protocol::parse_hub_base_url(&self.endpoint, false).map_err(|_| CONFLICT)?
                != identity.hub_url
        {
            return Err(CONFLICT);
        }
        let node_dir = self.dir.root().join("node");
        verify_private_file_0600(&node_dir.join("node.sqlite3"))?;
        for sidecar in [
            "node.sqlite3-wal",
            "node.sqlite3-shm",
            "node.sqlite3-journal",
        ] {
            let path = node_dir.join(sidecar);
            match verify_private_file_0600(&path) {
                Ok(()) => {}
                Err(PlatformError::Io { source, .. })
                    if source.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(identity)
    }

    // Only the helper with the current launch ID can spend a ticket. A lost
    // response leaves Exchanging in place, even if a different Hub restarts.
    // The helper never removes `state.node`; proven refusals roll back to
    // Enrolling while holding `node.lock`, and only the coordinator holding
    // `local.lock` + `node.lock` clears Enrolling to `None`.
    pub fn register(
        &self,
        hub_launch: LocalId,
        verify_hub: Option<ManagedHub>,
        expected: Registration,
        next: Registration,
    ) -> Result<(), Error> {
        let lock = self.dir.lock()?;
        let mut state = self.snapshot()?;
        let node = state.node.as_mut().ok_or(CONFLICT)?;
        if state.hub_launch_id != hub_launch
            || state.phase != Phase::Open
            || node.registration != expected
        {
            return Err(CONFLICT);
        }
        if expected == Registration::Enrolling {
            let hub = verify_hub.ok_or(CONFLICT)?;
            if hub.launch_id != hub_launch {
                return Err(CONFLICT);
            }
            self.record_hub_lock(hub.lock_inode)?;
            match self
                .dir
                .check_service_lock("hub", &self.installation.to_string(), hub.lock_inode)
            {
                Ok(ServiceLockState::Locked) => {}
                Ok(ServiceLockState::Unlocked(shared_lock)) => {
                    let check = self.dir.check_socket_available("hub.sock").map_err(|err| {
                        if err.is_transient_io() {
                            Error::HubConnection
                        } else {
                            CONFLICT
                        }
                    });
                    drop(shared_lock);
                    check?;
                    return Err(Error::HubConnection);
                }
                Err(ref err) if err.is_transient_io() => return Err(Error::HubConnection),
                Err(_) => return Err(CONFLICT),
            }
            let (_, socket_inode) =
                self.dir
                    .verify_socket_with_inode("hub.sock")
                    .map_err(|err| {
                        if err.is_transient_io() {
                            Error::HubConnection
                        } else {
                            CONFLICT
                        }
                    })?;
            if socket_inode != hub.socket_inode {
                return Err(CONFLICT);
            }
            self.dir
                .check_staging_socket_available("hub.sock")
                .map_err(|err| {
                    if err.is_transient_io() {
                        Error::HubConnection
                    } else {
                        CONFLICT
                    }
                })?;
        }
        node.registration = next;
        lock.write(&state.encode().map_err(|_| CONFLICT)?)?;
        Ok(())
    }

    // An interrupted exchange is recoverable only with a full local pair
    // and a successful, pinned login using this exact registration.
    pub fn confirm_login(&self, hub_launch: LocalId, node_id: NodeId) -> Result<(), Error> {
        let state = self.snapshot()?;
        if state.hub_launch_id != hub_launch {
            return Err(CONFLICT);
        }
        if state.node_id() == Some(node_id) {
            if allowed_start_phase(state.phase, true) {
                let _ = self.enrolled.set(node_id);
                return Ok(());
            }
            return Err(CONFLICT);
        }
        if state.phase != Phase::Open {
            return Err(CONFLICT);
        }
        PrivateFs::sync_private_dir(&self.dir.root().join("node"))?;
        self.register(
            hub_launch,
            None,
            Registration::Exchanging,
            Registration::Enrolled { node_id },
        )?;
        let _ = self.enrolled.set(node_id);
        Ok(())
    }

    fn record_hub_lock(&self, inode: (u64, u64)) -> Result<(), Error> {
        let mut guard = self
            .pinned_hub
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(prev) = guard.lock_inode {
            if prev != inode {
                return Err(CONFLICT);
            }
        } else {
            guard.lock_inode = Some(inode);
        }
        Ok(())
    }

    fn probe_hub_lock(&self, registration: Registration) -> Result<(u64, u64), Error> {
        match self
            .dir
            .probe_service_lock_state("hub", &self.installation.to_string())
        {
            Ok((inode, ServiceLockState::Locked)) => {
                self.record_hub_lock(inode)?;
                Ok(inode)
            }
            Ok((inode, ServiceLockState::Unlocked(shared_lock))) => {
                if let Err(err) = self.record_hub_lock(inode) {
                    drop(shared_lock);
                    return Err(err);
                }
                let check = self.dir.check_socket_available("hub.sock");
                drop(shared_lock);
                match check {
                    Ok(()) => {}
                    Err(ref err) if err.is_transient_io() => return Err(Error::HubConnection),
                    Err(_) => return Err(CONFLICT),
                }
                if registration == Registration::Exchanging {
                    return Err(CONFLICT);
                }
                Err(Error::HubConnection)
            }
            Err(error) => Err(classify_hub_lock_error(error)),
        }
    }

    pub fn confirm_hub_socket(&self, hub: ManagedHub) -> Result<(), Error> {
        let mut guard = self
            .pinned_hub
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(prev_lock) = guard.lock_inode {
            if prev_lock != hub.lock_inode {
                return Err(CONFLICT);
            }
        } else {
            guard.lock_inode = Some(hub.lock_inode);
        }
        match guard.confirmed_socket {
            Some((prev_launch, prev_sock)) if prev_launch == hub.launch_id => {
                if prev_sock != hub.socket_inode {
                    return Err(CONFLICT);
                }
            }
            _ => {
                guard.confirmed_socket = Some((hub.launch_id, hub.socket_inode));
            }
        }
        Ok(())
    }

    pub fn check_hub(
        &self,
        node: Option<NodeId>,
        expected: Option<ManagedHub>,
    ) -> Result<(Installation, ManagedHub), Error> {
        self.check_hub_with(node, expected, || {})
    }

    fn check_hub_with(
        &self,
        node: Option<NodeId>,
        expected: Option<ManagedHub>,
        before_socket: impl FnOnce(),
    ) -> Result<(Installation, ManagedHub), Error> {
        let read_snapshot = || match self.snapshot() {
            Ok(state) => Ok(state),
            Err(Error::Platform(ref err)) if err.is_transient_io() => Err(Error::HubConnection),
            Err(error) => Err(error),
        };
        let state = read_snapshot()?;
        let registration = state.node.as_ref().ok_or(CONFLICT)?.registration;
        match (registration, node) {
            (Registration::Enrolling, None) | (Registration::Exchanging, Some(_)) => {}
            (Registration::Enrolled { node_id }, Some(expected_id)) if node_id == expected_id => {}
            _ => return Err(CONFLICT),
        }
        if !matches!(
            state.phase,
            Phase::Open | Phase::Checking { .. } | Phase::Frozen { .. } | Phase::Reopening { .. }
        ) {
            return Err(CONFLICT);
        }
        if let Some(prev) = expected {
            self.record_hub_lock(prev.lock_inode)?;
        }
        let hub_lock_inode = self.probe_hub_lock(registration)?;
        if expected.is_some_and(|prev| prev.launch_id != state.hub_launch_id) {
            return Err(Error::HubConnection);
        }
        let confirmed_socket = {
            let mut guard = self
                .pinned_hub
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match guard.confirmed_socket {
                Some((prev_launch, sock)) if prev_launch == state.hub_launch_id => Some(sock),
                Some(_) => {
                    guard.confirmed_socket = None;
                    None
                }
                None => None,
            }
        };
        before_socket();
        let (_, socket_inode) = match self.dir.verify_socket_with_inode("hub.sock") {
            Ok(verified) => verified,
            Err(PlatformError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                if expected.is_some() || confirmed_socket.is_some() {
                    self.probe_hub_lock(registration)?;
                    if read_snapshot()?.hub_launch_id != state.hub_launch_id {
                        return Err(Error::HubConnection);
                    }
                    return Err(CONFLICT);
                }
                return Err(Error::HubConnection);
            }
            Err(ref error) if error.is_transient_io() => return Err(Error::HubConnection),
            Err(error) => return Err(error.into()),
        };
        // Re-check local.json after reading hub.lock and hub.sock so a benign
        // Hub restart (which writes the new hub_launch_id before binding a new
        // hub.sock) never produces a torn (old_launch_id, new_socket_inode) pair.
        let after = read_snapshot()?;
        if after.hub_launch_id != state.hub_launch_id {
            return Err(Error::HubConnection);
        }
        if confirmed_socket.is_some_and(|pinned| pinned != socket_inode) {
            return Err(CONFLICT);
        }
        let managed_hub = ManagedHub {
            launch_id: state.hub_launch_id,
            lock_inode: hub_lock_inode,
            socket_inode,
        };
        Ok((after, managed_hub))
    }
}

fn classify_hub_lock_error(error: PlatformError) -> Error {
    if error.is_transient_io() {
        Error::HubConnection
    } else if matches!(error, PlatformError::LockFileChanged { .. }) {
        CONFLICT
    } else {
        error.into()
    }
}

fn allowed_start_phase(phase: Phase, enrolled: bool) -> bool {
    matches!(phase, Phase::Open | Phase::Reopening { .. })
        || (enrolled && matches!(phase, Phase::Checking { .. }))
}

#[cfg(test)]
mod tests {
    use std::os::unix::{fs::PermissionsExt, net::UnixListener as StdUnixListener};

    use efferian_platform::FileLock;
    use efferian_protocol::{API_CONTRACT_VERSION, HistoryId, HubId, local::LocalNode};

    use super::*;

    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn register_enrolling_requires_live_hub_inode_and_sockets()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = std::env::temp_dir().join(format!("efferian-node-reg-{}", LocalId::new()));
        let _cleanup = Cleanup(base.clone());
        let root = PrivateFs::ensure_private_dir(&base.join("cfg/local"))?;
        let hub_dir = PrivateFs::ensure_private_dir(&root.join("hub"))?;
        let node_dir = PrivateFs::ensure_private_dir(&root.join("node"))?;
        let work_root = PrivateFs::ensure_private_dir(&base.join("work"))?;
        for path in [
            root.join("state.lock"),
            root.join("local.lock"),
            hub_dir.join("hub.lock"),
            node_dir.join("node.lock"),
        ] {
            drop(FileLock::acquire_exclusive(&path)?);
        }
        let launch = LocalId::new();
        let hub_launch = LocalId::new();
        let state = Installation {
            version: API_CONTRACT_VERSION,
            root: root.clone(),
            endpoint: "http://127.0.0.1:4242".to_owned(),
            installation_id: LocalId::new(),
            hub_launch_id: hub_launch,
            hub: Some(HubPins {
                hub_id: HubId::new(),
                history_id: HistoryId::new(),
            }),
            node: Some(LocalNode {
                launch_id: launch,
                work_root,
                registration: Registration::Enrolling,
            }),
            phase: Phase::Open,
            last_failure: None,
        };
        for dir in [&hub_dir, &node_dir] {
            PrivateFs::write_private_file_atomic(
                dir,
                "managed",
                state.installation_id.to_string().as_bytes(),
            )?;
        }
        PrivateFs::write_private_file_atomic(&root, "local.json", &state.encode()?)?;
        let dir = LocalDir::open(&root)?;
        let hub_lock_path = hub_dir.join("hub.lock");
        let hub_lock = FileLock::acquire_existing(&hub_lock_path)?;
        let hub_lock_inode = hub_lock.inode()?;
        let hub_sock = dir.bind_socket("hub.sock")?.0;
        let (_, hub_socket_inode) = dir.verify_socket_with_inode("hub.sock")?;
        let mut managed_hub = ManagedHub {
            launch_id: hub_launch,
            lock_inode: hub_lock_inode,
            socket_inode: hub_socket_inode,
        };
        let (owner, _locked) = Owner::acquire((root.clone(), launch))?;

        // 1) Cleanly released original hub.lock with closed hub.sock (stale
        //    ECONNREFUSED socket file) -> HubConnection without Exchanging.
        drop(hub_sock);
        drop(hub_lock);
        assert!(matches!(
            owner.register(
                hub_launch,
                Some(managed_hub),
                Registration::Enrolling,
                Registration::Exchanging,
            ),
            Err(Error::HubConnection)
        ));
        assert_eq!(
            owner.snapshot()?.node.ok_or("node")?.registration,
            Registration::Enrolling
        );

        // 1b) Cleanly released original hub.lock WITH simultaneous stray .h.sock
        //     must report CONFLICT (never mask .h.sock as HubConnection).
        let hub_stage = root.join(".h.sock");
        let bound = StdUnixListener::bind(&hub_stage)?;
        std::fs::set_permissions(&hub_stage, std::fs::Permissions::from_mode(0o600))?;
        assert!(matches!(
            owner.register(
                hub_launch,
                Some(managed_hub),
                Registration::Enrolling,
                Registration::Exchanging,
            ),
            Err(Error::Invalid(_))
        ));
        assert_eq!(
            owner.snapshot()?.node.ok_or("node")?.registration,
            Registration::Enrolling
        );
        drop(bound);
        std::fs::remove_file(&hub_stage)?;

        // 1c) Cleanly released original hub.lock WITH a live foreign listener
        //     on hub.sock must report CONFLICT (never mask as HubConnection).
        let (_live_hub_sock, rebound_inode) = dir.bind_socket("hub.sock")?;
        managed_hub.socket_inode = rebound_inode;
        assert!(matches!(
            owner.register(
                hub_launch,
                Some(managed_hub),
                Registration::Enrolling,
                Registration::Exchanging,
            ),
            Err(Error::Invalid(_))
        ));
        assert_eq!(
            owner.snapshot()?.node.ok_or("node")?.registration,
            Registration::Enrolling
        );

        // 2) Foreign hub.lock inode with LOCK_EX -> CONFLICT without Exchanging.
        let hub_lock = FileLock::acquire_existing(&hub_lock_path)?;
        let backup = hub_dir.join(".hub.lock.bak");
        std::fs::rename(&hub_lock_path, &backup)?;
        let foreign_hub_lock = FileLock::acquire_exclusive(&hub_lock_path)?;
        assert!(matches!(
            owner.register(
                hub_launch,
                Some(managed_hub),
                Registration::Enrolling,
                Registration::Exchanging,
            ),
            Err(Error::Invalid(_))
        ));
        assert_eq!(
            owner.snapshot()?.node.ok_or("node")?.registration,
            Registration::Enrolling
        );
        drop(foreign_hub_lock);
        std::fs::remove_file(&hub_lock_path)?;
        std::fs::rename(&backup, &hub_lock_path)?;

        // 3) Stray .h.sock -> CONFLICT without Exchanging.
        let bound = StdUnixListener::bind(&hub_stage)?;
        std::fs::set_permissions(&hub_stage, std::fs::Permissions::from_mode(0o600))?;
        assert!(matches!(
            owner.register(
                hub_launch,
                Some(managed_hub),
                Registration::Enrolling,
                Registration::Exchanging,
            ),
            Err(Error::Invalid(_))
        ));
        drop(bound);
        std::fs::remove_file(&hub_stage)?;

        // 3b) Replacing hub.sock with a different 0600 UDS inode while keeping
        //     the original hub.lock -> CONFLICT without Exchanging.
        let hub_sock_path = root.join("hub.sock");
        let sock_backup = root.join(".hub.sock.bak");
        std::fs::rename(&hub_sock_path, &sock_backup)?;
        let foreign_sock = StdUnixListener::bind(&hub_sock_path)?;
        std::fs::set_permissions(&hub_sock_path, std::fs::Permissions::from_mode(0o600))?;
        assert!(matches!(
            owner.register(
                hub_launch,
                Some(managed_hub),
                Registration::Enrolling,
                Registration::Exchanging,
            ),
            Err(Error::Invalid(_))
        ));
        assert_eq!(
            owner.snapshot()?.node.ok_or("node")?.registration,
            Registration::Enrolling
        );
        drop(foreign_sock);
        std::fs::remove_file(&hub_sock_path)?;
        std::fs::rename(&sock_backup, &hub_sock_path)?;

        // 4) With live hub.lock and hub.sock inodes, Enrolling -> Exchanging
        //    succeeds, confirm_login pins enrolled across Owner clones (rejecting
        //    any rollback to Exchanging), and check_hub distinguishes unlocked
        //    foreign hub.lock replacement (CONFLICT) from hub_launch_id rotation.
        let owner_clone = owner.clone();
        owner.register(
            hub_launch,
            Some(managed_hub),
            Registration::Enrolling,
            Registration::Exchanging,
        )?;
        let node_id = NodeId::new();
        owner.confirm_login(hub_launch, node_id)?;
        assert_eq!(owner.snapshot()?.node_id(), Some(node_id));
        assert_eq!(owner_clone.snapshot()?.node_id(), Some(node_id));

        // Substituting hub.lock with an UNLOCKED foreign 0600 file must fail
        // check_hub with CONFLICT both before and after a hub_launch_id
        // rotation (hub.lock is an installation-wide invariant).
        drop(hub_lock);
        let retained_hub_lock = hub_dir.join("hub.lock.old");
        std::fs::rename(&hub_lock_path, &retained_hub_lock)?;
        drop(FileLock::acquire_exclusive(&hub_lock_path)?);
        assert!(matches!(
            owner.check_hub(Some(node_id), Some(managed_hub)),
            Err(Error::Invalid(_))
        ));

        // Even after hub_launch_id rotates, foreign hub.lock remains CONFLICT
        // for both pinned and unpinned check_hub calls.
        {
            let lock = dir.lock()?;
            let mut rotated = owner.snapshot()?;
            rotated.hub_launch_id = LocalId::new();
            lock.write(&rotated.encode()?)?;
        }
        assert!(matches!(
            owner.check_hub(Some(node_id), Some(managed_hub)),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            owner.check_hub(Some(node_id), None),
            Err(Error::Invalid(_))
        ));

        // Restoring the original hub.lock inode (with Hub cleanly stopped or
        // restarted under the new hub_launch_id) returns retryable
        // HubConnection rather than CONFLICT.
        std::fs::remove_file(&hub_lock_path)?;
        std::fs::rename(&retained_hub_lock, &hub_lock_path)?;
        drop(_live_hub_sock);
        assert!(matches!(
            owner.check_hub(Some(node_id), Some(managed_hub)),
            Err(Error::HubConnection)
        ));
        let _restarted_hub_lock = FileLock::acquire_existing(&hub_lock_path)?;
        assert!(matches!(
            owner.check_hub(Some(node_id), Some(managed_hub)),
            Err(Error::HubConnection)
        ));

        // Rolling local.json back to Exchanging after confirm_login must be
        // rejected even through an Owner clone captured before confirm_login.
        {
            let lock = dir.lock()?;
            let mut rolled_back = owner.snapshot()?;
            rolled_back.node.as_mut().ok_or("node")?.registration = Registration::Exchanging;
            lock.write(&rolled_back.encode()?)?;
        }
        assert!(matches!(owner_clone.snapshot(), Err(Error::Invalid(_))));
        Ok(())
    }

    #[test]
    fn check_hub_retries_torn_snapshot_within_single_call() -> Result<(), Box<dyn std::error::Error>>
    {
        let base = std::env::temp_dir().join(format!("efferian-node-torn-{}", LocalId::new()));
        let _cleanup = Cleanup(base.clone());
        let root = PrivateFs::ensure_private_dir(&base.join("cfg/local"))?;
        let hub_dir = PrivateFs::ensure_private_dir(&root.join("hub"))?;
        let node_dir = PrivateFs::ensure_private_dir(&root.join("node"))?;
        let work_root = PrivateFs::ensure_private_dir(&base.join("work"))?;
        for path in [
            root.join("state.lock"),
            root.join("local.lock"),
            hub_dir.join("hub.lock"),
            node_dir.join("node.lock"),
        ] {
            drop(FileLock::acquire_exclusive(&path)?);
        }
        let installation_id = LocalId::new();
        let hub_launch = LocalId::new();
        let node_launch = LocalId::new();
        let node_id = NodeId::new();
        PrivateFs::write_private_file_atomic(
            &hub_dir,
            "managed",
            installation_id.to_string().as_bytes(),
        )?;
        PrivateFs::write_private_file_atomic(
            &node_dir,
            "managed",
            installation_id.to_string().as_bytes(),
        )?;
        let dir = LocalDir::open(&root)?;
        let initial = Installation {
            version: API_CONTRACT_VERSION,
            installation_id,
            root: root.clone(),
            endpoint: "http://127.0.0.1:8080".into(),
            phase: Phase::Open,
            hub_launch_id: hub_launch,
            hub: Some(HubPins {
                hub_id: HubId::new(),
                history_id: HistoryId::new(),
            }),
            node: Some(LocalNode {
                work_root,
                launch_id: node_launch,
                registration: Registration::Enrolled { node_id },
            }),
            last_failure: None,
        };
        PrivateFs::write_private_file_atomic(&root, "local.json", &initial.encode()?)?;

        let hub_lock = FileLock::acquire_existing(&hub_dir.join("hub.lock"))?;
        let (hub_sock_v1, _) = dir.bind_socket("hub.sock")?;
        let (owner, _locked) = Owner::acquire((root.clone(), node_launch))?;
        let (_, managed_v1) = owner.check_hub(Some(node_id), None)?;
        assert_eq!(managed_v1.launch_id, hub_launch);

        // Simulate a benign Hub restart mid-check_hub: after the initial
        // snapshot (L1) and hub.lock check, rotate hub_launch_id -> L2 in
        // local.json and atomically replace hub.sock (S1 -> S2, retaining S1
        // so the kernel cannot reuse its inode).
        let sock_path = root.join("hub.sock");
        let retained_v1 = root.join("hub.sock.v1");
        let mut rotated_v2: Result<Option<StdUnixListener>, Box<dyn std::error::Error>> = Ok(None);
        let result = owner.check_hub_with(Some(node_id), None, || {
            rotated_v2 = (|| {
                let lock = dir.lock()?;
                let mut next = initial.clone();
                next.hub_launch_id = LocalId::new();
                lock.write(&next.encode()?)?;
                drop(lock);
                std::fs::rename(&sock_path, &retained_v1)?;
                Ok(Some(dir.bind_socket("hub.sock")?.0))
            })();
        });
        let rotated_v2_listener = rotated_v2?;
        assert!(
            matches!(result, Err(Error::HubConnection)),
            "torn (L1, K, S2) during check_hub(None) must retry via HubConnection"
        );
        let (_, managed_v2) = owner.check_hub(Some(node_id), None)?;
        assert_ne!(managed_v2.launch_id, hub_launch);
        assert_ne!(managed_v2.socket_inode, managed_v1.socket_inode);

        // Same torn transition when checking with an already-pinned ManagedHub:
        // must also return retryable HubConnection rather than CONFLICT.
        let retained_v2 = root.join("hub.sock.v2");
        let mut rotated_v3: Result<Option<StdUnixListener>, Box<dyn std::error::Error>> = Ok(None);
        let result_with_pin = owner.check_hub_with(Some(node_id), Some(managed_v2), || {
            rotated_v3 = (|| {
                let lock = dir.lock()?;
                let mut next = owner.snapshot()?;
                next.hub_launch_id = LocalId::new();
                lock.write(&next.encode()?)?;
                drop(lock);
                std::fs::rename(&sock_path, &retained_v2)?;
                Ok(Some(dir.bind_socket("hub.sock")?.0))
            })();
        });
        let rotated_v3_listener = rotated_v3?;
        assert!(
            matches!(result_with_pin, Err(Error::HubConnection)),
            "torn (L2, K, S3) during check_hub(Some(pin)) must retry via HubConnection"
        );

        // Once hub.sock is confirmed for the current launch_id, deleting or
        // substituting hub.sock while hub.lock stays locked and hub_launch_id
        // stays unchanged must fail check_hub(None) with CONFLICT, whereas
        // rotating hub_launch_id clears the old launch's pin cleanly.
        let (_, managed_v3) = owner.check_hub(Some(node_id), None)?;
        owner.confirm_hub_socket(managed_v3)?;
        let retained_v3 = root.join("hub.sock.v3");
        std::fs::rename(&sock_path, &retained_v3)?;
        assert!(matches!(
            owner.check_hub(Some(node_id), None),
            Err(Error::Invalid(_))
        ));
        let (foreign_sock, _) = dir.bind_socket("hub.sock")?;
        assert!(matches!(
            owner.check_hub(Some(node_id), None),
            Err(Error::Invalid(_))
        ));
        {
            let lock = dir.lock()?;
            let mut rotated = owner.snapshot()?;
            rotated.hub_launch_id = LocalId::new();
            lock.write(&rotated.encode()?)?;
        }
        let (_, managed_v4) = owner.check_hub(Some(node_id), None)?;
        assert_ne!(managed_v4.launch_id, managed_v3.launch_id);

        drop(foreign_sock);
        drop(rotated_v3_listener);
        drop(rotated_v2_listener);
        drop(hub_sock_v1);
        drop(hub_lock);
        let _ = std::fs::remove_file(&retained_v1);
        let _ = std::fs::remove_file(&retained_v2);
        let _ = std::fs::remove_file(&retained_v3);
        Ok(())
    }

    #[test]
    fn check_hub_pins_unlocked_lock_and_checks_sockets_under_lock_sh()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = std::env::temp_dir().join(format!("efferian-node-unlock-{}", LocalId::new()));
        let _cleanup = Cleanup(base.clone());
        let root = PrivateFs::ensure_private_dir(&base.join("cfg/local"))?;
        let hub_dir = PrivateFs::ensure_private_dir(&root.join("hub"))?;
        let node_dir = PrivateFs::ensure_private_dir(&root.join("node"))?;
        let work_root = PrivateFs::ensure_private_dir(&base.join("work"))?;
        for path in [
            root.join("state.lock"),
            root.join("local.lock"),
            hub_dir.join("hub.lock"),
            node_dir.join("node.lock"),
        ] {
            drop(FileLock::acquire_exclusive(&path)?);
        }
        let installation_id = LocalId::new();
        let hub_launch = LocalId::new();
        let node_launch = LocalId::new();
        let node_id = NodeId::new();
        for dir in [&hub_dir, &node_dir] {
            PrivateFs::write_private_file_atomic(
                dir,
                "managed",
                installation_id.to_string().as_bytes(),
            )?;
        }
        let initial = Installation {
            version: API_CONTRACT_VERSION,
            installation_id,
            root: root.clone(),
            endpoint: "http://127.0.0.1:8080".into(),
            phase: Phase::Open,
            hub_launch_id: hub_launch,
            hub: Some(HubPins {
                hub_id: HubId::new(),
                history_id: HistoryId::new(),
            }),
            node: Some(LocalNode {
                work_root,
                launch_id: node_launch,
                registration: Registration::Enrolled { node_id },
            }),
            last_failure: None,
        };
        PrivateFs::write_private_file_atomic(&root, "local.json", &initial.encode()?)?;
        let dir = LocalDir::open(&root)?;
        let (owner, _locked) = Owner::acquire((root.clone(), node_launch))?;

        // 1) First probe on cleanly unlocked hub.lock pins H1 and returns
        //    retryable HubConnection.
        assert!(matches!(
            owner.check_hub(Some(node_id), None),
            Err(Error::HubConnection)
        ));

        // 2) Occupied .h.sock or live hub.sock while hub.lock (H1) is unlocked
        //    must fail with CONFLICT under LOCK_SH.
        let hub_stage = root.join(".h.sock");
        let stage_listener = StdUnixListener::bind(&hub_stage)?;
        std::fs::set_permissions(&hub_stage, std::fs::Permissions::from_mode(0o600))?;
        assert!(matches!(
            owner.check_hub(Some(node_id), None),
            Err(Error::Invalid(_))
        ));
        drop(stage_listener);
        std::fs::remove_file(&hub_stage)?;

        let (foreign_hub_sock, _) = dir.bind_socket("hub.sock")?;
        assert!(matches!(
            owner.check_hub(Some(node_id), None),
            Err(Error::Invalid(_))
        ));
        drop(foreign_hub_sock);

        // 3) Swapping H1 -> foreign H2 after unlocked-first pin fails with
        //    CONFLICT even after hub_launch_id rotates.
        let hub_lock_path = hub_dir.join("hub.lock");
        let retained_hub_lock = hub_dir.join("hub.lock.old");
        std::fs::rename(&hub_lock_path, &retained_hub_lock)?;
        let _foreign_hub_lock = FileLock::acquire_exclusive(&hub_lock_path)?;
        {
            let lock = dir.lock()?;
            let mut rotated = owner.snapshot()?;
            rotated.hub_launch_id = LocalId::new();
            lock.write(&rotated.encode()?)?;
        }
        assert!(matches!(
            owner.check_hub(Some(node_id), None),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            classify_hub_lock_error(PlatformError::LockFileChanged {
                path: hub_lock_path.clone(),
            }),
            Error::Invalid(_)
        ));
        let _ = std::fs::remove_file(&retained_hub_lock);
        Ok(())
    }
}
