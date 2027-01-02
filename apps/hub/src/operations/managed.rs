//! The bootstrap helper, not its parent, pins the new database while it
//! still owns hub.lock. A retry can only adopt that exact publication.

use std::{
    io::Read as _,
    path::{Path, PathBuf},
    sync::Arc,
};

use efferian_platform::{
    PrivateFs, open_private_file_0600, read_private_file_0600, verify_private_file_0600,
};
use efferian_protocol::local::{HubPins, Installation, LocalId, Phase};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    local::Launch,
    storage::{
        LockedStateDir, OpenMode, OpenedDb, StorageClock, StorageConfig, SystemStorageClock,
    },
    vault::{
        Vault, VaultKeys,
        auth::{ParsedBearer, authenticate_api},
    },
};

use super::{
    DATABASE, MASTER_KEY, OperationError, SIDECARS, STAGING_DIR, absent, bootstrap, open_locked,
    publish_private_file, read_master_key,
};

pub(super) const MARKER: &str = "managed";
pub(super) const BINDING: &str = "identity.json";

pub(super) fn lock_standalone(path: &Path) -> Result<LockedStateDir, OperationError> {
    // The standalone lock operation creates a missing sidecar. Do not repair
    // a damaged installation as a side effect of rejecting a manual launch.
    ensure_standalone(path)?;
    let lock = crate::storage::acquire_state_lock(path)?;
    ensure_standalone(lock.path())?;
    Ok(lock)
}

fn ensure_standalone(path: &Path) -> Result<(), OperationError> {
    if !absent(&path.join(MARKER))? || !absent(&path.join(BINDING))? {
        return Err(OperationError::ManagedDirectory);
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    version: u32,
    installation_id: LocalId,
    root: PathBuf,
    endpoint: String,
    hub: HubPins,
}

impl Binding {
    fn new(state: &Installation, hub: HubPins) -> Self {
        Self {
            version: state.version,
            installation_id: state.installation_id,
            root: state.root.clone(),
            endpoint: state.endpoint.clone(),
            hub,
        }
    }

    fn encode(&self) -> Result<Vec<u8>, OperationError> {
        serde_json::to_vec(self).map_err(|_| OperationError::ManagedState)
    }

    fn verify(path: &Path, state: &Installation) -> Result<HubPins, OperationError> {
        let path = path.join(BINDING);
        let bytes =
            read_private_file_0600(&path, 2048).map_err(|_| OperationError::ManagedState)?;
        let binding: Self =
            serde_json::from_slice(&bytes).map_err(|_| OperationError::ManagedState)?;
        if Self::new(state, binding.hub).encode()? != bytes
            || state.hub.is_some_and(|pins| binding.hub != pins)
        {
            return Err(OperationError::ManagedState);
        }
        Ok(binding.hub)
    }
}

fn require_owner_file(path: &Path) -> Result<(), OperationError> {
    verify_private_file_0600(path).map_err(|_| OperationError::ManagedState)
}

fn inspect_files(path: &Path) -> Result<(), OperationError> {
    for name in [MASTER_KEY, DATABASE] {
        require_owner_file(&path.join(name))?;
    }
    for name in SIDECARS {
        let sidecar = path.join(name);
        if !absent(&sidecar)? {
            require_owner_file(&sidecar)?;
        }
    }
    Ok(())
}

pub(crate) fn init_managed(
    launch: Launch,
    admin_name: &str,
    out: &Path,
    config: &StorageConfig,
) -> Result<(), OperationError> {
    let initial = &launch.initial;
    if initial.phase != Phase::Initializing
        || admin_name != "admin"
        || out != initial.root.join("owner.token")
    {
        return Err(OperationError::ManagedState);
    }
    let path = initial.root.join("hub");
    let mut lock = LockedStateDir::managed(path.clone(), None)?;
    let lock_inode = lock.lock_inode()?;
    launch.check_start(lock_inode)?;
    let pins = if absent(&path.join(BINDING))? {
        // No local installation files may predate this creation attempt.
        if !absent(&path.join(STAGING_DIR))? {
            return Err(OperationError::ManagedState);
        }
        let (output, credential, pins) = bootstrap(&mut lock, admin_name, out, config, |pins| {
            publish_private_file(&path, BINDING, &Binding::new(initial, pins).encode()?)
        })?;
        output
            .write(&credential.secret)
            .map_err(|error| OperationError::InitOutput(Box::new(error)))?;
        pins
    } else {
        // The helper may have exited after publishing the token but before
        // committing local.json. Authenticate it against the original seed.
        inspect_files(&path)?;
        let pins = Binding::verify(&path, initial)?;
        let keys = VaultKeys::derive(read_master_key(&path.join(MASTER_KEY))?)?;
        let reader = lock.bootstrap_reader(&keys.expected_hub_identity(), pins, config)?;
        const OWNER_TOKEN_LIMIT: u64 = 512;
        let file = open_private_file_0600(out).map_err(|_| OperationError::ManagedState)?;
        let mut bytes = Zeroizing::new(Vec::with_capacity((OWNER_TOKEN_LIMIT + 2) as usize));
        file.take(OWNER_TOKEN_LIMIT + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| OperationError::ManagedState)?;
        if bytes.len() as u64 > OWNER_TOKEN_LIMIT {
            return Err(OperationError::ManagedState);
        }
        let token = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|line| line.strip_suffix('\n'))
            .ok_or(OperationError::ManagedState)?;
        let proof = authenticate_api(
            &keys.bind_hub(pins.hub_id),
            &reader,
            ParsedBearer::from_token(token)?,
            SystemStorageClock::new()?.wall_now_ms(),
        )?;
        let seed: bool = reader.query_row(
            "SELECT count(*) = 1 AND min(token_id) = ?1 AND min(label) = 'bootstrap' FROM auth_tokens",
            [proof.credential.id().to_string()],
            |row| row.get(0),
        )?;
        if !proof.is_global_admin() || !seed {
            return Err(OperationError::ManagedState);
        }
        PrivateFs::sync_private_dir(&path)?;
        pins
    };
    let mut next = initial.clone();
    next.hub = Some(pins);
    next.phase = Phase::Open;
    launch.replace(lock_inode, initial, &next)
}

pub(crate) fn open_managed(
    launch: &Launch,
    config: &StorageConfig,
    clock: Arc<dyn StorageClock>,
) -> Result<(OpenedDb, Arc<Vault>), OperationError> {
    let state = &launch.initial;
    if !matches!(state.phase, Phase::Open | Phase::Reopening { .. }) || state.hub.is_none() {
        return Err(OperationError::ManagedState);
    }
    let lock = LockedStateDir::managed(state.root.join("hub"), state.hub)?;
    launch.check_start(lock.lock_inode()?)?;
    inspect_files(lock.path())?;
    Binding::verify(lock.path(), state)?;
    open_locked(lock, OpenMode::Serve, config, clock)
}
