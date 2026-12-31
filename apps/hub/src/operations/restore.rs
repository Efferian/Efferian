use std::fs;
use std::path::Path;

use efferian_platform::PrivateFs;
use efferian_protocol::{HistoryId, HubMode, validate_resource_name};
use rusqlite::{Connection, params};

use crate::storage::{
    self, StorageClock, StorageConfig, StorageError, StoragePressure, SystemStorageClock,
    WriteError,
};
use crate::vault::VaultKeys;

use super::output::{
    TokenOutputPlan, invalid_output, publish_private_file, require_no_sidecars, same_inode,
    sidecars,
};
use super::{MASTER_KEY, OperationError, path_io, preflight_init, read_master_key, seed_admin};

pub(crate) struct Restore<'a> {
    pub snapshot: &'a Path,
    pub master_key: &'a Path,
    pub state_dir: &'a Path,
    pub recovery_admin_name: &'a str,
    pub admin_token_out: &'a Path,
}

pub(crate) fn restore(
    args: Restore<'_>,
    config: &StorageConfig,
    max_active_tokens: usize,
) -> Result<(), OperationError> {
    validate_resource_name(args.recovery_admin_name)
        .map_err(|_| OperationError::InvalidPrincipalName)?;
    config.validate()?;
    if max_active_tokens == 0 {
        return Err(OperationError::InvalidTokenLimit);
    }
    let clock = SystemStorageClock::new()?;
    let master_key = read_master_key(args.master_key)?;
    let keys = VaultKeys::derive(master_key.clone())?;
    let snapshot = PrivateFs::open_private_file(args.snapshot)?;
    require_no_sidecars(args.snapshot)?;
    protect_snapshot(args.snapshot, args.state_dir)?;
    if args.admin_token_out != Path::new("-")
        && !same_entry(parent_dir(args.admin_token_out), args.state_dir, false)?
    {
        protect_snapshot(args.snapshot, args.admin_token_out)?;
    }

    // Only the creator of this directory may populate it. Never reuse a
    // partial installation, even if its process has already lost the lock.
    PrivateFs::create_exclusive_private_dir(args.state_dir)?;
    let mut lock = storage::acquire_state_lock(args.state_dir)?;
    let path = lock.path().to_owned();
    preflight_init(&path)?;
    let plan = TokenOutputPlan::preflight(&path, args.admin_token_out)?;
    if let TokenOutputPlan::File(target) = &plan {
        protect_snapshot(args.snapshot, &target.path)?;
    }
    let output = plan.reserve()?;
    let credential = storage::restore_staged(
        &mut lock,
        snapshot,
        keys.expected_hub_identity(),
        config,
        |conn, mode| {
            if mode != HubMode::Snapshot {
                return Err(OperationError::NotASnapshot);
            }
            check_headroom(conn, config)?;
            check_empty_installation(conn, args.recovery_admin_name)
        },
        |tx, original| {
            let now_ms = clock.wall_now_ms();
            begin_recovery(tx, original, now_ms)?;
            let credential = seed_admin(
                tx,
                &keys,
                args.recovery_admin_name,
                "recovery-bootstrap",
                now_ms,
            )?;
            check_headroom(tx, config)?;
            Ok(credential)
        },
        || publish_private_file(&path, MASTER_KEY, master_key.as_ref()),
    )
    .map_err(|error| match error {
        WriteError::Storage(StorageError::PublishedDurabilityUnknown(source)) => {
            OperationError::RestoreDurabilityUnknown(source)
        }
        other => other.into(),
    })?;
    // Release the exclusive state lock before writing the recovery credential
    // to stdout so a stalled stdout pipe cannot keep `hub.lock` held after
    // durable publication.
    drop(lock);
    output
        .write(&credential.secret)
        .map_err(|error| OperationError::RestoreOutput(Box::new(error)))
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

// Compare parent identities so aliases work even when the named entry
// (e.g. the new installation directory) does not exist yet.
fn same_entry(left: &Path, right: &Path, ignore_ascii_case: bool) -> Result<bool, OperationError> {
    let (Some(left_name), Some(right_name)) = (left.file_name(), right.file_name()) else {
        return Ok(false);
    };
    let names_match = if ignore_ascii_case {
        left_name
            .as_encoded_bytes()
            .eq_ignore_ascii_case(right_name.as_encoded_bytes())
    } else {
        left_name == right_name
    };
    if !names_match {
        return Ok(false);
    }
    let directory = |path: &Path| {
        fs::metadata(parent_dir(path))
            .map_err(|error| path_io("inspect parent directory", parent_dir(path), error))
    };
    Ok(same_inode(&directory(left)?, &directory(right)?))
}

fn protect_snapshot(snapshot: &Path, target: &Path) -> Result<(), OperationError> {
    for path in sidecars(snapshot) {
        if same_entry(&path, target, true)? {
            return Err(invalid_output(target, "reserved snapshot sidecar filename"));
        }
    }
    Ok(())
}

fn check_headroom(conn: &Connection, config: &StorageConfig) -> Result<(), OperationError> {
    if storage::storage_pressure(conn, config.max_page_count)? != StoragePressure::Normal {
        return Err(OperationError::InsufficientRestoreHeadroom);
    }
    Ok(())
}

fn check_empty_installation(conn: &Connection, admin_name: &str) -> Result<(), OperationError> {
    if conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM tools)
             OR EXISTS(SELECT 1 FROM tool_revisions)
             OR EXISTS(SELECT 1 FROM profiles)
             OR EXISTS(SELECT 1 FROM profile_editions)
             OR EXISTS(SELECT 1 FROM upstreams)
             OR EXISTS(SELECT 1 FROM accounts)
             OR EXISTS(SELECT 1 FROM account_bindings)
             OR EXISTS(SELECT 1 FROM executions)",
        [],
        |row| row.get::<_, bool>(0),
    )? {
        return Err(OperationError::PopulatedSnapshotUnsupported);
    }
    if conn
        .prepare("SELECT 1 FROM principals WHERE name = ?1")?
        .exists([admin_name])?
    {
        return Err(OperationError::RecoveryAdminNameConflict);
    }
    Ok(())
}

fn begin_recovery(
    conn: &Connection,
    original: HistoryId,
    now_ms: i64,
) -> Result<(), OperationError> {
    let mut history_id = HistoryId::new();
    while history_id == original {
        history_id = HistoryId::new();
    }
    storage::bump_access_revision(conn, now_ms)?;
    if conn.execute(
        "UPDATE hub_meta
         SET history_id = ?1, mode = 'recovery', history_floor_seq = events_head_seq
         WHERE id = 1",
        [history_id.to_string()],
    )? != 1
    {
        return Err(StorageError::InvalidDatabase("missing Hub identity").into());
    }
    for sql in [
        "UPDATE auth_tokens SET revoked_at_ms = ?1 WHERE revoked_at_ms IS NULL",
        "UPDATE node_enrollments SET revoked_at_ms = ?1
         WHERE consumed_at_ms IS NULL AND revoked_at_ms IS NULL",
        "UPDATE nodes SET revoked_at_ms = ?1, updated_at_ms = ?1 WHERE revoked_at_ms IS NULL",
        "UPDATE principals SET disabled_at_ms = ?1, updated_at_ms = ?1 WHERE disabled_at_ms IS NULL",
    ] {
        conn.execute(sql, params![now_ms])?;
    }
    conn.execute("DELETE FROM grants", [])?;
    Ok(())
}
