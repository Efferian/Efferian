use std::sync::Arc;

use efferian_protocol::{
    ExecuteResPayload, HubMode, MAX_OUTPUT_BYTES, NodeId, StoredResult, ToolDefinition,
};
use rusqlite::params;
use zeroize::{Zeroize, Zeroizing};

use crate::storage::{
    ReceiptOutcome, ReceiptWrite, StorageError, StorageHandle, WriteError, json,
    read_receipt_target,
};
use crate::vault::{ExecutionAad, Vault};

// The binary envelope bounds worst-case UTF-8 replacement expansion at 3x,
// including when every byte of a stream is invalid.
const RESULT_FORMAT: u8 = 2;
const MANAGED: u8 = 0;
const MAX_MANAGED_TEXT_BYTES: usize = 3 * MAX_OUTPUT_BYTES as usize;
const OFFLOAD_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum NodeReceiptError {
    #[error("receipt belongs to another installation history")]
    HistoryChanged,
    #[error("no execution matching the session and request key")]
    NotOwnedOrNotFound,
    #[error("node receipt payload violates protocol limits or invariants")]
    InvalidPayload,
    #[error("receipt could not be persisted")]
    Unavailable,
}

/// Seal a managed result using its original revision and the writer's
/// current-session fence.
pub(crate) async fn apply_node_result(
    storage: &StorageHandle,
    vault: &Arc<Vault>,
    node_id: NodeId,
    frame_epoch: u64,
    payload: ExecuteResPayload,
) -> Result<(), NodeReceiptError> {
    let request_key = payload.request_key;
    if request_key.origin_history_id != *storage.history_id() || storage.hub_mode() != HubMode::Live
    {
        return Err(NodeReceiptError::HistoryChanged);
    }
    let execution_id = payload.execution_id;
    let target = storage
        .read_snapshot(move |conn| -> Result<_, StorageError> {
            let Some(target) = read_receipt_target(conn, node_id, frame_epoch, execution_id, request_key)? else {
                return Ok(None);
            };
            // A delayed or repeated receipt cannot replace settled output.
            // Only a new result needs the exact revision's private budget.
            if target.state.is_terminal() {
                return Ok(Some((false, MAX_OUTPUT_BYTES)));
            }
            let definition: ToolDefinition = conn
                .prepare_cached(
                    "SELECT definition_json FROM tool_revisions WHERE tool_id = ?1 AND version = ?2",
                )?
                .query_row(params![target.tool_id.to_string(), target.tool_version], |row| json(row, 0))?;
            let limit = definition.spec.max_output_bytes()
                .ok_or(StorageError::InvalidDatabase("missing output budget for node action"))?;
            Ok(Some((true, limit)))
        })
        .await.map_err(|_| NodeReceiptError::Unavailable)?;
    let Some((store_output, max_output)) = target else {
        return Err(NodeReceiptError::NotOwnedOrNotFound);
    };
    let summary = payload
        .summary(None)
        .map_err(|_| NodeReceiptError::InvalidPayload)?;
    let terminal_state = payload.state;
    let result_truncated = payload.truncated;
    let prepared_result = prepare_managed_result(payload, max_output, store_output).await?;
    let sealed_result_blob = if let Some(plaintext) = prepared_result {
        let aad = ExecutionAad {
            execution_id,
            caller_principal_id: request_key.caller_principal_id,
        };
        Some(
            vault
                .seal_execution_async(aad, plaintext)
                .await
                .map_err(|_| NodeReceiptError::Unavailable)?,
        )
    } else {
        None
    };
    let outcome = storage
        .apply_receipt(ReceiptWrite {
            execution_id,
            request_key,
            node_id,
            frame_epoch,
            state: terminal_state,
            summary,
            sealed_result_blob,
            result_truncated,
        })
        .await
        .map_err(|error| match error {
            WriteError::Domain(_) => NodeReceiptError::InvalidPayload,
            WriteError::Storage(_)
            | WriteError::PreCommitAborted
            | WriteError::CommitOutcomeUnknown => NodeReceiptError::Unavailable,
        })?;
    match outcome {
        ReceiptOutcome::HistoryChanged => Err(NodeReceiptError::HistoryChanged),
        ReceiptOutcome::NotOwnedOrNotFound => Err(NodeReceiptError::NotOwnedOrNotFound),
        ReceiptOutcome::AppliedTerminal
        | ReceiptOutcome::AlreadyTerminalOwned
        | ReceiptOutcome::LateReceiptRecorded => Ok(()),
    }
}

async fn prepare_managed_result(
    mut payload: ExecuteResPayload,
    max_output: u32,
    store_output: bool,
) -> Result<Option<Zeroizing<Vec<u8>>>, NodeReceiptError> {
    // The payload crosses this function by value so encoded output can be
    // zeroized and freed before allocating the normalized UTF-8 plaintext.
    let encoded_bytes = payload
        .stdout_b64
        .as_ref()
        .map_or(0, String::len)
        .saturating_add(payload.stderr_b64.as_ref().map_or(0, String::len));
    let prepare = move || {
        let decoded = payload.decode_and_validate_output(max_output);
        let has_output = payload.stdout_b64.is_some()
            || payload.stderr_b64.is_some()
            || payload.exit_code.is_some()
            || payload.http_status.is_some();
        let exit_code = payload.exit_code;
        let http_status = payload.http_status;
        let discarded = payload.loss_reason.is_some();
        payload.stdout_b64.zeroize();
        payload.stderr_b64.zeroize();
        payload.error_message.zeroize();
        drop(payload);
        let decoded = decoded.map_err(|_| NodeReceiptError::InvalidPayload)?;
        if !store_output || discarded || !has_output {
            return Ok(None);
        }
        let stored = StoredResult::managed_from_bytes(
            &decoded.stdout,
            &decoded.stderr,
            exit_code,
            http_status,
            max_output,
        )
        .map_err(|_| NodeReceiptError::InvalidPayload)?;
        drop(decoded);
        encode_managed(stored).map(Some)
    };
    if encoded_bytes >= OFFLOAD_BYTES {
        tokio::task::spawn_blocking(prepare)
            .await
            .map_err(|_| NodeReceiptError::Unavailable)?
    } else {
        prepare()
    }
}

// Format byte, kind byte, flags, length-prefixed UTF-8 streams, then
// optional exit code and HTTP status. All integers are big-endian.
fn encode_managed(result: StoredResult) -> Result<Zeroizing<Vec<u8>>, NodeReceiptError> {
    let StoredResult::Managed {
        stdout,
        stderr,
        exit_code,
        http_status,
    } = result
    else {
        return Err(NodeReceiptError::Unavailable);
    };
    let stdout = Zeroizing::new(stdout);
    let stderr = Zeroizing::new(stderr);
    let bytes = stdout
        .len()
        .checked_add(stderr.len())
        .filter(|&len| len <= MAX_MANAGED_TEXT_BYTES)
        .ok_or(NodeReceiptError::Unavailable)?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(bytes + 17));
    let flags = u8::from(exit_code.is_some()) | (u8::from(http_status.is_some()) << 1);
    plaintext.extend_from_slice(&[RESULT_FORMAT, MANAGED, flags]);
    for stream in [&*stdout, &*stderr] {
        let len = u32::try_from(stream.len()).map_err(|_| NodeReceiptError::Unavailable)?;
        plaintext.extend_from_slice(&len.to_be_bytes());
        plaintext.extend_from_slice(stream.as_bytes());
    }
    if let Some(code) = exit_code {
        plaintext.extend_from_slice(&code.to_be_bytes());
    }
    if let Some(status) = http_status {
        plaintext.extend_from_slice(&status.to_be_bytes());
    }
    Ok(plaintext)
}
