use std::{io, sync::Arc};

use efferian_protocol::{
    BodyTruncationReason, ExecuteResPayload, ExecutionDetail, ExecutionState, HubMode, IoMode,
    MAX_JSON_DEPTH, MAX_OUTPUT_BYTES, NodeId, OutputBudget, TerminalExecutionState, ToolKind,
    ZeroizingBytes, error_codes as code, validate_strict_json,
};
#[cfg(test)]
use efferian_protocol::{StoredResult, parse_strict_json};
use rusqlite::params;
use tokio::sync::Semaphore;

use crate::storage::{
    ReceiptOutcome, ReceiptWrite, StorageError, StorageHandle, WriteError, read_receipt_target,
    scalar,
};
use crate::vault::{ExecutionAad, Vault};

const RESULT_FORMAT: u8 = 2;
const OFFLOAD_BYTES: usize = crate::http::JSON_OFFLOAD_BYTES;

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

use NodeReceiptError::{InvalidPayload, Unavailable};

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Format {
    Text = b'T',
    Json = b'J',
    Http = b'H',
}

/// Only the exact stored revision may determine the output format and budgets.
#[derive(Clone, Copy)]
pub(super) struct OutputSpec {
    format: Format,
    pub(super) budget: OutputBudget,
    pub(super) runtime_ms: u64,
    pub(super) max_output_bytes: u32,
}

impl OutputSpec {
    pub(super) fn parse(kind: ToolKind, raw_definition: &str) -> Result<Self, ()> {
        #[derive(serde::Deserialize)]
        struct OutputProjection {
            spec: SpecProjection,
        }

        #[derive(serde::Deserialize)]
        struct SpecProjection {
            kind: ToolKind,
            #[serde(default)]
            io: Option<IoMode>,
            #[serde(default)]
            runtime_ms: Option<u64>,
            #[serde(default)]
            max_output_bytes: Option<u32>,
        }

        let projected: OutputProjection = serde_json::from_str(raw_definition).map_err(|_| ())?;
        let spec = projected.spec;
        let format = match (kind, spec.io) {
            (ToolKind::Command | ToolKind::Script, Some(IoMode::Json)) => Format::Json,
            (ToolKind::Command | ToolKind::Script, Some(IoMode::Text)) | (ToolKind::Ssh, None) => {
                Format::Text
            }
            (ToolKind::Http, None) => Format::Http,
            _ => return Err(()),
        };
        let runtime_ms = spec
            .runtime_ms
            .filter(|&ms| (1..=efferian_protocol::MAX_RUNTIME_MS).contains(&ms))
            .ok_or(())?;
        let max_output_bytes = spec.max_output_bytes.ok_or(())?;
        if kind != spec.kind
            || max_output_bytes > MAX_OUTPUT_BYTES
            || (format == Format::Json && max_output_bytes == 0)
        {
            return Err(());
        }
        Ok(Self {
            format,
            budget: OutputBudget::for_tool(kind, spec.io, max_output_bytes),
            runtime_ms,
            max_output_bytes,
        })
    }

    fn fits(self, stdout: &[u8], stderr: &[u8]) -> bool {
        stdout.len() <= self.budget.stdout_bytes as usize
            && stderr.len() <= self.budget.stderr_bytes as usize
    }
}

/// Seal against the pinned revision outside the writer. Only a committed
/// receipt that passed the writer's session fence authorizes an ACK.
pub(crate) async fn apply_node_result(
    storage: &StorageHandle,
    vault: &Arc<Vault>,
    cpu_offload: &Arc<Semaphore>,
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
    let raw_output = storage
        .read_snapshot(move |conn| -> Result<_, StorageError> {
            let Some(target) =
                read_receipt_target(conn, node_id, frame_epoch, execution_id, request_key)?
            else {
                return Ok(None);
            };
            // A delayed or repeated receipt cannot replace settled output.
            // Retired revisions need not be readable for an ACK.
            if target.state.is_terminal() {
                return Ok(Some(None));
            }
            let (kind, raw_def): (ToolKind, Option<String>) = conn
                .prepare_cached(
                    "SELECT t.kind,
                            CASE WHEN octet_length(r.definition_json) <= ?3
                                 THEN r.definition_json END
                     FROM tool_revisions r
                     JOIN tools t USING(tool_id)
                     WHERE r.tool_id = ?1 AND r.version = ?2",
                )?
                .query_row(
                    params![
                        target.tool_id.to_string(),
                        target.tool_version,
                        efferian_protocol::MAX_TOOL_DEFINITION_BYTES,
                    ],
                    |row| Ok((scalar(row, 0)?, row.get(1)?)),
                )?;
            let raw_def =
                raw_def.ok_or(StorageError::InvalidDatabase("oversized tool definition"))?;
            Ok(Some(Some((kind, raw_def))))
        })
        .await
        .map_err(|_| Unavailable)?
        .ok_or(NodeReceiptError::NotOwnedOrNotFound)?;
    let output = match raw_output {
        None => None,
        Some((kind, raw)) if raw.len() >= OFFLOAD_BYTES => {
            let permit = Arc::clone(cpu_offload)
                .acquire_owned()
                .await
                .map_err(|_| Unavailable)?;
            let parsed = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                OutputSpec::parse(kind, &raw)
            })
            .await
            .map_err(|_| Unavailable)?
            .map_err(|()| Unavailable)?;
            Some(parsed)
        }
        Some((kind, raw)) => Some(OutputSpec::parse(kind, &raw).map_err(|()| Unavailable)?),
    };
    let summary = payload.summary(None).map_err(|_| InvalidPayload)?;
    let terminal_state = payload.state;
    let aad = ExecutionAad {
        execution_id,
        caller_principal_id: request_key.caller_principal_id,
    };
    let sealed_result_blob =
        prepare_and_seal_result(payload, output, vault, aad, cpu_offload).await?;
    let outcome = storage
        .apply_receipt(ReceiptWrite {
            execution_id,
            request_key,
            node_id,
            frame_epoch,
            state: terminal_state,
            summary,
            sealed_result_blob,
        })
        .await
        .map_err(|error| match error {
            WriteError::Domain(_) => InvalidPayload,
            WriteError::Storage(_)
            | WriteError::PreCommitAborted
            | WriteError::CommitOutcomeUnknown => Unavailable,
        })?;
    match outcome {
        ReceiptOutcome::HistoryChanged => Err(NodeReceiptError::HistoryChanged),
        ReceiptOutcome::NotOwnedOrNotFound => Err(NodeReceiptError::NotOwnedOrNotFound),
        ReceiptOutcome::AppliedTerminal
        | ReceiptOutcome::AlreadyTerminalOwned
        | ReceiptOutcome::LateReceiptRecorded => Ok(()),
    }
}

fn prepare_result_sync(
    payload: ExecuteResPayload,
    output: Option<OutputSpec>,
) -> Result<Option<ZeroizingBytes>, NodeReceiptError> {
    let limit = output.map_or(MAX_OUTPUT_BYTES, |o| o.max_output_bytes);
    let decoded = payload
        .decode_and_validate_output(limit)
        .map_err(|_| InvalidPayload)?;
    let Some(output) = output else {
        return Ok(None);
    };
    let stdout = &decoded.stdout;
    let stderr = &decoded.stderr;
    if !output.fits(stdout, stderr) || !valid_outcome(output, &payload, stdout.len()) {
        return Err(InvalidPayload);
    }
    let has_value =
        output.format == Format::Json && payload.state == TerminalExecutionState::Succeeded;
    let lost = payload.loss_reason.is_some();
    drop(payload);
    if lost {
        return Ok(None);
    }
    if has_value {
        validate_strict_json(stdout).map_err(|_| InvalidPayload)?;
    }
    if stdout.is_empty() && stderr.is_empty() {
        return Ok(None);
    }
    Ok(Some(encode(output.format, has_value, stdout, stderr)))
}

async fn prepare_and_seal_result(
    payload: ExecuteResPayload,
    output: Option<OutputSpec>,
    vault: &Arc<Vault>,
    aad: ExecutionAad,
    cpu_offload: &Arc<Semaphore>,
) -> Result<Option<Vec<u8>>, NodeReceiptError> {
    let encoded_bytes = payload
        .stdout_b64
        .as_ref()
        .map_or(0, String::len)
        .saturating_add(payload.stderr_b64.as_ref().map_or(0, String::len));
    let vault = Arc::clone(vault);
    let work = move || -> Result<Option<Vec<u8>>, NodeReceiptError> {
        let Some(plaintext) = prepare_result_sync(payload, output)? else {
            return Ok(None);
        };
        let sealed = vault
            .seal_execution(&aad, &plaintext)
            .map_err(|_| Unavailable)?;
        Ok(Some(sealed))
    };
    if encoded_bytes >= OFFLOAD_BYTES {
        let permit = Arc::clone(cpu_offload)
            .acquire_owned()
            .await
            .map_err(|_| Unavailable)?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work()
        })
        .await
        .map_err(|_| Unavailable)?
    } else {
        work()
    }
}

// A Node can supply diagnostics but only codes tied to the observed outcome
// belong in the public summary. Wire validation has already checked loss flags.
fn valid_outcome(output: OutputSpec, result: &ExecuteResPayload, stdout_len: usize) -> bool {
    use TerminalExecutionState::{Cancelled, Failed, Succeeded, TimedOut, Unknown};
    let reason = result.error_code.as_deref();
    if !result.effect_may_have_occurred {
        return result.state == Failed
            && result.exit_code.is_none()
            && result.http_status.is_none()
            && result.stdout_b64.is_none()
            && result.stderr_b64.is_none()
            && !result.truncated
            && matches!(
                (output.format, reason),
                (
                    _,
                    Some(
                        code::NODE_BUSY
                            | code::NODE_INVALID_REQUEST
                            | code::NODE_SHUTTING_DOWN
                            | code::NODE_WS_BACKPRESSURE
                            | code::NODE_STORAGE_ERROR
                            | code::NODE_STORAGE_PRESSURE
                    )
                ) | (
                    Format::Http,
                    Some(
                        code::NODE_EGRESS_DENIED
                            | code::NODE_HTTP_CONNECT_FAILED
                            | code::CANCELLED
                            | code::NODE_REVOKED
                    )
                ) | (
                    Format::Text | Format::Json,
                    Some(code::NODE_POLICY_DENIED | code::NODE_SPAWN_FAILED)
                )
            );
    }
    if reason == Some(code::NODE_RESTARTED) {
        return true;
    }
    if output.format == Format::Http {
        return valid_http(result, stdout_len, output.budget.stdout_bytes);
    }
    let json = output.format == Format::Json;
    if result.http_status.is_some()
        || (json && result.state != Succeeded && result.stdout_b64.is_some())
    {
        return false;
    }
    match (result.state, reason) {
        (Succeeded, None) => result.exit_code == Some(0) && (!json || !result.stdout_truncated),
        (Failed, None) => result.exit_code.is_some_and(|value| value != 0),
        (Failed, Some(code::INVALID_OUTPUT | code::OUTPUT_TOO_LARGE)) => {
            json && result.exit_code == Some(0)
                && (reason != Some(code::OUTPUT_TOO_LARGE) || result.stdout_truncated)
        }
        (Failed, Some(code::INPUT_DELIVERY_FAILED)) => json,
        (Failed, Some(code::NODE_PROCESS_SIGNALED)) => result.exit_code.is_none(),
        (Failed, Some(code::NODE_SPAWN_FAILED)) => {
            result.exit_code.is_none()
                && result.stdout_b64.is_none()
                && result.stderr_b64.is_none()
                && !result.truncated
        }
        (Cancelled, None)
        | (TimedOut, Some(code::DEADLINE_EXCEEDED))
        | (Unknown, Some(code::NODE_PROCESS_CLEANUP_FAILED | code::NODE_SHUTTING_DOWN)) => true,
        _ => false,
    }
}

fn valid_http(result: &ExecuteResPayload, stdout_len: usize, budget: u32) -> bool {
    use TerminalExecutionState::{Failed, Succeeded, Unknown};
    if result.exit_code.is_some() || result.stderr_b64.is_some() || result.stderr_truncated {
        return false;
    }
    let reason = result.error_code.as_deref();
    let Some(status) = result.http_status else {
        return result.stdout_b64.is_none()
            && !result.truncated
            && matches!(
                (result.state, reason),
                (
                    Unknown,
                    Some(
                        code::NODE_HTTP_REQUEST_FAILED
                            | code::DEADLINE_EXCEEDED
                            | code::CANCELLED
                            | code::NODE_REVOKED
                            | code::NODE_SHUTTING_DOWN
                    )
                )
            );
    };
    if result.body_truncation_reason == Some(BodyTruncationReason::BodyLimit)
        && result.loss_reason.is_none()
        && stdout_len != budget as usize
    {
        return false;
    }
    match status {
        200..=299 => result.state == Succeeded && reason.is_none(),
        300..=999 => result.state == Failed && reason == Some(code::HTTP_STATUS),
        _ => false,
    }
}

// Format, kind, JSON presence, then two length-prefixed raw streams (big-endian).
// Keeping raw bytes through sealing bounds the plaintext at 1 MiB + 11 bytes.
fn encode(format: Format, has_value: bool, stdout: &[u8], stderr: &[u8]) -> ZeroizingBytes {
    let mut bytes = ZeroizingBytes::with_capacity(11 + stdout.len() + stderr.len());
    bytes.extend_from_slice(&[RESULT_FORMAT, format as u8, u8::from(has_value)]);
    for stream in [stdout, stderr] {
        bytes.extend_from_slice(&(stream.len() as u32).to_be_bytes());
        bytes.extend_from_slice(stream);
    }
    bytes
}

/// Zero-allocation RFC 8259 validator for already-sealed Vault `Format::Json`
/// blobs on the read path (`MAX_JSON_DEPTH`), returning the trimmed UTF-8 JSON
/// slice directly so callers can splice it without heap allocations or
/// duplicate UTF-8 scans. Full duplicate-key and exact-number checks run before
/// AEAD sealing in `prepare_result_sync`.
fn validate_single_json_value_no_alloc(bytes: &[u8]) -> Result<&str, ()> {
    fn skip_ws(bytes: &[u8], pos: &mut usize) {
        while let Some(&b) = bytes.get(*pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                *pos += 1;
            } else {
                break;
            }
        }
    }

    fn hex_u16(bytes: &[u8], pos: &mut usize) -> Result<u16, ()> {
        let mut out = 0u16;
        for _ in 0..4 {
            let b = *bytes.get(*pos).ok_or(())?;
            let nibble = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err(()),
            };
            out = (out << 4) | nibble;
            *pos += 1;
        }
        Ok(out)
    }

    fn scan_string(bytes: &[u8], pos: &mut usize) -> Result<(), ()> {
        if bytes.get(*pos) != Some(&b'"') {
            return Err(());
        }
        *pos += 1;
        while let Some(&b) = bytes.get(*pos) {
            match b {
                b'"' => {
                    *pos += 1;
                    return Ok(());
                }
                b'\\' => {
                    *pos += 1;
                    let esc = *bytes.get(*pos).ok_or(())?;
                    *pos += 1;
                    match esc {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                        b'u' => {
                            let code = hex_u16(bytes, pos)?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if bytes.get(*pos..*pos + 2) != Some(b"\\u") {
                                    return Err(());
                                }
                                *pos += 2;
                                let low = hex_u16(bytes, pos)?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(());
                                }
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(());
                            }
                        }
                        _ => return Err(()),
                    }
                }
                0x00..=0x1F => return Err(()),
                _ => *pos += 1,
            }
        }
        Err(())
    }

    fn scan_number(bytes: &[u8], pos: &mut usize) -> Result<(), ()> {
        if bytes.get(*pos) == Some(&b'-') {
            *pos += 1;
        }
        match bytes.get(*pos) {
            Some(b'0') => *pos += 1,
            Some(b'1'..=b'9') => {
                *pos += 1;
                while bytes.get(*pos).is_some_and(u8::is_ascii_digit) {
                    *pos += 1;
                }
            }
            _ => return Err(()),
        }
        if bytes.get(*pos) == Some(&b'.') {
            *pos += 1;
            if !bytes.get(*pos).is_some_and(u8::is_ascii_digit) {
                return Err(());
            }
            while bytes.get(*pos).is_some_and(u8::is_ascii_digit) {
                *pos += 1;
            }
        }
        if matches!(bytes.get(*pos), Some(b'e' | b'E')) {
            *pos += 1;
            if matches!(bytes.get(*pos), Some(b'+' | b'-')) {
                *pos += 1;
            }
            if !bytes.get(*pos).is_some_and(u8::is_ascii_digit) {
                return Err(());
            }
            while bytes.get(*pos).is_some_and(u8::is_ascii_digit) {
                *pos += 1;
            }
        }
        Ok(())
    }

    let text = std::str::from_utf8(bytes).map_err(|_| ())?;
    let mut pos = 0usize;
    let mut stack = [false; MAX_JSON_DEPTH];
    let mut depth = 0usize;

    skip_ws(bytes, &mut pos);
    let start = pos;
    let end;

    'value: loop {
        skip_ws(bytes, &mut pos);
        match bytes.get(pos) {
            Some(b'{') => {
                if depth == MAX_JSON_DEPTH {
                    return Err(());
                }
                pos += 1;
                skip_ws(bytes, &mut pos);
                if bytes.get(pos) == Some(&b'}') {
                    pos += 1;
                } else {
                    stack[depth] = true;
                    depth += 1;
                    scan_string(bytes, &mut pos)?;
                    skip_ws(bytes, &mut pos);
                    if bytes.get(pos) != Some(&b':') {
                        return Err(());
                    }
                    pos += 1;
                    continue 'value;
                }
            }
            Some(b'[') => {
                if depth == MAX_JSON_DEPTH {
                    return Err(());
                }
                pos += 1;
                skip_ws(bytes, &mut pos);
                if bytes.get(pos) == Some(&b']') {
                    pos += 1;
                } else {
                    stack[depth] = false;
                    depth += 1;
                    continue 'value;
                }
            }
            Some(b'"') => scan_string(bytes, &mut pos)?,
            Some(b't') => {
                if bytes.get(pos..pos + 4) != Some(b"true") {
                    return Err(());
                }
                pos += 4;
            }
            Some(b'f') => {
                if bytes.get(pos..pos + 5) != Some(b"false") {
                    return Err(());
                }
                pos += 5;
            }
            Some(b'n') => {
                if bytes.get(pos..pos + 4) != Some(b"null") {
                    return Err(());
                }
                pos += 4;
            }
            Some(b'-' | b'0'..=b'9') => scan_number(bytes, &mut pos)?,
            _ => return Err(()),
        }

        loop {
            let value_end = pos;
            skip_ws(bytes, &mut pos);
            if depth == 0 {
                end = value_end;
                break 'value;
            }
            if stack[depth - 1] {
                match bytes.get(pos) {
                    Some(b',') => {
                        pos += 1;
                        skip_ws(bytes, &mut pos);
                        scan_string(bytes, &mut pos)?;
                        skip_ws(bytes, &mut pos);
                        if bytes.get(pos) != Some(&b':') {
                            return Err(());
                        }
                        pos += 1;
                        continue 'value;
                    }
                    Some(b'}') => {
                        pos += 1;
                        depth -= 1;
                    }
                    _ => return Err(()),
                }
            } else {
                match bytes.get(pos) {
                    Some(b',') => {
                        pos += 1;
                        continue 'value;
                    }
                    Some(b']') => {
                        pos += 1;
                        depth -= 1;
                    }
                    _ => return Err(()),
                }
            }
        }
    }

    if pos == bytes.len() {
        Ok(&text[start..end])
    } else {
        Err(())
    }
}

struct ByteCounter(usize);

impl io::Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_add(buf.len())
            .ok_or_else(|| io::Error::other("serialized payload overflow"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Write arbitrary bytes as a JSON string with UTF-8 lossy replacement
/// (`\u{FFFD}` per invalid sequence), matching `String::from_utf8_lossy` +
/// `serde_json::to_writer` byte-for-byte without allocating an unzeroized
/// intermediate `String`.
fn write_json_lossy_bytes<W: io::Write>(writer: &mut W, bytes: &[u8]) -> io::Result<()> {
    writer.write_all(b"\"")?;
    for chunk in bytes.utf8_chunks() {
        write_json_escaped_str(writer, chunk.valid())?;
        if !chunk.invalid().is_empty() {
            writer.write_all("\u{FFFD}".as_bytes())?;
        }
    }
    writer.write_all(b"\"")
}

fn write_json_escaped_str<W: io::Write>(writer: &mut W, text: &str) -> io::Result<()> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let bytes = text.as_bytes();
    let mut start = 0usize;
    for (idx, &byte) in bytes.iter().enumerate() {
        let escaped: &[u8] = match byte {
            b'"' => br#"\""#,
            b'\\' => br#"\\"#,
            0x08 => br"\b",
            0x0c => br"\f",
            b'\n' => br"\n",
            b'\r' => br"\r",
            b'\t' => br"\t",
            0x00..=0x1f => {
                if start < idx {
                    writer.write_all(&bytes[start..idx])?;
                }
                let code = [
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[(byte >> 4) as usize],
                    HEX[(byte & 0x0f) as usize],
                ];
                writer.write_all(&code)?;
                start = idx + 1;
                continue;
            }
            _ => continue,
        };
        if start < idx {
            writer.write_all(&bytes[start..idx])?;
        }
        writer.write_all(escaped)?;
        start = idx + 1;
    }
    if start < bytes.len() {
        writer.write_all(&bytes[start..])?;
    }
    Ok(())
}

fn write_payload_suffix<W: io::Write>(
    writer: &mut W,
    format: Format,
    raw_json: Option<&str>,
    stdout: &[u8],
    stderr: &[u8],
) -> io::Result<()> {
    match format {
        Format::Text => {
            writer.write_all(br#","payload":{"kind":"text_streams","stdout":"#)?;
            write_json_lossy_bytes(writer, stdout)?;
            writer.write_all(br#","stderr":"#)?;
            write_json_lossy_bytes(writer, stderr)?;
            writer.write_all(b"}}")
        }
        Format::Http => {
            writer.write_all(br#","payload":{"kind":"http","body":"#)?;
            write_json_lossy_bytes(writer, stdout)?;
            writer.write_all(b"}}")
        }
        Format::Json => {
            if let Some(raw) = raw_json {
                writer.write_all(br#","payload":{"kind":"json_value_and_stderr","value":"#)?;
                writer.write_all(raw.as_bytes())?;
                writer.write_all(br#","stderr":"#)?;
            } else {
                writer.write_all(br#","payload":{"kind":"json_value_and_stderr","stderr":"#)?;
            }
            write_json_lossy_bytes(writer, stderr)?;
            writer.write_all(b"}}")
        }
    }
}

/// Validate and serialize an `ExecutionDetail` (whose `payload` must be `None`)
/// together with its decrypted `StoredResult` directly into a single exact-sized
/// `ZeroizingBytes` JSON buffer. Streams all text/stderr/body fields directly
/// via `utf8_chunks()` and splices validated `IoMode::Json` payloads without
/// building a `serde_json::Value` AST, allocating intermediate unzeroized
/// `String`s, or reallocating the `ZeroizingBytes` buffer after sensitive bytes
/// are written.
pub(super) fn serialize_detail_with_payload(
    detail: &ExecutionDetail,
    bytes: &[u8],
    output: OutputSpec,
    state: ExecutionState,
) -> Result<ZeroizingBytes, NodeReceiptError> {
    if detail.payload.is_some() {
        return Err(InvalidPayload);
    }
    let has_value = output.format == Format::Json && state == ExecutionState::Succeeded;
    let mut input = bytes
        .strip_prefix(&[RESULT_FORMAT, output.format as u8, u8::from(has_value)])
        .ok_or(InvalidPayload)?;
    let stdout = read_stream(&mut input)?;
    let stderr = read_stream(&mut input)?;
    if !input.is_empty() || !output.fits(stdout, stderr) {
        return Err(InvalidPayload);
    }

    let raw_json = if output.format == Format::Json && has_value {
        Some(validate_single_json_value_no_alloc(stdout).map_err(|()| InvalidPayload)?)
    } else if output.format == Format::Json && !stdout.is_empty() {
        return Err(InvalidPayload);
    } else {
        None
    };

    // `detail` holds only public execution metadata (`payload == None`).
    let prefix_vec = serde_json::to_vec(detail).map_err(|_| InvalidPayload)?;
    let prefix = prefix_vec.strip_suffix(b"}").ok_or(InvalidPayload)?;

    let mut counter = ByteCounter(0);
    write_payload_suffix(&mut counter, output.format, raw_json, stdout, stderr)
        .map_err(|_| InvalidPayload)?;
    let exact_len = prefix.len().checked_add(counter.0).ok_or(InvalidPayload)?;

    let mut buf = ZeroizingBytes::with_capacity(exact_len);
    buf.extend_from_slice(prefix);
    write_payload_suffix(&mut buf, output.format, raw_json, stdout, stderr)
        .map_err(|_| InvalidPayload)?;
    if buf.len() != exact_len {
        return Err(InvalidPayload);
    }
    Ok(buf)
}

#[cfg(test)]
pub(super) fn decode(
    bytes: &[u8],
    output: OutputSpec,
    state: ExecutionState,
) -> Result<StoredResult, NodeReceiptError> {
    let has_value = output.format == Format::Json && state == ExecutionState::Succeeded;
    let mut input = bytes
        .strip_prefix(&[RESULT_FORMAT, output.format as u8, u8::from(has_value)])
        .ok_or(InvalidPayload)?;
    let stdout = read_stream(&mut input)?;
    let stderr = read_stream(&mut input)?;
    if !input.is_empty() || !output.fits(stdout, stderr) {
        return Err(InvalidPayload);
    }
    let text = |raw: &[u8]| String::from_utf8_lossy(raw).into_owned();
    Ok(match output.format {
        Format::Text => StoredResult::TextStreams {
            stdout: text(stdout),
            stderr: text(stderr),
        },
        Format::Http => StoredResult::Http { body: text(stdout) },
        Format::Json => StoredResult::JsonValueAndStderr {
            value: if has_value {
                Some(parse_strict_json(stdout).map_err(|_| InvalidPayload)?)
            } else if stdout.is_empty() {
                None
            } else {
                return Err(InvalidPayload);
            },
            stderr: text(stderr),
        },
    })
}

fn read_stream<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], NodeReceiptError> {
    let (length, rest) = input.split_first_chunk::<4>().ok_or(InvalidPayload)?;
    let (bytes, remaining) = rest
        .split_at_checked(u32::from_be_bytes(*length) as usize)
        .ok_or(InvalidPayload)?;
    *input = remaining;
    Ok(bytes)
}

#[cfg(test)]
mod tests;
