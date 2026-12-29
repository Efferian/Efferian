use std::{borrow::Cow, collections::BTreeMap, fmt};

use base64::{display::Base64Display, engine::general_purpose::STANDARD};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::IgnoredAny};

use crate::{
    BodyTruncationReason, ExecutionId, ExecutionSummary, HistoryId, HubId, MAX_OUTPUT_BYTES,
    NodeId, OutputLossReason, PlatformOs, RequestKey, ResolvedAction, SecretString,
    TerminalExecutionState, ValidationError, ZeroizingBytes,
    result::{DecodedOutput, check_output_lengths, decode_output, validate_terminal_summary},
    wire::{BoundedJsonError, deserialize_object, encode_json, strict_struct, zeroize_string},
};

pub const BRIDGE_PROTOCOL_VERSION: u32 = 2;
pub const RECEIPT_DELIVERY_MS: i64 = 86_400_000;

/// The Hub starts its deadline at acceptance. Node reserves the same interval
/// from its own start time before the additional receipt delivery window.
pub fn execution_deadline_ms(started_ms: i64, runtime_ms: u64) -> i64 {
    started_ms
        .saturating_add_unsigned(runtime_ms)
        .saturating_add(30_000)
}

pub const MAX_BRIDGE_FRAME_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_ROSTER_CWD_ROOTS: usize = 64;
pub const MAX_ROSTER_CWD_ROOT_BYTES: usize = 8 * 1024;
pub const MAX_NODE_CONCURRENT_EXECUTIONS: u32 = 1024;

pub const BRIDGE_CLOSE_SUPERSEDED: u16 = 4001;
pub const BRIDGE_CLOSE_EPOCH_MISMATCH: u16 = 4002;
pub const BRIDGE_CLOSE_NODE_REVOKED: u16 = 4003;
pub const BRIDGE_CLOSE_HISTORY_CHANGED: u16 = 4004;
pub const BRIDGE_CLOSE_INCOMPATIBLE_PROTOCOL: u16 = 4005;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BridgeReceiver {
    Hub,
    Node,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BridgeCodecError {
    #[error("bridge frame exceeds the byte limit")]
    FrameTooLarge,
    #[error("invalid bridge frame")]
    InvalidFrame,
    #[error("unsupported bridge version {0}")]
    UnsupportedVersion(u32),
    #[error("bridge frame {0:?} is invalid for receiver {1:?}")]
    WrongDirection(BridgeKind, BridgeReceiver),
    #[error("bridge hello epoch does not match the envelope")]
    EpochMismatch,
    #[error(transparent)]
    Validation(#[from] ValidationError),
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct HelloAckPayload {
        pub hub_id: HubId,
        pub history_id: HistoryId,
        pub node_id: NodeId,
        pub session_epoch: u64,
    }
}

strict_struct! {
    #[derive(Clone, PartialEq, Eq)]
    pub struct ExecuteReqPayload {
        pub execution_id: ExecutionId,
        pub request_key: RequestKey,
        pub action: ResolvedAction,
        #[serde(deserialize_with = "crate::wire::deserialize_unique_map")]
        pub env_secrets: BTreeMap<String, SecretString>,
        pub http_auth_headers: Vec<(String, SecretString)>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub ssh_key_pem: Option<SecretString>,
        pub runtime_ms: u64,
        pub max_output_bytes: u32,
    }
}

impl ExecuteReqPayload {
    fn validate_wire(&self) -> Result<(), BridgeCodecError> {
        if self.runtime_ms == 0 {
            return Err(ValidationError::RuntimeLimit.into());
        }
        if self.max_output_bytes > MAX_OUTPUT_BYTES {
            return Err(ValidationError::OutputLimit.into());
        }
        Ok(())
    }
}

impl fmt::Debug for ExecuteReqPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecuteReqPayload")
            .field("execution_id", &self.execution_id)
            .field("runtime_ms", &self.runtime_ms)
            .field("max_output_bytes", &self.max_output_bytes)
            .finish_non_exhaustive()
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct CancelReqPayload {
        pub execution_id: ExecutionId,
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ReceiptAckPayload {
        pub execution_ids: Vec<ExecutionId>,
    }
}

strict_struct! {
    #[derive(Clone, PartialEq, Eq)]
    pub struct RosterSyncPayload {
        pub platform_os: PlatformOs,
        pub platform_arch: String,
        pub allowed_cwd_roots: Vec<String>,
        pub max_concurrent_executions: u32,
        pub active_execution_ids: Vec<ExecutionId>,
        pub pending_receipt_count: u32,
    }
}

impl RosterSyncPayload {
    pub fn validate_wire(&self) -> Result<(), BridgeCodecError> {
        if self.allowed_cwd_roots.len() > MAX_ROSTER_CWD_ROOTS
            || self
                .allowed_cwd_roots
                .iter()
                .map(String::len)
                .sum::<usize>()
                > MAX_ROSTER_CWD_ROOT_BYTES
            || self
                .allowed_cwd_roots
                .iter()
                .any(|path| path.chars().any(char::is_control))
            || !(1..=MAX_NODE_CONCURRENT_EXECUTIONS).contains(&self.max_concurrent_executions)
            || !(1..=64).contains(&self.platform_arch.len())
            || !self
                .platform_arch
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            || self.active_execution_ids.len()
                > (self.max_concurrent_executions as usize).saturating_mul(2)
        {
            return Err(ValidationError::InvalidField("roster limits").into());
        }
        Ok(())
    }
}

impl fmt::Debug for RosterSyncPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RosterSyncPayload")
            .field("platform_os", &self.platform_os)
            .field("active_execution_ids", &self.active_execution_ids)
            .field("pending_receipt_count", &self.pending_receipt_count)
            .finish_non_exhaustive()
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ExecuteAckPayload {
        pub execution_id: ExecutionId,
        pub started_at_ms: i64,
    }
}

#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ExecuteResPayload {
    pub execution_id: ExecutionId,
    pub request_key: RequestKey,
    pub state: TerminalExecutionState,
    pub effect_may_have_occurred: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    pub truncated: bool,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_truncation_reason: Option<BodyTruncationReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loss_reason: Option<OutputLossReason>,
    pub finished_at_ms: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr_b64: Option<String>,
}

impl<'de> Deserialize<'de> for ExecuteResPayload {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(transparent)]
        struct ScrubString(String);

        impl ScrubString {
            fn into_inner(mut self) -> String {
                std::mem::take(&mut self.0)
            }
        }

        impl Drop for ScrubString {
            fn drop(&mut self) {
                #[cfg(test)]
                if !self.0.is_empty() {
                    SCRUBBED_NON_EMPTY_STRINGS.with(|count| count.set(count.get() + 1));
                }
                zeroize_string(&mut self.0);
            }
        }

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            execution_id: ExecutionId,
            request_key: RequestKey,
            state: TerminalExecutionState,
            effect_may_have_occurred: bool,
            exit_code: Option<i32>,
            http_status: Option<u16>,
            error_code: Option<String>,
            error_message: Option<ScrubString>,
            truncated: bool,
            stdout_truncated: bool,
            stderr_truncated: bool,
            body_truncation_reason: Option<BodyTruncationReason>,
            loss_reason: Option<OutputLossReason>,
            finished_at_ms: i64,
            stdout_b64: Option<ScrubString>,
            stderr_b64: Option<ScrubString>,
        }

        let fields: Fields = crate::wire::deserialize_object(deserializer)?;
        Ok(Self {
            execution_id: fields.execution_id,
            request_key: fields.request_key,
            state: fields.state,
            effect_may_have_occurred: fields.effect_may_have_occurred,
            exit_code: fields.exit_code,
            http_status: fields.http_status,
            error_code: fields.error_code,
            error_message: fields.error_message.map(ScrubString::into_inner),
            truncated: fields.truncated,
            stdout_truncated: fields.stdout_truncated,
            stderr_truncated: fields.stderr_truncated,
            body_truncation_reason: fields.body_truncation_reason,
            loss_reason: fields.loss_reason,
            finished_at_ms: fields.finished_at_ms,
            stdout_b64: fields.stdout_b64.map(ScrubString::into_inner),
            stderr_b64: fields.stderr_b64.map(ScrubString::into_inner),
        })
    }
}

impl Drop for ExecuteResPayload {
    fn drop(&mut self) {
        if let Some(stdout) = &mut self.stdout_b64 {
            zeroize_string(stdout);
        }
        if let Some(stderr) = &mut self.stderr_b64 {
            zeroize_string(stderr);
        }
        if let Some(message) = &mut self.error_message {
            zeroize_string(message);
        }
    }
}

impl ExecuteResPayload {
    pub fn decode_and_validate_output(
        &self,
        max_output_bytes: u32,
    ) -> Result<DecodedOutput, ValidationError> {
        self.summary(None)?;
        decode_output(
            self.stdout_b64.as_deref(),
            self.stderr_b64.as_deref(),
            max_output_bytes,
        )
    }

    /// Convert the metadata of a validated receipt to a terminal summary.
    pub fn summary(&self, duration_ms: Option<u64>) -> Result<ExecutionSummary, ValidationError> {
        self.checked_summary(
            duration_ms,
            self.stdout_b64.is_some(),
            self.stderr_b64.is_some(),
        )
    }

    fn checked_summary(
        &self,
        duration_ms: Option<u64>,
        has_stdout: bool,
        has_stderr: bool,
    ) -> Result<ExecutionSummary, ValidationError> {
        if self.http_status.is_some() && has_stderr {
            return Err(ValidationError::InvalidReceipt);
        }
        crate::result::validate_error_message(self.error_message.as_deref())?;
        // Bound the only string copied into the summary before cloning it.
        crate::result::validate_error_code(self.error_code.as_deref())?;
        let summary = ExecutionSummary {
            exit_code: self.exit_code,
            http_status: self.http_status,
            duration_ms,
            error_code: self.error_code.clone(),
            effect_may_have_occurred: Some(self.effect_may_have_occurred),
            truncated: self.truncated,
            stdout_truncated: self.stdout_truncated,
            stderr_truncated: self.stderr_truncated,
            body_truncation_reason: self.body_truncation_reason,
            loss_reason: self.loss_reason.map(Into::into),
        };
        validate_terminal_summary(self.state, &summary, has_stdout || has_stderr)?;
        Ok(summary)
    }
}

impl fmt::Debug for ExecuteResPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecuteResPayload")
            .field("execution_id", &self.execution_id)
            .field("state", &self.state)
            .field("effect_may_have_occurred", &self.effect_may_have_occurred)
            .field("loss_reason", &self.loss_reason)
            .finish_non_exhaustive()
    }
}

strict_struct! {
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct SyncCompletePayload {}
}

crate::wire::string_enum! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum BridgeKind {
        HelloAck => "hello_ack",
        ExecuteReq => "execute_req",
        CancelReq => "cancel_req",
        ReceiptAck => "receipt_ack",
        RosterSync => "roster_sync",
        ExecuteAck => "execute_ack",
        ExecuteRes => "execute_res",
        SyncComplete => "sync_complete",
    }
}

impl BridgeKind {
    pub const fn receiver(self) -> BridgeReceiver {
        match self {
            Self::HelloAck | Self::ExecuteReq | Self::CancelReq | Self::ReceiptAck => {
                BridgeReceiver::Node
            }
            Self::RosterSync | Self::ExecuteAck | Self::ExecuteRes | Self::SyncComplete => {
                BridgeReceiver::Hub
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BridgeMessage {
    HelloAck(HelloAckPayload),
    ExecuteReq(ExecuteReqPayload),
    CancelReq(CancelReqPayload),
    ReceiptAck(ReceiptAckPayload),
    RosterSync(RosterSyncPayload),
    ExecuteAck(ExecuteAckPayload),
    ExecuteRes(ExecuteResPayload),
    SyncComplete(SyncCompletePayload),
}

impl BridgeMessage {
    pub const fn kind(&self) -> BridgeKind {
        match self {
            Self::HelloAck(_) => BridgeKind::HelloAck,
            Self::ExecuteReq(_) => BridgeKind::ExecuteReq,
            Self::CancelReq(_) => BridgeKind::CancelReq,
            Self::ReceiptAck(_) => BridgeKind::ReceiptAck,
            Self::RosterSync(_) => BridgeKind::RosterSync,
            Self::ExecuteAck(_) => BridgeKind::ExecuteAck,
            Self::ExecuteRes(_) => BridgeKind::ExecuteRes,
            Self::SyncComplete(_) => BridgeKind::SyncComplete,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct BridgeEnvelope {
    pub epoch: u64,
    pub message: BridgeMessage,
}

impl BridgeEnvelope {
    pub const fn kind(&self) -> BridgeKind {
        self.message.kind()
    }

    fn validate_wire(&self) -> Result<(), BridgeCodecError> {
        match &self.message {
            BridgeMessage::HelloAck(payload) if payload.session_epoch != self.epoch => {
                Err(BridgeCodecError::EpochMismatch)
            }
            BridgeMessage::ExecuteReq(payload) => payload.validate_wire(),
            BridgeMessage::RosterSync(payload) => payload.validate_wire(),
            BridgeMessage::ExecuteRes(payload) => {
                payload.summary(None)?;
                crate::result::validate_output_encoding(
                    payload.stdout_b64.as_deref(),
                    payload.stderr_b64.as_deref(),
                    MAX_OUTPUT_BYTES,
                )?;
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

impl fmt::Debug for BridgeEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BridgeEnvelope")
            .field("epoch", &self.epoch)
            .field("kind", &self.kind())
            .finish()
    }
}

#[derive(Serialize)]
struct WireFrame<'a, T> {
    v: u32,
    epoch: u64,
    kind: BridgeKind,
    payload: &'a T,
}

fn encode_message<T: Serialize>(
    epoch: u64,
    kind: BridgeKind,
    payload: &T,
) -> Result<ZeroizingBytes, BridgeCodecError> {
    let frame = WireFrame {
        v: BRIDGE_PROTOCOL_VERSION,
        epoch,
        kind,
        payload,
    };
    encode_json(&frame, MAX_BRIDGE_FRAME_BYTES).map_err(|error| match error {
        BoundedJsonError::TooLarge => BridgeCodecError::FrameTooLarge,
        BoundedJsonError::Serialization => BridgeCodecError::InvalidFrame,
    })
}

pub fn encode_bridge_frame(envelope: &BridgeEnvelope) -> Result<ZeroizingBytes, BridgeCodecError> {
    envelope.validate_wire()?;
    let epoch = envelope.epoch;
    let kind = envelope.kind();
    match &envelope.message {
        BridgeMessage::HelloAck(payload) => encode_message(epoch, kind, payload),
        BridgeMessage::ExecuteReq(payload) => encode_message(epoch, kind, payload),
        BridgeMessage::CancelReq(payload) => encode_message(epoch, kind, payload),
        BridgeMessage::ReceiptAck(payload) => encode_message(epoch, kind, payload),
        BridgeMessage::RosterSync(payload) => encode_message(epoch, kind, payload),
        BridgeMessage::ExecuteAck(payload) => encode_message(epoch, kind, payload),
        BridgeMessage::ExecuteRes(payload) => encode_message(epoch, kind, payload),
        BridgeMessage::SyncComplete(payload) => encode_message(epoch, kind, payload),
    }
}

/// Encode a pending Node receipt directly from its borrowed raw streams.
/// The only output-sized allocation is the final frame, even on retransmission.
pub fn encode_execute_res_frame(
    epoch: u64,
    metadata: &ExecuteResPayload,
    stdout: Option<&[u8]>,
    stderr: Option<&[u8]>,
) -> Result<ZeroizingBytes, BridgeCodecError> {
    struct Base64Bytes<'a>(&'a [u8]);

    impl Serialize for Base64Bytes<'_> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.collect_str(&Base64Display::new(self.0, &STANDARD))
        }
    }

    #[derive(Serialize)]
    struct Receipt<'a> {
        #[serde(flatten)]
        metadata: &'a ExecuteResPayload,
        #[serde(skip_serializing_if = "Option::is_none")]
        stdout_b64: Option<Base64Bytes<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        stderr_b64: Option<Base64Bytes<'a>>,
    }

    if metadata.stdout_b64.is_some() || metadata.stderr_b64.is_some() {
        return Err(ValidationError::InvalidReceipt.into());
    }
    metadata.checked_summary(None, stdout.is_some(), stderr.is_some())?;
    check_output_lengths(
        stdout.map_or(0, <[u8]>::len),
        stderr.map_or(0, <[u8]>::len),
        MAX_OUTPUT_BYTES,
    )?;
    encode_message(
        epoch,
        BridgeKind::ExecuteRes,
        &Receipt {
            metadata,
            stdout_b64: stdout.map(Base64Bytes),
            stderr_b64: stderr.map(Base64Bytes),
        },
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadFrame<'a, T> {
    v: u32,
    epoch: u64,
    #[serde(borrow)]
    kind: Cow<'a, str>,
    payload: T,
}

fn read_object<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, BridgeCodecError> {
    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    let value = deserialize_object(&mut decoder).map_err(|_| BridgeCodecError::InvalidFrame)?;
    decoder.end().map_err(|_| BridgeCodecError::InvalidFrame)?;
    Ok(value)
}

fn read_payload<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, BridgeCodecError> {
    Ok(read_object::<ReadFrame<T>>(bytes)?.payload)
}

/// Decode using the receiver role established by the connection.
pub fn decode_bridge_frame(
    bytes: &[u8],
    receiver: BridgeReceiver,
) -> Result<BridgeEnvelope, BridgeCodecError> {
    if bytes.len() > MAX_BRIDGE_FRAME_BYTES {
        return Err(BridgeCodecError::FrameTooLarge);
    }
    // Bridge frames are JSON (UTF-8). Reject invalid UTF-8 up front so a
    // fallback version probe skipping unknown fields cannot accept corrupt bytes.
    if std::str::from_utf8(bytes).is_err() {
        return Err(BridgeCodecError::InvalidFrame);
    }
    // A different version can change the entire envelope. Only probe the
    // version separately if the strict header failed, keeping v2 on its fast path.
    #[derive(Deserialize)]
    struct Version {
        v: u32,
    }
    let header = read_object::<ReadFrame<IgnoredAny>>(bytes);
    let version = match &header {
        Ok(frame) => frame.v,
        Err(_) => read_object::<Version>(bytes)?.v,
    };
    if version != BRIDGE_PROTOCOL_VERSION {
        return Err(BridgeCodecError::UnsupportedVersion(version));
    }
    let header = header?;
    let kind: BridgeKind =
        crate::wire::parse_tag(&header.kind).map_err(|_| BridgeCodecError::InvalidFrame)?;
    if kind.receiver() != receiver {
        return Err(BridgeCodecError::WrongDirection(kind, receiver));
    }

    let message = match kind {
        BridgeKind::HelloAck => BridgeMessage::HelloAck(read_payload(bytes)?),
        BridgeKind::ExecuteReq => BridgeMessage::ExecuteReq(read_payload(bytes)?),
        BridgeKind::CancelReq => BridgeMessage::CancelReq(read_payload(bytes)?),
        BridgeKind::ReceiptAck => BridgeMessage::ReceiptAck(read_payload(bytes)?),
        BridgeKind::RosterSync => BridgeMessage::RosterSync(read_payload(bytes)?),
        BridgeKind::ExecuteAck => BridgeMessage::ExecuteAck(read_payload(bytes)?),
        BridgeKind::ExecuteRes => BridgeMessage::ExecuteRes(read_payload(bytes)?),
        BridgeKind::SyncComplete => BridgeMessage::SyncComplete(read_payload(bytes)?),
    };

    let envelope = BridgeEnvelope {
        epoch: header.epoch,
        message,
    };
    envelope.validate_wire()?;
    Ok(envelope)
}

#[cfg(test)]
thread_local! {
    static SCRUBBED_NON_EMPTY_STRINGS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ExecutionId, HistoryId, PrincipalId, PrincipalKind, RequestId};

    #[test]
    fn partial_execute_res_deserialization_scrubs_all_three_sensitive_fields() {
        let payload = serde_json::json!({
            "execution_id": ExecutionId::new(),
            "request_key": {
                "origin_history_id": HistoryId::new(),
                "caller_principal_id": PrincipalId::new_for_kind(PrincipalKind::Admin),
                "request_id": RequestId::new()
            },
            "state": "failed",
            "effect_may_have_occurred": true,
            "error_code": "non_zero_exit",
            "error_message": "secret-error-message",
            "truncated": false,
            "stdout_truncated": false,
            "stderr_truncated": false,
            "finished_at_ms": 1,
            "stdout_b64": "c2VjcmV0LXN0ZG91dA==",
            "stderr_b64": "c2VjcmV0LXN0ZGVycg==",
            "unexpected_trailing_field": true
        });
        let raw = serde_json::to_vec(&payload).unwrap_or_default();
        SCRUBBED_NON_EMPTY_STRINGS.with(|count| count.set(0));
        let result: Result<ExecuteResPayload, _> = serde_json::from_slice(&raw);
        assert!(result.is_err());
        let scrubbed = SCRUBBED_NON_EMPTY_STRINGS.with(std::cell::Cell::get);
        assert_eq!(
            scrubbed, 3,
            "error_message, stdout_b64, and stderr_b64 must all be scrubbed on partial failure"
        );
    }
}
