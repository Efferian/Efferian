use crate::wire::strict_enum;

use std::{collections::BTreeMap, fmt};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::{
    ResultLossReason, TerminalExecutionState, ValidationError, ZeroizingBytes, error_codes,
    wire::{deserialize_object, strict_struct},
};

pub const MAX_OUTPUT_BYTES: u32 = 1024 * 1024;
pub const DEFAULT_OUTPUT_BYTES: u32 = MAX_OUTPUT_BYTES;
pub const MAX_EXECUTION_ERROR_CODE_BYTES: usize = 64;
pub const MAX_EXECUTION_ERROR_MESSAGE_BYTES: usize = 512;

crate::wire::string_enum! {
    /// Why the Node captured only a prefix after receiving an HTTP status.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
    pub enum BodyTruncationReason {
        BodyLimit => "body_limit",
        BodyReadFailed => "body_read_failed",
        DeadlineExceeded => "deadline_exceeded",
        Cancelled => "cancelled",
        NodeRevoked => "node_revoked",
    }
}

strict_struct! {
    /// Summary persisted for an execution. Output data is stored separately.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct ExecutionSummary {
        #[serde(skip_serializing_if = "Option::is_none")]
        pub exit_code: Option<i32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub http_status: Option<u16>,
        #[serde(default, deserialize_with = "crate::wire::deserialize_optional_nonneg_i64", skip_serializing_if = "Option::is_none")]
        pub duration_ms: Option<u64>,
        #[serde(default, deserialize_with = "deserialize_error_code", skip_serializing_if = "Option::is_none")]
        pub error_code: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub effect_may_have_occurred: Option<bool>,
        /// True for either a shortened stream or the loss of the entire result.
        pub truncated: bool,
        pub stdout_truncated: bool,
        pub stderr_truncated: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub body_truncation_reason: Option<BodyTruncationReason>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub loss_reason: Option<ResultLossReason>,
    }
}

pub(crate) fn deserialize_error_code<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<String>, D::Error> {
    let code = Option::deserialize(d)?;
    validate_error_code(code.as_deref()).map_err(de::Error::custom)?;
    Ok(code)
}

pub fn validate_error_code(code: Option<&str>) -> Result<(), ValidationError> {
    if let Some(code) = code
        && (!(1..=MAX_EXECUTION_ERROR_CODE_BYTES).contains(&code.len())
            || !code
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')))
    {
        return Err(ValidationError::InvalidField("execution error code"));
    }
    Ok(())
}

pub fn validate_error_message(message: Option<&str>) -> Result<(), ValidationError> {
    if message.is_some_and(|message| message.len() > MAX_EXECUTION_ERROR_MESSAGE_BYTES) {
        return Err(ValidationError::InvalidField(
            "execution error message length",
        ));
    }
    Ok(())
}

pub fn validate_terminal_summary(
    state: TerminalExecutionState,
    summary: &ExecutionSummary,
    has_result: bool,
) -> Result<(), ValidationError> {
    use TerminalExecutionState::{Failed, Succeeded, Unknown};
    use error_codes::{NODE_BUSY, NODE_STORAGE_ERROR, NODE_STORAGE_PRESSURE};

    let Some(effect_may_have_occurred) = summary.effect_may_have_occurred else {
        return Err(ValidationError::InvalidReceipt);
    };
    let error_code = summary.error_code.as_deref();
    let rejected = matches!(
        error_code,
        Some(NODE_BUSY | NODE_STORAGE_ERROR | NODE_STORAGE_PRESSURE)
    );
    if !effect_may_have_occurred
        && (state != Failed
            || summary.exit_code.is_some()
            || summary.http_status.is_some()
            || has_result
            || summary.truncated)
    {
        return Err(ValidationError::InvalidReceipt);
    }
    if (rejected && (state != Failed || effect_may_have_occurred))
        || (state == Succeeded
            && (error_code.is_some() || summary.exit_code.is_some_and(|code| code != 0)))
        || (summary.exit_code.is_some() && summary.http_status.is_some())
    {
        return Err(ValidationError::InvalidReceipt);
    }
    if let Some(status) = summary.http_status {
        let http_matches = match status {
            200..=299 => state == Succeeded && error_code.is_none(),
            300..=999 => state == Failed && error_code == Some(error_codes::HTTP_STATUS),
            _ => false,
        };
        if !http_matches || summary.stderr_truncated {
            return Err(ValidationError::InvalidReceipt);
        }
    }
    if (summary.loss_reason.is_some() && has_result)
        || summary.truncated
            != (summary.stdout_truncated
                || summary.stderr_truncated
                || summary.loss_reason.is_some())
        || summary.body_truncation_reason.is_some()
            != (summary.http_status.is_some() && summary.stdout_truncated)
    {
        return Err(ValidationError::InvalidReceipt);
    }
    let restarted = summary.loss_reason == Some(ResultLossReason::NodeRestarted);
    if restarted != (error_code == Some(error_codes::NODE_RESTARTED))
        || (restarted
            && (state != Unknown
                || summary.exit_code.is_some()
                || summary.http_status.is_some()
                || summary.stdout_truncated
                || summary.stderr_truncated))
    {
        return Err(ValidationError::InvalidReceipt);
    }
    validate_error_code(error_code)
}

strict_enum! {
    tag = "kind",
    decode = object,
    #[derive(Clone, PartialEq)]
    pub enum StoredResult {
        TextStreams {
            stdout: String,
            stderr: String,
        },
        Http {
            body: String,
        },
        JsonValueAndStderr {
            /// An explicit null is a value. A failed operation omits this field.
            #[serde(default, deserialize_with = "crate::strict_json::deserialize_optional_value", skip_serializing_if = "Option::is_none")]
            value: Option<Value>,
            stderr: String,
        },
    }
}

impl fmt::Debug for StoredResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::TextStreams { .. } => "StoredResult::TextStreams",
            Self::Http { .. } => "StoredResult::Http",
            Self::JsonValueAndStderr { .. } => "StoredResult::JsonValueAndStderr",
        };
        f.debug_struct(name).finish_non_exhaustive()
    }
}

fn zeroize_json_value(root: &mut Value) {
    let mut stack = vec![std::mem::take(root)];
    while let Some(current) = stack.pop() {
        match current {
            Value::String(mut text) => crate::wire::zeroize_string(&mut text),
            Value::Array(items) => stack.extend(items),
            Value::Object(map) => {
                for (mut key, val) in map {
                    crate::wire::zeroize_string(&mut key);
                    stack.push(val);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
}

impl Drop for StoredResult {
    fn drop(&mut self) {
        match self {
            Self::TextStreams { stdout, stderr } => {
                crate::wire::zeroize_string(stdout);
                crate::wire::zeroize_string(stderr);
            }
            Self::Http { body } => {
                crate::wire::zeroize_string(body);
            }
            Self::JsonValueAndStderr { value, stderr } => {
                if let Some(value) = value {
                    zeroize_json_value(value);
                }
                crate::wire::zeroize_string(stderr);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::ZEROIZED_NON_EMPTY_STRINGS;

    #[test]
    fn zeroize_json_value_and_stored_result_drop_scrub_all_strings() {
        ZEROIZED_NON_EMPTY_STRINGS.with(|count| count.set(0));
        let mut value = serde_json::json!({
            "token": "sensitive-value",
            "nested": [{"secret": "inner"}]
        });
        zeroize_json_value(&mut value);
        assert_eq!(value, Value::Null);
        assert_eq!(
            ZEROIZED_NON_EMPTY_STRINGS.with(std::cell::Cell::get),
            5,
            "all object keys and string values (token, sensitive-value, nested, secret, inner) must be zeroized"
        );

        ZEROIZED_NON_EMPTY_STRINGS.with(|count| count.set(0));
        drop(StoredResult::TextStreams {
            stdout: "out".into(),
            stderr: "err".into(),
        });
        drop(StoredResult::Http {
            body: "secret-body".into(),
        });
        drop(StoredResult::JsonValueAndStderr {
            value: Some(serde_json::json!({"k": "v"})),
            stderr: "diag".into(),
        });
        assert_eq!(
            ZEROIZED_NON_EMPTY_STRINGS.with(std::cell::Cell::get),
            6,
            "Drop for StoredResult must zeroize stdout, stderr, body, and nested JSON strings/keys"
        );
    }
}

crate::wire::string_enum! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
    pub enum UpstreamMcpResultType { Complete => "complete" }
}

/// The CallToolResult value produced by the MCP SDK.
#[derive(Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct UpstreamMcpResult {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_type: Option<UpstreamMcpResultType>,
    pub content: Vec<Value>,
    /// Some(Null) represents an explicit structuredContent null on the wire.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub structured_content: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_error: Option<bool>,
    #[serde(rename = "_meta", skip_serializing_if = "Option::is_none")]
    pub meta: Option<BTreeMap<String, Value>>,
}

impl fmt::Debug for UpstreamMcpResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamMcpResult").finish_non_exhaustive()
    }
}

impl<'de> Deserialize<'de> for UpstreamMcpResult {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Fields {
            result_type: Option<UpstreamMcpResultType>,
            content: Option<Vec<Value>>,
            #[serde(default, deserialize_with = "present_value")]
            structured_content: Option<Value>,
            is_error: Option<bool>,
            #[serde(rename = "_meta")]
            meta: Option<BTreeMap<String, Value>>,
        }

        fn present_value<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
            Value::deserialize(d).map(Some)
        }

        let fields: Fields = deserialize_object(deserializer)?;
        if fields.content.is_none()
            && fields.structured_content.is_none()
            && fields.is_error.is_none()
        {
            return Err(de::Error::custom(
                "expected content, structuredContent, or isError",
            ));
        }
        Ok(Self {
            result_type: fields.result_type,
            content: fields.content.unwrap_or_default(),
            structured_content: fields.structured_content,
            is_error: fields.is_error,
            meta: fields.meta,
        })
    }
}

/// Raw execution output after both streams have been checked against one byte budget.
pub struct DecodedOutput {
    pub stdout: ZeroizingBytes,
    pub stderr: ZeroizingBytes,
}

impl fmt::Debug for DecodedOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecodedOutput")
            .field("stdout_len", &self.stdout.len())
            .field("stderr_len", &self.stderr.len())
            .finish()
    }
}

pub(crate) fn validate_output_encoding(
    stdout: Option<&str>,
    stderr: Option<&str>,
    max_output_bytes: u32,
) -> Result<(), ValidationError> {
    let stdout = stdout.unwrap_or_default();
    let stderr = stderr.unwrap_or_default();
    let stdout_len = decoded_base64_len(stdout)?;
    let stderr_len = decoded_base64_len(stderr)?;
    check_output_lengths(stdout_len, stderr_len, max_output_bytes)?;
    validate_base64_stream(stdout)?;
    validate_base64_stream(stderr)
}

fn validate_base64_stream(encoded: &str) -> Result<(), ValidationError> {
    if !encoded.is_ascii() {
        return Err(ValidationError::InvalidOutputEncoding);
    }
    const CHUNK_CHARS: usize = 4096;
    let mut scratch = Zeroizing::new([0u8; CHUNK_CHARS / 4 * 3]);
    let mut offset = 0;
    while offset < encoded.len() {
        let end = (offset + CHUNK_CHARS).min(encoded.len());
        let chunk = &encoded[offset..end];
        let expected = if end == encoded.len() {
            decoded_base64_len(chunk)?
        } else {
            chunk.len() / 4 * 3
        };
        let actual = STANDARD
            .decode_slice(chunk, &mut *scratch)
            .map_err(|_| ValidationError::InvalidOutputEncoding)?;
        if actual != expected {
            return Err(ValidationError::InvalidOutputEncoding);
        }
        offset = end;
    }
    Ok(())
}

pub(crate) fn decode_output(
    stdout: Option<&str>,
    stderr: Option<&str>,
    max_output_bytes: u32,
) -> Result<DecodedOutput, ValidationError> {
    let stdout = stdout.unwrap_or_default();
    let stderr = stderr.unwrap_or_default();
    let stdout_len = decoded_base64_len(stdout)?;
    let stderr_len = decoded_base64_len(stderr)?;
    check_output_lengths(stdout_len, stderr_len, max_output_bytes)?;
    Ok(DecodedOutput {
        stdout: decode_base64(stdout, stdout_len)?,
        stderr: decode_base64(stderr, stderr_len)?,
    })
}

pub(crate) fn check_output_lengths(
    stdout_len: usize,
    stderr_len: usize,
    max_output_bytes: u32,
) -> Result<(), ValidationError> {
    if max_output_bytes > MAX_OUTPUT_BYTES
        || stdout_len.saturating_add(stderr_len) > max_output_bytes as usize
    {
        return Err(ValidationError::OutputLimit);
    }
    Ok(())
}

pub(crate) fn decoded_base64_len(encoded: &str) -> Result<usize, ValidationError> {
    if !encoded.len().is_multiple_of(4) {
        return Err(ValidationError::InvalidOutputEncoding);
    }
    let padding = if encoded.ends_with("==") {
        2
    } else {
        usize::from(encoded.ends_with('='))
    };
    Ok(encoded.len() / 4 * 3 - padding)
}

pub(crate) fn decode_base64(
    encoded: &str,
    decoded_len: usize,
) -> Result<ZeroizingBytes, ValidationError> {
    let mut bytes = ZeroizingBytes::zeroed(decoded_len);
    let actual = STANDARD
        .decode_slice(encoded, &mut bytes)
        .map_err(|_| ValidationError::InvalidOutputEncoding)?;
    if actual != decoded_len {
        return Err(ValidationError::InvalidOutputEncoding);
    }
    Ok(bytes)
}
