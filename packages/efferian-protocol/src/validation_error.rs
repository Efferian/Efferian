use crate::{SshKeyError, SsrfError};

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ValidationError {
    #[error("ValueBinding::Secret is forbidden in argv and HTTP fields")]
    SecretForbiddenInArgv,
    #[error("ValueBinding::Arg is forbidden in env")]
    ArgForbiddenInEnv,
    #[error("a bound argument is missing")]
    MissingArgument,
    #[error("a text binding requires a string, number, or boolean")]
    InvalidTextArgument,
    #[error("a bound secret is missing")]
    MissingSecret,
    #[error("invalid {0}")]
    InvalidField(&'static str),
    #[error("incompatible account or credential fields")]
    InvalidAccount,
    #[error("a header name is repeated or collides with the authentication header")]
    HeaderCollision,
    #[error(transparent)]
    InvalidSshKey(#[from] SshKeyError),
    #[error("invalid runtime limit")]
    RuntimeLimit,
    #[error("output exceeds the byte limit")]
    OutputLimit,
    #[error("invalid base64 output")]
    InvalidOutputEncoding,
    #[error("invalid execution receipt")]
    InvalidReceipt,
    #[error("tool definition exceeds the byte limit")]
    DefinitionLimit,
    #[error("resolved action exceeds the byte limit")]
    ActionLimit,
    #[error("API body exceeds the byte limit")]
    BodyLimit,
    #[error("invalid JSON encoding")]
    InvalidJson,
    #[error("the upstream discovery snapshot does not match the referenced tool")]
    MissingUpstreamTool,
    #[error(transparent)]
    Egress(#[from] SsrfError),
}

/// Input diagnostics are relative to the definition, never the substituted value.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{path}: {error}")]
pub struct ToolValidationError {
    pub path: String,
    pub error: ValidationError,
}

pub const MAX_ERROR_PATH_SEGMENT_BYTES: usize = 128;

impl ToolValidationError {
    pub(crate) fn new(path: impl Into<String>, error: ValidationError) -> Self {
        Self {
            path: truncate_json_pointer(&path.into()),
            error,
        }
    }

    pub(crate) fn under(self, key: &str) -> Self {
        let escaped_len = key.len() + key.bytes().filter(|&b| b == b'~' || b == b'/').count();
        if escaped_len > MAX_ERROR_PATH_SEGMENT_BYTES {
            return Self::new("", self.error);
        }
        Self::new(format!("/{}{}", pointer_key(key), self.path), self.error)
    }
}

/// Truncate an RFC 6901 JSON Pointer before the first segment whose escaped
/// byte length exceeds [`MAX_ERROR_PATH_SEGMENT_BYTES`].
pub fn truncate_json_pointer(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    for segment in path.strip_prefix('/').unwrap_or(path).split('/') {
        if segment.len() > MAX_ERROR_PATH_SEGMENT_BYTES {
            break;
        }
        out.push('/');
        out.push_str(segment);
    }
    out
}

pub(crate) fn at(path: &'static str) -> impl FnOnce(ValidationError) -> ToolValidationError {
    move |error| ToolValidationError::new(path, error)
}

pub(crate) fn pointer_key(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}
