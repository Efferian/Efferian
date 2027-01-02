use std::fmt;

use efferian_protocol::{ProblemDetails, ValidationError, error_codes};
use reqwest::StatusCode;

/// Errors from local validation, transport, or the Hub.
#[derive(thiserror::Error)]
#[non_exhaustive]
pub enum ClientError {
    #[error(
        "the Hub URL must be an absolute HTTP or HTTPS URL without credentials, query or fragment"
    )]
    InvalidHubUrl,
    #[cfg(unix)]
    #[error("use an absolute Unix socket path and an HTTP loopback IP origin without a CA bundle")]
    InvalidUnixSocket,
    #[error("HTTP requires an explicit opt-in for a non-loopback Hub")]
    InsecureHttp,
    #[error("invalid bearer credential")]
    InvalidCredential,
    #[error("this operation requires an API token")]
    MissingApiToken,
    #[error("this operation requires both a Hub ID and a history ID")]
    MissingHistoryPin,
    #[error("incompatible Hub contract (expected {expected}, found {version})",
        version = .found.map_or_else(|| "no version".to_owned(), |v| v.to_string()))]
    IncompatibleContract { expected: u32, found: Option<u32> },
    #[error("the Hub ID does not match the pinned identity")]
    HubIdentityMismatch,
    #[error("the Hub history does not match the pinned history")]
    HistoryChanged,
    #[error("the enrollment response does not match the expected node")]
    EnrollmentTargetMismatch,
    #[error("the Hub returned an invalid cursor")]
    InvalidCursor,
    #[error("invalid Hub API path segment")]
    InvalidPathSegment,
    #[error("invalid Hub request: {0}")]
    InvalidRequest(#[source] ValidationError),
    #[error("the Hub response does not match the request: {0}")]
    ResponseMismatch(&'static str),
    #[error("timeout duration exceeds supported range")]
    InvalidTimeout,
    #[error("invalid CA certificate bundle")]
    InvalidCaBundle,
    #[error("could not configure the HTTP client's TLS provider")]
    TlsConfiguration,
    #[error("HTTP request failed: {0}")]
    Http(#[source] reqwest::Error),
    #[error("timed out while {0}")]
    Timeout(&'static str),
    #[error("Hub returned HTTP {status}: {code} (trace {trace_id})", code = diagnostic_code(.problem).unwrap_or("unrecognized_problem"), trace_id = .problem.trace_id)]
    Problem {
        status: StatusCode,
        problem: Box<ProblemDetails>,
    },
    #[error("unexpected HTTP status {0}")]
    UnexpectedHttpStatus(StatusCode),
    #[error("unexpected HTTP redirect {0}")]
    UnexpectedRedirect(StatusCode),
    #[error("Hub response exceeded {limit} bytes")]
    ResponseTooLarge { limit: usize },
    #[error("Hub returned invalid JSON (line {line}, column {column})")]
    InvalidJson { line: usize, column: usize },
    #[error("event stream ended in the middle of a frame")]
    TruncatedEventFrame,
    #[error("invalid WebSocket upgrade response")]
    InvalidWebSocketUpgrade,
}

impl ClientError {
    pub fn problem(&self) -> Option<&ProblemDetails> {
        match self {
            Self::Problem { problem, .. } => Some(problem),
            _ => None,
        }
    }

    /// The problem code if it fits the Hub's single-line diagnostic format.
    /// Access the original code through [Self::problem].
    pub fn diagnostic_code(&self) -> Option<&str> {
        self.problem().and_then(diagnostic_code)
    }

    /// Distinguish an incompatible API contract from a rejected WebSocket handshake.
    pub fn is_incompatible_contract(&self) -> bool {
        matches!(self, Self::IncompatibleContract { .. })
            || matches!(self, Self::Problem { status, problem }
                if *status == StatusCode::UPGRADE_REQUIRED && problem.code == error_codes::INCOMPATIBLE_CONTRACT)
    }

    pub fn status(&self) -> Option<StatusCode> {
        match self {
            Self::Problem { status, .. }
            | Self::UnexpectedHttpStatus(status)
            | Self::UnexpectedRedirect(status) => Some(*status),
            _ => None,
        }
    }

    /// A transport interruption can leave the outcome of a submitted request unknown.
    pub fn is_transport(&self) -> bool {
        match self {
            Self::Http(error) => !error.is_builder(),
            Self::Timeout(_) | Self::TruncatedEventFrame => true,
            _ => false,
        }
    }

    pub(crate) fn http(error: reqwest::Error) -> Self {
        Self::Http(error.without_url())
    }

    pub(crate) fn invalid_json(error: serde_json::Error) -> Self {
        Self::InvalidJson {
            line: error.line(),
            column: error.column(),
        }
    }
}

fn diagnostic_code(problem: &ProblemDetails) -> Option<&str> {
    let code = problem.code.as_str();
    if code.len() <= 64
        && code.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && code.split('_').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
    {
        Some(code)
    } else {
        None
    }
}

impl fmt::Debug for ClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // A problem document can include server-controlled detail and extensions.
        // The caller can opt in to inspecting those fields through problem().
        fmt::Display::fmt(self, formatter)
    }
}
