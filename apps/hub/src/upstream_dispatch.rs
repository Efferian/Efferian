//! The Hub's boundary for external MCP discovery and execution.

mod bounded_http;
mod live;
mod pool;
mod request;

pub(crate) use live::LiveUpstreamDispatcher;

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;

pub(crate) use crate::execution::state::UpstreamCancellation;
use bytes::Bytes;
use efferian_protocol::{
    AccountId, DiscoveredUpstreamTool, ExecutionId, HttpAuthSecret, PrincipalId, TokenId, ToolId,
    UpstreamAccountMode, UpstreamId, ValidationError, validate_http_headers_no_auth_collision,
    validate_upstream_mcp_auth_header_name, validate_upstream_mcp_header_name,
};
use http::{HeaderName, HeaderValue};
use serde_json::{Map, Value};

use crate::http::AppState;
use crate::storage::InvokeResource;
use crate::vault::auth::VerifiedCredential;

pub(crate) type DispatchFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub(crate) type PolicyEpoch = (u64, u64);

pub(crate) fn policy_epoch(state: &AppState) -> PolicyEpoch {
    (
        state.storage.revocation_epoch(),
        state.upstream.invalidation_epoch(),
    )
}

pub(crate) fn validate_upstream_headers(
    headers: &BTreeMap<String, String>,
    auth: Option<&UpstreamCredential>,
) -> Result<(), ValidationError> {
    for name in headers.keys() {
        validate_upstream_mcp_header_name(name)?;
    }
    let auth_name = auth.map(|auth| auth.secret.header_name());
    if let Some(name) = auth_name {
        validate_upstream_mcp_auth_header_name(name)?;
    }
    validate_http_headers_no_auth_collision(headers, auth_name)
}

#[allow(
    dead_code,
    reason = "transport keys sessions by account and secret version"
)]
pub(crate) struct UpstreamCredential {
    pub account_id: AccountId,
    pub secret_version: u64,
    pub secret: HttpAuthSecret,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct UpstreamKey {
    pub upstream_id: UpstreamId,
    pub config_version: u64,
    pub account: Option<(AccountId, u64)>,
}

impl UpstreamKey {
    fn new(
        upstream_id: UpstreamId,
        config_version: u64,
        auth: Option<&UpstreamCredential>,
    ) -> Self {
        Self {
            upstream_id,
            config_version,
            account: auth.map(|auth| (auth.account_id, auth.secret_version)),
        }
    }
}

#[allow(
    dead_code,
    reason = "transport consumes the request in a separate implementation"
)]
pub(crate) struct DiscoverUpstream {
    pub upstream_id: UpstreamId,
    pub config_version: u64,
    pub principal_id: PrincipalId,
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub auth: Option<UpstreamCredential>,
    pub epoch: PolicyEpoch,
    pub token_expires_at_ms: Option<i64>,
}

#[allow(
    dead_code,
    reason = "transport consumes the request in a separate implementation"
)]
pub(crate) struct InvokeUpstream {
    pub execution_id: ExecutionId,
    pub upstream_id: UpstreamId,
    pub config_version: u64,
    pub principal_id: PrincipalId,
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub auth: Option<UpstreamCredential>,
    pub tool_name: String,
    pub arguments: Map<String, Value>,
    pub mcp_headers: Vec<(HeaderName, HeaderValue)>,
    pub permit: Option<InvokePermit>,
}

pub(crate) struct InvokePermit {
    pub credential: VerifiedCredential<TokenId>,
    pub resource: InvokeResource,
    pub public_name: String,
    pub tool_id: ToolId,
    pub tool_version: u64,
    pub account_mode: UpstreamAccountMode,
    pub token_expires_at_ms: Option<i64>,
    pub epoch: PolicyEpoch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "transport reports typed failures after it connects"
)]
pub(crate) enum UpstreamDispatchError {
    Unavailable,
    TimedOut,
    AuthFailed,
    InvalidResponse,
    Disconnected,
    PolicyChanged,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UpstreamInvalidation {
    Upstream(UpstreamId),
    Account(AccountId),
    Binding {
        principal_id: PrincipalId,
        upstream_id: UpstreamId,
    },
    Principal(PrincipalId),
}

/// Cancellation and invalidation must return promptly on the SQLite writer thread.
pub(crate) trait UpstreamDispatcher: Send + Sync {
    fn discover(
        &self,
        _request: DiscoverUpstream,
    ) -> DispatchFuture<'_, Result<Vec<DiscoveredUpstreamTool>, UpstreamDispatchError>> {
        Box::pin(async { Err(UpstreamDispatchError::Unavailable) })
    }

    /// Returns the bounded JSON value of the corresponding MCP result.
    ///
    /// Check `cancellation.is_cancelled()` before submitting the first wire
    /// request and observe `cancellation.cancelled().await` while awaiting I/O
    /// so this execution stops promptly without interrupting unrelated pooled
    /// requests.
    fn invoke(
        &self,
        _request: InvokeUpstream,
        _cancellation: UpstreamCancellation,
    ) -> DispatchFuture<'_, Result<Bytes, UpstreamDispatchError>> {
        Box::pin(async { Err(UpstreamDispatchError::Unavailable) })
    }

    fn cancel(&self, _execution_id: ExecutionId) {}

    fn pool_connections_count(&self) -> usize {
        0
    }

    fn invalidate(&self, _invalidation: UpstreamInvalidation) {}

    fn invalidation_epoch(&self) -> u64 {
        0
    }

    fn invalidate_policy(&self) {}

    fn shutdown(&self) -> DispatchFuture<'_, ()> {
        Box::pin(async {})
    }
}

#[cfg(test)]
pub(crate) struct OfflineUpstreamDispatcher;

#[cfg(test)]
impl UpstreamDispatcher for OfflineUpstreamDispatcher {}
