use std::collections::HashSet;
use std::sync::{Arc, atomic::Ordering};

use bytes::Bytes;
use efferian_protocol::{
    DiscoveredUpstreamTool, ExecutionId, ToolAnnotations, UpstreamAccountMode,
};
use rmcp::model::{
    CallToolRequest, CallToolRequestParams, CallToolResult, ClientRequest, ListToolsRequest,
    PaginatedRequestParams, ServerResult, Tool,
};
use rmcp::service::PeerRequestOptions;
use serde_json::Value;

use crate::catalog::upstreams::{DiscoveredToolSummary, DiscoveryBudget};
use crate::config::Config;
use crate::egress::EgressClient;
use crate::storage::{StorageClock, StorageHandle};

use super::bounded_http::MAX_RESPONSE_BYTES;
use super::pool::UpstreamPool;
use super::request::{
    BootstrapAuthorization, ConnectionSpec, DiscoveryPermit, InFlight, PolicyWatch, RequestTracker,
};
use super::{
    DiscoverUpstream, DispatchFuture, InvokeUpstream, UpstreamCancellation,
    UpstreamDispatchError as Failure, UpstreamDispatcher, UpstreamInvalidation, UpstreamKey,
};

pub(crate) const MAX_CONNECTIONS: usize = 512;
pub(crate) const CONTROL_REQUEST_SLOTS: usize = 4;
const MAX_DISCOVERY_PAGES: usize = 64;
const MAX_CURSOR_BYTES: usize = 4 * 1024;
const SERIALIZE_OFFLOAD_BYTES: usize = 64 * 1024;

pub(crate) struct LiveUpstreamDispatcher {
    pool: UpstreamPool,
    policy: Arc<PolicyWatch>,
    in_flight: Arc<InFlight>,
}

impl LiveUpstreamDispatcher {
    pub fn new(
        storage: StorageHandle,
        clock: Arc<dyn StorageClock>,
        config: &Config,
        egress: EgressClient,
    ) -> Self {
        Self::with_max_connections(storage, clock, config, egress, MAX_CONNECTIONS)
    }

    pub(crate) fn with_max_connections(
        storage: StorageHandle,
        clock: Arc<dyn StorageClock>,
        config: &Config,
        egress: EgressClient,
        max_connections: usize,
    ) -> Self {
        let policy = Arc::new(PolicyWatch {
            storage,
            clock,
            invalidations: Default::default(),
        });
        let pool = UpstreamPool::new(
            super::pool::PoolConfig {
                max_connections,
                max_requests: config.max_concurrent_upstream_executions_per_upstream
                    + CONTROL_REQUEST_SLOTS,
            },
            Arc::clone(&policy),
            egress,
        );
        Self {
            pool,
            policy,
            in_flight: InFlight::new(
                config
                    .max_concurrent_upstream_executions
                    .saturating_add(max_connections),
            ),
        }
    }

    async fn invoke_call(
        &self,
        request: InvokeUpstream,
        mut cancellation: UpstreamCancellation,
    ) -> Result<(CallToolResult, usize), Failure> {
        if cancellation.is_cancelled() {
            return Err(Failure::Unavailable);
        }
        let permit = Arc::new(request.permit.ok_or(Failure::Unavailable)?);
        let lease = self.pool.lease(ConnectionSpec {
            key: UpstreamKey::new(
                request.upstream_id,
                request.config_version,
                request.auth.as_ref(),
            ),
            url: request.url,
            headers: request.headers,
            auth: request.auth,
            dependent: (permit.account_mode == UpstreamAccountMode::CallerBound)
                .then_some(request.principal_id),
            authorization: BootstrapAuthorization::Invoke(Arc::clone(&permit)),
        })?;
        // A bootstrap timeout precedes the first tool POST and has no tool effect.
        let peer = tokio::select! {
            biased;
            () = cancellation.cancelled() => return Err(Failure::Unavailable),
            result = lease.peer() => result,
        }
        .map_err(|error| match error {
            Failure::TimedOut => Failure::Unavailable,
            other => other,
        })?;
        let tracker = RequestTracker::new(
            request.execution_id,
            lease,
            peer.clone(),
            Arc::clone(&self.in_flight),
            Some((permit, cancellation.clone())),
            request.mcp_headers,
        );
        let mut call = CallToolRequest::new(
            CallToolRequestParams::new(request.tool_name).with_arguments(request.arguments),
        );
        call.extensions.insert(Arc::clone(&tracker));
        let reply = self.request(&tracker, &peer, ClientRequest::CallToolRequest(call));
        tokio::pin!(reply);
        let response = tokio::select! {
            biased;
            result = &mut reply => result?,
            () = cancellation.cancelled() => {
                if cancellation.is_execution_cancelled() {
                    self.in_flight.cancel_once(request.execution_id);
                    return Err(Failure::Unavailable);
                }
                // The transport validated a complete reply. The SDK may still
                // be delivering it to this request through its service queue.
                if !tracker.completed() {
                    return Err(Failure::Unavailable);
                }
                reply.await?
            }
        };
        let ServerResult::CallToolResult(result) = response else {
            return Err(Failure::InvalidResponse);
        };
        Ok((result, tracker.response_bytes()))
    }

    async fn discover_tools(
        &self,
        request: DiscoverUpstream,
    ) -> Result<Vec<DiscoveredUpstreamTool>, Failure> {
        let permit = DiscoveryPermit {
            epoch: request.epoch,
            token_expires_at_ms: request.token_expires_at_ms,
        };
        permit.check(&self.policy)?;
        let lease = self.pool.lease(ConnectionSpec {
            key: UpstreamKey::new(
                request.upstream_id,
                request.config_version,
                request.auth.as_ref(),
            ),
            url: request.url,
            headers: request.headers,
            auth: request.auth,
            dependent: Some(request.principal_id),
            authorization: BootstrapAuthorization::Discover(permit),
        })?;
        let peer = lease.peer().await;
        // Invalidation can interrupt bootstrap before it returns a peer.
        permit.check(&self.policy)?;
        let peer = peer?;
        let mut tools = Vec::new();
        let mut names = HashSet::new();
        let mut cursors = HashSet::new();
        let mut cursor = None;
        let mut budget = DiscoveryBudget::default();
        let mut previous_empty = false;
        for _ in 0..MAX_DISCOVERY_PAGES {
            permit.check(&self.policy)?;
            let tracker = RequestTracker::new(
                ExecutionId::new(),
                Arc::clone(&lease),
                peer.clone(),
                Arc::clone(&self.in_flight),
                None,
                Vec::new(),
            );
            let mut call = ListToolsRequest::with_param(
                PaginatedRequestParams::default().with_cursor(cursor.take()),
            );
            call.extensions.insert(Arc::clone(&tracker));
            let response = self
                .request(&tracker, &peer, ClientRequest::ListToolsRequest(call))
                .await?;
            let ServerResult::ListToolsResult(page) = response else {
                return Err(Failure::InvalidResponse);
            };
            let empty = page.tools.is_empty();
            for tool in page.tools {
                let summary = discovery_summary(tool);
                if summary.tool_name.trim().is_empty()
                    || summary
                        .tool_name
                        .bytes()
                        .any(|byte| byte.is_ascii_control())
                {
                    return Err(Failure::InvalidResponse);
                }
                budget.add(&summary)?;
                if !names.insert(summary.tool_name.clone()) {
                    return Err(Failure::InvalidResponse);
                }
                tools.push(summary.into_discovered(request.upstream_id));
            }
            let Some(next) = page.next_cursor else {
                return Ok(tools);
            };
            if next.len() > MAX_CURSOR_BYTES
                || (empty && previous_empty)
                || !cursors.insert(next.clone())
            {
                return Err(Failure::InvalidResponse);
            }
            previous_empty = empty;
            cursor = Some(next);
        }
        Err(Failure::InvalidResponse)
    }

    async fn request(
        &self,
        tracker: &Arc<RequestTracker>,
        peer: &super::pool::ClientPeer,
        request: ClientRequest,
    ) -> Result<ServerResult, Failure> {
        let guard = tracker.guard();
        let handle = peer
            .send_cancellable_request(request, PeerRequestOptions::no_options())
            .await
            .map_err(|_| tracker.failure())?;
        let response = tokio::select! {
            biased;
            () = tracker.stream_rejection().cancelled() => return Err(tracker.failure()),
            response = handle.await_response() => response,
        };
        guard.finish();
        if let Some(failure) = tracker.recorded_failure() {
            return Err(failure);
        }
        response.map_err(|_| tracker.failure())
    }
}

impl UpstreamDispatcher for LiveUpstreamDispatcher {
    fn discover(
        &self,
        request: DiscoverUpstream,
    ) -> DispatchFuture<'_, Result<Vec<DiscoveredUpstreamTool>, Failure>> {
        Box::pin(self.discover_tools(request))
    }

    fn invoke(
        &self,
        request: InvokeUpstream,
        cancellation: UpstreamCancellation,
    ) -> DispatchFuture<'_, Result<Bytes, Failure>> {
        Box::pin(async move {
            let (result, response_bytes) = self.invoke_call(request, cancellation).await?;
            // The peer has replied. Graceful shutdown can now drain this
            // execution through serialization, sealing and the terminal CAS.
            let serialize = move || {
                let bytes = serde_json::to_vec(&result).map_err(|_| Failure::InvalidResponse)?;
                if bytes.len() > MAX_RESPONSE_BYTES {
                    return Err(Failure::InvalidResponse);
                }
                Ok(Bytes::from(bytes))
            };
            if response_bytes >= SERIALIZE_OFFLOAD_BYTES {
                tokio::task::spawn_blocking(serialize)
                    .await
                    .map_err(|_| Failure::InvalidResponse)?
            } else {
                serialize()
            }
        })
    }

    fn cancel(&self, execution_id: ExecutionId) {
        self.in_flight.cancel_once(execution_id);
    }

    fn pool_connections_count(&self) -> usize {
        self.pool.connections()
    }

    fn invalidate(&self, invalidation: UpstreamInvalidation) {
        self.invalidate_policy();
        self.pool.invalidate(invalidation);
    }

    fn invalidation_epoch(&self) -> u64 {
        self.policy.invalidations.load(Ordering::Acquire)
    }

    fn invalidate_policy(&self) {
        self.policy.invalidations.fetch_add(1, Ordering::Release);
    }

    fn shutdown(&self, deadline: tokio::time::Instant) -> DispatchFuture<'_, ()> {
        self.in_flight.stop();
        Box::pin(self.pool.shutdown(deadline))
    }
}

impl Drop for LiveUpstreamDispatcher {
    fn drop(&mut self) {
        self.in_flight.stop();
    }
}

fn discovery_summary(tool: Tool) -> DiscoveredToolSummary {
    DiscoveredToolSummary {
        tool_name: tool.name.into_owned(),
        description: tool.description.map(std::borrow::Cow::into_owned),
        input_schema: Value::Object(Arc::unwrap_or_clone(tool.input_schema)),
        annotations: tool.annotations.map(|annotations| ToolAnnotations {
            title: annotations.title,
            read_only_hint: annotations.read_only_hint,
            destructive_hint: annotations.destructive_hint,
            idempotent_hint: annotations.idempotent_hint,
            open_world_hint: annotations.open_world_hint,
        }),
    }
}
