use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use efferian_protocol::{
    MAX_UPSTREAM_HEADERS, SecretString, validate_http_header_value,
    validate_upstream_mcp_auth_header_name, validate_upstream_mcp_header_name,
};
use futures_util::future::BoxFuture;
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use rmcp::{
    ClientCacheConfig, ClientLifecycleMode, ClientServiceExt, Peer, RoleClient,
    model::{ClientJsonRpcMessage, ClientRequest, PaginatedRequestParams, ProtocolVersion},
    transport::{
        StreamableHttpClientTransport, streamable_http_client::StreamableHttpClientTransportConfig,
    },
};
use tokio::sync::{Semaphore, watch};

use super::{
    ApiError, ApiResult, BoundedHttpClient, EgressClient, MAX_RESPONSE_BYTES, invalid,
    reply::PageCheck, timed_out, unavailable,
};
use crate::http::{Held, JSON_OFFLOAD_BYTES};

const MAX_PAGES: usize = 512;
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(30);
const FRAMING_HEADROOM: usize = 8;
pub(super) const SDK_PLACEHOLDER_URI: &str = "https://upstream.invalid/mcp";
const ENTRY_OVERHEAD: usize =
    std::mem::size_of::<HeaderName>() + std::mem::size_of::<HeaderValue>();

/// Validated, pre-hashed literal and authentication headers for a single
/// upstream discovery run, constructed on `cpu_offload` and dropped off
/// Tokio workers on completed (`Ok`, `Err`, or timeout) runs.
pub(crate) struct DiscoveryHeaders {
    literals: HeaderMap,
    auth: Option<(HeaderName, SecretString)>,
    bytes: usize,
}

impl DiscoveryHeaders {
    pub(crate) fn build(
        headers: BTreeMap<String, String>,
        auth: Option<(String, SecretString)>,
    ) -> ApiResult<Self> {
        // Leave room for the SDK, authentication and HTTP framing headers.
        if headers.len() > MAX_UPSTREAM_HEADERS {
            return Err(ApiError::bad_input());
        }
        let capacity = headers.len() + usize::from(auth.is_some()) + FRAMING_HEADROOM;
        let mut literals =
            HeaderMap::try_with_capacity(capacity).map_err(|_| ApiError::bad_input())?;
        let mut bytes = 0usize;
        for (name, value) in headers {
            validate_upstream_mcp_header_name(&name).map_err(|_| ApiError::bad_input())?;
            bytes = bytes
                .saturating_add(ENTRY_OVERHEAD)
                .saturating_add(name.len())
                .saturating_add(value.len());
            add_header(&mut literals, header_name(&name)?, header_value(&value)?)?;
        }
        let auth = match auth {
            Some((name, value)) => {
                validate_upstream_mcp_auth_header_name(&name).map_err(|_| ApiError::bad_input())?;
                validate_http_header_value(value.expose_secret())
                    .map_err(|_| ApiError::bad_input())?;
                let name = header_name(&name)?;
                if literals.contains_key(&name) {
                    return Err(ApiError::bad_input());
                }
                bytes = bytes
                    .saturating_add(ENTRY_OVERHEAD)
                    .saturating_add(name.as_str().len())
                    .saturating_add(value.expose_secret().len());
                Some((name, value))
            }
            None => None,
        };
        Ok(Self {
            literals,
            auth,
            bytes,
        })
    }

    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }
}

/// Complete canonical JSON array of discovered tools plus each element's byte
/// span and pre-computed SHA-256 contract digest so callers can build
/// `UpstreamDetail` without re-parsing or re-hashing the 1 MiB catalog.
#[derive(Debug)]
pub(crate) struct DiscoveredCatalog {
    pub json: String,
    pub entries: Vec<((usize, usize), String)>,
}

/// Opaque teardown handle owning `Scan` (including any retained `Catalog`,
/// pagination cursors, validated headers/secrets, and the `discovery_slots`
/// permit) so callers can drop all discovery state off Tokio workers.
pub(crate) struct DiscoveryCleanup(Scan);

impl DiscoveryCleanup {
    pub(crate) fn bytes(&self) -> usize {
        self.0.cleanup_bytes()
    }
}

pub(crate) async fn discover<F>(
    egress: EgressClient,
    held_headers: Held<DiscoveryHeaders>,
    cpu: Arc<Semaphore>,
    url: String,
    shutdown: watch::Receiver<bool>,
    check: impl Fn() -> F + Send + Sync + 'static,
) -> (ApiResult<DiscoveredCatalog>, Option<DiscoveryCleanup>)
where
    F: Future<Output = ApiResult<()>> + Send + 'static,
{
    let (client, owner, worker_done) =
        BoundedHttpClient::new(egress, held_headers, cpu, url, check);
    run_discover(client, owner, worker_done, shutdown).await
}

pub(super) async fn run_discover(
    client: BoundedHttpClient,
    owner: watch::Receiver<()>,
    worker_done: watch::Sender<()>,
    mut shutdown: watch::Receiver<bool>,
) -> (ApiResult<DiscoveredCatalog>, Option<DiscoveryCleanup>) {
    let scan = Arc::clone(&client.scan);
    let run_result = tokio::select! {
        biased;
        _ = shutdown.wait_for(|stopped| *stopped) => Err(ApiError::overloaded()),
        done = tokio::time::timeout(DISCOVERY_TIMEOUT, client.run()) => match done {
            Ok(result) => result,
            Err(_) => Err(timed_out()),
        },
    };
    // Drop `owner` to cancel any in-flight `post` immediately, then wait for
    // `rmcp`'s transport worker and any offloaded `spawn_blocking` jobs to drop
    // their `_worker_alive` handles so `Arc::try_unwrap(scan)` reclaims all
    // discovery state deterministically on `Ok`, `Err`, `DISCOVERY_TIMEOUT`,
    // and graceful shutdown.
    drop(owner);
    worker_done.closed().await;
    let mut cleanup = Arc::try_unwrap(scan).ok().map(DiscoveryCleanup);
    let result = match run_result {
        Ok(()) => match cleanup.as_mut().and_then(|c| c.0.take_closed_catalog()) {
            Some(catalog) => Ok(catalog),
            None => Err(invalid()),
        },
        Err(err) => Err(err),
    };
    (result, cleanup)
}

impl BoundedHttpClient {
    pub(super) fn new<F>(
        egress: EgressClient,
        held_headers: Held<DiscoveryHeaders>,
        cpu: Arc<Semaphore>,
        url: String,
        check: impl Fn() -> F + Send + Sync + 'static,
    ) -> (Self, watch::Receiver<()>, watch::Sender<()>)
    where
        F: Future<Output = ApiResult<()>> + Send + 'static,
    {
        let (owner, guard) = watch::channel(());
        let (worker_done, worker_alive) = watch::channel(());
        let scan = Arc::new(Scan {
            owner,
            cpu,
            check: Box::new(move || Box::pin(check())),
            decoded_bytes: AtomicUsize::new(0),
            #[cfg(test)]
            cpu_waiters: AtomicUsize::new(0),
            exchange: Mutex::new(Exchange::Ready(Expected::Discover)),
            catalog: Mutex::new(Some(Catalog::default())),
            cursors: Mutex::new(BTreeSet::new()),
            url: SecretString::new(url),
            headers: held_headers,
        });
        (
            Self {
                egress,
                scan,
                _worker_alive: worker_alive,
            },
            guard,
            worker_done,
        )
    }

    pub(super) async fn run(self) -> ApiResult<()> {
        let scan = self.scan.clone();
        let config = StreamableHttpClientTransportConfig::with_uri(SDK_PLACEHOLDER_URI)
            .max_concurrent_requests(1)
            .max_json_response_size(MAX_RESPONSE_BYTES)
            .max_sse_event_size(MAX_RESPONSE_BYTES)
            .reinit_on_expired_session(false);
        let transport = StreamableHttpClientTransport::with_client(self, config);
        match ()
            .serve_with_lifecycle(
                transport,
                ClientLifecycleMode::Discover {
                    preferred_versions: vec![ProtocolVersion::V_2026_07_28],
                },
            )
            .await
        {
            Ok(mut peer) => {
                peer.set_response_cache_config(
                    ClientCacheConfig::disabled().with_serve_stale_on_error(false),
                )
                .await;
                let tools = scan.collect(&peer).await;
                match peer.close().await {
                    Ok(_) => tools,
                    Err(_) => Err(ApiError::internal()),
                }
            }
            Err(_) => Err(scan.failure()),
        }
    }

    pub(super) async fn prepare_post(
        &self,
        headers: HeaderMap,
        message: ClientJsonRpcMessage,
    ) -> ApiResult<reqwest::Request> {
        (self.scan.check)().await?;
        let cursor_bytes = match &message {
            ClientJsonRpcMessage::Request(req) => match &req.request {
                ClientRequest::ListToolsRequest(list) => list
                    .params
                    .as_ref()
                    .and_then(|p| p.cursor.as_deref())
                    .map_or(0, |cursor| cursor.len().saturating_mul(6)),
                _ => 0,
            },
            _ => 0,
        };
        let work_bytes = self
            .scan
            .headers
            .value
            .bytes()
            .saturating_add(self.scan.url().len())
            .saturating_add(cursor_bytes);
        if work_bytes < JSON_OFFLOAD_BYTES {
            return build_post(&self.egress, &self.scan, headers, &message);
        }
        #[cfg(test)]
        let _waiter = self.scan.track_cpu_waiter();
        let permit = self
            .scan
            .cpu
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| ApiError::internal())?;
        #[cfg(test)]
        drop(_waiter);
        let egress = self.egress.clone();
        let scan = Arc::clone(&self.scan);
        let worker_alive = self._worker_alive.clone();
        tokio::task::spawn_blocking(move || {
            // Reverse drop order frees `egress`/`headers`/`message`, then
            // `scan` (under `_permit`), then `_permit`, and `_worker_alive` last.
            let _worker_alive = worker_alive;
            let _permit = permit;
            let scan = scan;
            let egress = egress;
            let headers = headers;
            let message = message;
            build_post(&egress, &scan, headers, &message)
        })
        .await
        .map_err(|_| ApiError::internal())?
    }
}

fn build_post(
    egress: &EgressClient,
    scan: &Scan,
    headers: HeaderMap,
    message: &ClientJsonRpcMessage,
) -> ApiResult<reqwest::Request> {
    let combined = scan.build_authorized_headers(headers)?;
    let body = serde_json::to_vec(message).map_err(|_| ApiError::internal())?;
    egress
        .prepare_request(Method::POST, scan.url(), combined, Some(body.into()))
        .map_err(|_| unavailable())
}

fn header_name(name: &str) -> ApiResult<HeaderName> {
    HeaderName::from_bytes(name.as_bytes()).map_err(|_| ApiError::bad_input())
}

fn header_value(value: &str) -> ApiResult<HeaderValue> {
    validate_http_header_value(value).map_err(|_| ApiError::bad_input())?;
    sensitive_header_value(value).map_err(|_| ApiError::bad_input())
}

fn sensitive_header_value(value: &str) -> ApiResult<HeaderValue> {
    let mut value = HeaderValue::from_bytes(value.as_bytes()).map_err(|_| ApiError::internal())?;
    value.set_sensitive(true);
    Ok(value)
}

fn add_header(headers: &mut HeaderMap, name: HeaderName, value: HeaderValue) -> ApiResult<()> {
    let Ok(http::header::Entry::Vacant(slot)) = headers.try_entry(name) else {
        return Err(ApiError::bad_input());
    };
    slot.try_insert(value).map_err(|_| ApiError::bad_input())?;
    Ok(())
}

// Kept inside `Scan` across network awaits and only moved into `reply::decode`
// (on `spawn_blocking` once over threshold) so failures or timeouts never drop
// accumulated catalog allocations on Tokio worker threads.
pub(super) struct Catalog {
    pub seen: BTreeSet<String>,
    pub json: String,
    pub entries: Vec<((usize, usize), String)>,
    pub closed: bool,
}

impl Catalog {
    pub(super) fn bytes(&self) -> usize {
        self.json
            .len()
            .saturating_add(self.seen.len().saturating_mul(64))
            .saturating_add(self.entries.len().saturating_mul(96))
    }
}

impl Default for Catalog {
    fn default() -> Self {
        Self {
            seen: BTreeSet::new(),
            json: String::from("["),
            entries: Vec::new(),
            closed: false,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Expected {
    Discover,
    List,
}

// Exactly one RPC may cross the send boundary at a time. Only the driver
// authorizes the next POST. Even a lifecycle negotiation retry is rejected.
enum Exchange {
    Ready(Expected),
    Sent,
    Received(PageCheck),
    Failed(ApiError),
}

#[cfg(test)]
pub(super) struct CpuWaiterGuard<'a>(&'a AtomicUsize);

#[cfg(test)]
impl Drop for CpuWaiterGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

pub(super) struct Scan {
    pub owner: watch::Sender<()>,
    pub cpu: Arc<Semaphore>,
    check: Box<dyn Fn() -> BoxFuture<'static, ApiResult<()>> + Send + Sync>,
    decoded_bytes: AtomicUsize,
    #[cfg(test)]
    cpu_waiters: AtomicUsize,
    exchange: Mutex<Exchange>,
    catalog: Mutex<Option<Catalog>>,
    cursors: Mutex<BTreeSet<String>>,
    url: SecretString,
    // Keep `headers: Held<DiscoveryHeaders>` last so Rust's top-to-bottom drop
    // order frees `exchange`, `catalog`, `cursors`, and scrubs `url` and
    // `auth`/`literals` strictly before releasing the discovery slot.
    headers: Held<DiscoveryHeaders>,
}

impl Scan {
    pub(super) fn url(&self) -> &str {
        self.url.expose_secret()
    }

    #[cfg(test)]
    pub(super) fn track_cpu_waiter(&self) -> CpuWaiterGuard<'_> {
        self.cpu_waiters.fetch_add(1, Ordering::SeqCst);
        CpuWaiterGuard(&self.cpu_waiters)
    }

    #[cfg(test)]
    pub(super) fn cpu_waiters(&self) -> usize {
        self.cpu_waiters.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(super) fn decoded_bytes(&self) -> usize {
        self.decoded_bytes.load(Ordering::Relaxed)
    }
    fn exchange(&self) -> MutexGuard<'_, Exchange> {
        self.exchange
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn catalog(&self) -> MutexGuard<'_, Option<Catalog>> {
        self.catalog
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn cursors(&self) -> MutexGuard<'_, BTreeSet<String>> {
        self.cursors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn record_decoded_bytes(&self, len: usize) -> usize {
        self.decoded_bytes
            .fetch_add(len, Ordering::Relaxed)
            .saturating_add(len)
    }

    pub(super) fn catalog_bytes(&self) -> usize {
        self.catalog().as_ref().map_or(0, Catalog::bytes)
    }

    pub(super) fn take_catalog(&self) -> ApiResult<Catalog> {
        self.catalog().take().ok_or_else(invalid)
    }

    pub(super) fn put_catalog(&self, catalog: Catalog) {
        *self.catalog() = Some(catalog);
    }

    fn is_catalog_closed(&self) -> bool {
        self.catalog()
            .as_ref()
            .is_some_and(|catalog| catalog.closed)
    }

    fn take_closed_catalog(&self) -> Option<DiscoveredCatalog> {
        let mut guard = self.catalog();
        if !guard.as_ref().is_some_and(|catalog| catalog.closed) {
            return None;
        }
        let catalog = guard.take()?;
        Some(DiscoveredCatalog {
            json: catalog.json,
            entries: catalog.entries,
        })
    }

    fn cleanup_bytes(&self) -> usize {
        self.headers
            .value
            .bytes()
            .saturating_add(self.url.len())
            .saturating_add(self.catalog_bytes())
            .saturating_add(self.cursors().len().saturating_mul(96))
    }

    pub(super) fn begin(&self, request: &ClientRequest) -> ApiResult<Expected> {
        let Exchange::Ready(expected) = std::mem::replace(&mut *self.exchange(), Exchange::Sent)
        else {
            return Err(invalid());
        };
        if !matches!(
            (expected, request),
            (Expected::Discover, ClientRequest::DiscoverRequest(_))
                | (Expected::List, ClientRequest::ListToolsRequest(_))
        ) {
            return Err(invalid());
        }
        Ok(expected)
    }

    fn build_authorized_headers(&self, mut headers: HeaderMap) -> ApiResult<HeaderMap> {
        let configured = &self.headers.value;
        if configured.literals.is_empty() {
            if let Some((name, secret)) = &configured.auth {
                headers.try_reserve(1).map_err(|_| ApiError::internal())?;
                add_header(
                    &mut headers,
                    name.clone(),
                    sensitive_header_value(secret.expose_secret())?,
                )
                .map_err(|_| ApiError::internal())?;
            }
            return Ok(headers);
        }
        let mut combined = configured.literals.clone();
        combined
            .try_reserve(headers.len() + usize::from(configured.auth.is_some()))
            .map_err(|_| ApiError::internal())?;
        for (name, value) in headers {
            let name = name.ok_or_else(ApiError::internal)?;
            add_header(&mut combined, name, value).map_err(|_| ApiError::internal())?;
        }
        if let Some((name, secret)) = &configured.auth {
            add_header(
                &mut combined,
                name.clone(),
                sensitive_header_value(secret.expose_secret())?,
            )
            .map_err(|_| ApiError::internal())?;
        }
        Ok(combined)
    }

    pub(super) fn received(&self, page: PageCheck) {
        *self.exchange() = Exchange::Received(page);
    }

    pub(super) fn failed(&self, error: ApiError) {
        *self.exchange() = Exchange::Failed(error);
    }

    fn failure(&self) -> ApiError {
        match &*self.exchange() {
            Exchange::Failed(error) => error.clone(),
            _ => invalid(),
        }
    }

    async fn collect(&self, peer: &Peer<RoleClient>) -> ApiResult<()> {
        let mut params = None;
        for _ in 0..MAX_PAGES {
            *self.exchange() = Exchange::Ready(Expected::List);
            let listed = peer.list_tools(params).await.map_err(|_| self.failure())?;
            let Exchange::Received(page) = std::mem::replace(&mut *self.exchange(), Exchange::Sent)
            else {
                return Err(invalid());
            };

            // rmcp can silently omit tools with invalid header annotations.
            // Compare the exact page before retaining the unfiltered projection.
            if listed.tools.len() != page.names.len() {
                return Err(invalid());
            }
            for (name, sdk) in page.names.into_iter().zip(listed.tools) {
                if name != sdk.name {
                    return Err(invalid());
                }
            }
            let Some(cursor) = listed.next_cursor else {
                return if page.cursor_digest.is_none() && self.is_catalog_closed() {
                    Ok(())
                } else {
                    Err(invalid())
                };
            };
            let Some(cursor_digest) = page.cursor_digest else {
                return Err(invalid());
            };
            if !self.cursors().insert(cursor_digest) {
                return Err(invalid());
            }
            params = Some(PaginatedRequestParams::default().with_cursor(Some(cursor)));
        }
        Err(invalid())
    }
}
