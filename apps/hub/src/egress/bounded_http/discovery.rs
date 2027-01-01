use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use efferian_protocol::{
    MAX_UPSTREAM_HEADERS, SecretString, sha256_hex, validate_http_header_value,
    validate_upstream_mcp_auth_header_name, validate_upstream_mcp_header_name,
};
use futures_util::future::BoxFuture;
use http::{HeaderMap, HeaderName, HeaderValue};
use rmcp::{
    ClientCacheConfig, ClientLifecycleMode, ClientServiceExt, Peer, RoleClient,
    model::{ClientRequest, PaginatedRequestParams, ProtocolVersion},
    transport::{
        StreamableHttpClientTransport, streamable_http_client::StreamableHttpClientTransportConfig,
    },
};
use tokio::sync::{Semaphore, watch};

use super::{
    ApiError, ApiResult, BoundedHttpClient, EgressClient, MAX_RESPONSE_BYTES, invalid, timed_out,
};
use crate::http::Held;

const MAX_PAGES: usize = 512;
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(30);
const FRAMING_HEADROOM: usize = 8;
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
    check: impl Fn() -> F + Send + Sync + 'static,
) -> (ApiResult<DiscoveredCatalog>, Option<DiscoveryCleanup>)
where
    F: Future<Output = ApiResult<()>> + Send + 'static,
{
    let (client, owner, worker_done) = BoundedHttpClient::new(egress, held_headers, cpu, check);
    let scan = Arc::clone(&client.scan);
    let result = match tokio::time::timeout(DISCOVERY_TIMEOUT, client.run(url)).await {
        Ok(result) => result,
        Err(_) => Err(timed_out()),
    };
    // Drop `owner` to cancel any in-flight `post` immediately, then wait for
    // `rmcp`'s transport worker to drop its last `BoundedHttpClient` clone so
    // `Arc::try_unwrap(scan)` reclaims all discovery state deterministically
    // on `Ok`, bootstrap/mid-stream `Err`, and `DISCOVERY_TIMEOUT`.
    drop(owner);
    worker_done.closed().await;
    let cleanup = Arc::try_unwrap(scan).ok().map(DiscoveryCleanup);
    (result, cleanup)
}

impl BoundedHttpClient {
    pub(super) fn new<F>(
        egress: EgressClient,
        held_headers: Held<DiscoveryHeaders>,
        cpu: Arc<Semaphore>,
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
            exchange: Mutex::new(Exchange::Ready(Expected::Discover)),
            catalog: Mutex::new(Some(Catalog::default())),
            cursors: Mutex::new(BTreeSet::new()),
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

    pub(super) async fn run(self, url: String) -> ApiResult<DiscoveredCatalog> {
        let scan = self.scan.clone();
        let config = StreamableHttpClientTransportConfig::with_uri(url)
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
}

fn header_name(name: &str) -> ApiResult<HeaderName> {
    HeaderName::from_bytes(name.as_bytes()).map_err(|_| ApiError::bad_input())
}

fn header_value(value: &str) -> ApiResult<HeaderValue> {
    validate_http_header_value(value).map_err(|_| ApiError::bad_input())?;
    let mut value = HeaderValue::from_bytes(value.as_bytes()).map_err(|_| ApiError::bad_input())?;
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
    Received(Vec<String>),
    Failed(ApiError),
}

pub(super) struct Scan {
    pub owner: watch::Sender<()>,
    pub cpu: Arc<Semaphore>,
    check: Box<dyn Fn() -> BoxFuture<'static, ApiResult<()>> + Send + Sync>,
    exchange: Mutex<Exchange>,
    catalog: Mutex<Option<Catalog>>,
    cursors: Mutex<BTreeSet<String>>,
    // Keep `headers: Held<DiscoveryHeaders>` last so Rust's top-to-bottom drop
    // order frees `exchange`, `catalog`, and `cursors`, then scrubs
    // `auth`/`literals` strictly before releasing the discovery slot.
    headers: Held<DiscoveryHeaders>,
}

impl Scan {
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

    pub(super) fn take_catalog(&self) -> ApiResult<Catalog> {
        self.catalog().take().ok_or_else(invalid)
    }

    pub(super) fn put_catalog(&self, catalog: Catalog) {
        *self.catalog() = Some(catalog);
    }

    fn cleanup_bytes(&self) -> usize {
        self.headers
            .value
            .bytes()
            .saturating_add(self.catalog().as_ref().map_or(0, Catalog::bytes))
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

    pub(super) async fn authorize(&self, headers: &mut HeaderMap) -> ApiResult<()> {
        (self.check)().await?;
        let configured = &self.headers.value;
        if configured.literals.is_empty() {
            if let Some((name, secret)) = &configured.auth {
                headers.try_reserve(1).map_err(|_| ApiError::internal())?;
                add_header(
                    headers,
                    name.clone(),
                    header_value(secret.expose_secret()).map_err(|_| ApiError::internal())?,
                )
                .map_err(|_| ApiError::internal())?;
            }
            return Ok(());
        }
        let mut combined = configured.literals.clone();
        combined
            .try_reserve(headers.len() + usize::from(configured.auth.is_some()))
            .map_err(|_| ApiError::internal())?;
        for (name, value) in headers.iter() {
            add_header(&mut combined, name.clone(), value.clone())
                .map_err(|_| ApiError::internal())?;
        }
        if let Some((name, secret)) = &configured.auth {
            add_header(
                &mut combined,
                name.clone(),
                header_value(secret.expose_secret()).map_err(|_| ApiError::internal())?,
            )
            .map_err(|_| ApiError::internal())?;
        }
        *headers = combined;
        Ok(())
    }

    pub(super) fn received(&self, names: Vec<String>) {
        *self.exchange() = Exchange::Received(names);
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

    async fn collect(&self, peer: &Peer<RoleClient>) -> ApiResult<DiscoveredCatalog> {
        let mut params = None;
        for _ in 0..MAX_PAGES {
            *self.exchange() = Exchange::Ready(Expected::List);
            let listed = peer.list_tools(params).await.map_err(|_| self.failure())?;
            let Exchange::Received(names) =
                std::mem::replace(&mut *self.exchange(), Exchange::Sent)
            else {
                return Err(invalid());
            };

            // rmcp can silently omit tools with invalid header annotations.
            // Compare the exact page before retaining the unfiltered projection.
            if listed.tools.len() != names.len() {
                return Err(invalid());
            }
            for (name, sdk) in names.into_iter().zip(listed.tools) {
                if name != sdk.name {
                    return Err(invalid());
                }
            }
            let Some(cursor) = listed.next_cursor else {
                let catalog = self.take_catalog()?;
                if !catalog.closed {
                    self.put_catalog(catalog);
                    return Err(invalid());
                }
                return Ok(DiscoveredCatalog {
                    json: catalog.json,
                    entries: catalog.entries,
                });
            };
            if !self.cursors().insert(sha256_hex(cursor.as_bytes())) {
                return Err(invalid());
            }
            params = Some(PaginatedRequestParams::default().with_cursor(Some(cursor)));
        }
        Err(invalid())
    }
}
