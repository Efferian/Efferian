use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use efferian_protocol::{
    API_CONTRACT_VERSION, HEADER_CONTRACT_VERSION, HEADER_HISTORY_ID, HEADER_HUB_ID, HistoryId,
    HubId, PROBLEM_JSON_MEDIA_TYPE, ProblemDetails, SecretString, ZeroizingBytes, canonicalize_ip,
    deserialize_object, hub_url_is_loopback, parse_hub_base_url,
};
use reqwest::{
    Method, RequestBuilder, Response, StatusCode,
    dns::{Addrs, Name, Resolve, Resolving},
    header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue},
};
use rustls::{ClientConfig, RootCertStore, crypto::ring};
use rustls_pki_types::{
    CertificateDer,
    pem::{PemObject, SectionKind},
};
use serde::de::DeserializeOwned;
use tokio::{sync::Mutex, time::Instant};
use url::Url;
use zeroize::Zeroizing;

use crate::ClientError;

pub(crate) const MAX_PEM_BYTES: usize = 1024 * 1024;
const JSON_RESPONSE_LIMIT: usize = 8 * 1024 * 1024;
const PROBLEM_RESPONSE_LIMIT: usize = 256 * 1024;
const PROBLEM_READ_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_TOKEN_BYTES: usize = 512;

macro_rules! bearer_credential {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Debug)]
        pub struct $name(SecretString);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self, ClientError> {
                Self::from_secret(SecretString::new(value))
            }

            pub fn from_secret(secret: SecretString) -> Result<Self, ClientError> {
                if secret.len() > MAX_TOKEN_BYTES
                    || secret.is_empty()
                    || !secret.expose_secret().bytes().all(|byte| byte.is_ascii_graphic())
                {
                    return Err(ClientError::InvalidCredential);
                }
                Ok(Self(secret))
            }

            pub fn expose_secret(&self) -> &str {
                self.0.expose_secret()
            }
        }
    };
}

bearer_credential!(/// Principal credential for the Hub REST API.
    ApiToken);
bearer_credential!(/// Once-issued credential for exchanging a node enrollment ticket.
    EnrollmentToken);
bearer_credential!(/// Enrolled node credential for opening the Hub WebSocket bridge.
    NodeToken);

pub(crate) enum Auth<'a> {
    Api,
    /// Catalog and execution reads are scoped to a verified installation too.
    PinnedApi,
    Enrollment(&'a EnrollmentToken),
    Node(&'a NodeToken),
}

#[derive(Clone, Copy)]
pub(crate) enum RequestTimeout {
    Json,
    Opening(Duration),
}

type ProbeFuture = Pin<Box<dyn Future<Output = Result<(), ClientError>> + Send>>;

#[derive(Default)]
struct ProbeState {
    waiters: usize,
    probe: Option<ProbeFuture>,
}

#[derive(Default)]
struct IdentityCheck {
    verified: AtomicBool,
    poller: Mutex<()>,
    state: std::sync::Mutex<ProbeState>,
}

impl IdentityCheck {
    fn lock_state(&self) -> std::sync::MutexGuard<'_, ProbeState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    async fn run(
        &self,
        deadline: Instant,
        make_probe: impl FnOnce() -> ProbeFuture,
    ) -> Result<(), ClientError> {
        if self.verified.load(Ordering::Acquire) {
            return Ok(());
        }
        let elapsed = || ClientError::Timeout("checking the Hub identity");
        let remaining = || {
            deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or_else(elapsed)
        };
        {
            let mut state = self.lock_state();
            state.waiters += 1;
        }
        // Drop order matters: `lease` hands off or discards the probe before
        // `_turn` wakes the next waiter, and `_waiter` clears any orphan if
        // the last waiter leaves concurrently.
        let _waiter = ActiveWaiter(self);
        let _turn = tokio::time::timeout(remaining()?, self.poller.lock())
            .await
            .map_err(|_| elapsed())?;
        if self.verified.load(Ordering::Acquire) {
            return Ok(());
        }
        let existing = self.lock_state().probe.take();
        let probe = match existing {
            Some(probe) => probe,
            None => {
                remaining()?;
                make_probe()
            }
        };
        let mut lease = ProbeLease {
            probe: None,
            check: self,
        };
        let fut = lease.probe.insert(probe);
        match tokio::time::timeout(remaining()?, fut.as_mut()).await {
            Ok(Ok(())) => {
                lease.probe = None;
                self.verified.store(true, Ordering::Release);
                Ok(())
            }
            Ok(Err(error)) => {
                lease.probe = None;
                Err(error)
            }
            Err(_) => Err(elapsed()),
        }
    }
}

struct ActiveWaiter<'a>(&'a IdentityCheck);

impl Drop for ActiveWaiter<'_> {
    fn drop(&mut self) {
        let orphaned = {
            let mut state = self.0.lock_state();
            state.waiters -= 1;
            if state.waiters == 0 {
                state.probe.take()
            } else {
                None
            }
        };
        drop(orphaned);
    }
}

struct ProbeLease<'a> {
    probe: Option<ProbeFuture>,
    check: &'a IdentityCheck,
}

impl Drop for ProbeLease<'_> {
    fn drop(&mut self) {
        let Some(probe) = self.probe.take() else {
            return;
        };
        if std::thread::panicking() {
            drop(probe);
            return;
        }
        let mut state = self.check.lock_state();
        if state.waiters > 1 {
            let replaced = state.probe.replace(probe);
            drop(state);
            drop(replaced);
        } else {
            drop(state);
            drop(probe);
        }
    }
}

struct HubTransport {
    identity: IdentityCheck,
    client: reqwest::Client,
    base_url: Url,
    hub_id: Option<HubId>,
    history_id: Option<HistoryId>,
    json_timeout: Duration,
    handshake_timeout: Duration,
    event_idle_timeout: Duration,
}

/// An asynchronous client for one Hub. Clones share a TLS config and connection pool.
#[derive(Clone)]
pub struct HubClient {
    transport: Arc<HubTransport>,
    api_token: Option<Arc<ApiToken>>,
}

/// Configuration for a [HubClient]. Apply overrides before calling [Self::build].
#[must_use]
pub struct HubClientBuilder {
    base_url: String,
    hub_id: Option<HubId>,
    history_id: Option<HistoryId>,
    ca_cert_pem: Option<Vec<u8>>,
    #[cfg(unix)]
    unix_socket: Option<std::path::PathBuf>,
    allow_insecure_http: bool,
    connect_timeout: Duration,
    json_timeout: Duration,
    handshake_timeout: Duration,
    event_idle_timeout: Duration,
}

impl HubClientBuilder {
    /// Pin the identity sent to the Hub, in addition to checking its TLS certificate.
    pub fn hub_id(mut self, hub_id: HubId) -> Self {
        self.hub_id = Some(hub_id);
        self
    }

    /// Pin the history used for mutations, tool preparation, tests and bridge connections.
    pub fn history_id(mut self, history_id: HistoryId) -> Self {
        self.history_id = Some(history_id);
        self
    }

    /// Send every request, including identity checks and upgrades, over this
    /// Unix socket. The caller must trust the socket and its parent directory.
    /// Use a loopback HTTP IP address without a path prefix or CA bundle.
    /// The URL supplies the Host header. There is no fallback to TCP.
    #[cfg(unix)]
    pub fn unix_socket(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.unix_socket = Some(path.into());
        self
    }

    /// Add a PEM bundle of CA certificates to the WebPKI trust roots.
    pub fn ca_cert_pem(mut self, pem: impl AsRef<[u8]>) -> Self {
        let pem = pem.as_ref();
        self.ca_cert_pem = Some(if pem.len() <= MAX_PEM_BYTES {
            pem.to_vec()
        } else {
            Vec::new()
        });
        self
    }

    /// Allow plaintext connections to non-loopback Hubs.
    pub fn allow_insecure_http(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }

    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Set the total timeout for each REST request, including the identity check.
    pub fn json_timeout(mut self, timeout: Duration) -> Self {
        self.json_timeout = timeout;
        self
    }

    /// Set the timeout for opening NDJSON and WebSocket connections.
    pub fn handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Set the maximum interval without new bytes in an open NDJSON connection.
    pub fn event_idle_timeout(mut self, timeout: Duration) -> Self {
        self.event_idle_timeout = timeout;
        self
    }

    pub fn build(self) -> Result<HubClient, ClientError> {
        self.build_with_localhost_resolver(SystemResolver::new())
    }

    fn build_with_localhost_resolver(
        self,
        resolver: impl Resolve + 'static,
    ) -> Result<HubClient, ClientError> {
        let base_url =
            parse_hub_base_url(&self.base_url, true).map_err(|_| ClientError::InvalidHubUrl)?;
        let plaintext = base_url.scheme() == "http";
        let loopback = hub_url_is_loopback(&base_url);
        #[cfg(unix)]
        if self.unix_socket.is_some() && (!plaintext || !loopback || self.ca_cert_pem.is_some()) {
            return Err(ClientError::InvalidUnixSocket);
        }
        if plaintext && !loopback && !self.allow_insecure_http {
            return Err(ClientError::InsecureHttp);
        }

        let mut transport = reqwest::Client::builder()
            .connect_timeout(self.connect_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .http1_only()
            .use_preconfigured_tls(tls_config(self.ca_cert_pem.as_deref())?);
        #[cfg(unix)]
        if let Some(path) = self.unix_socket {
            if !path.is_absolute() || path.as_os_str().as_encoded_bytes().contains(&0) {
                return Err(ClientError::InvalidUnixSocket);
            }
            // Validate the input before URL normalization can hide a path
            // prefix or expand a non-literal address such as 127.1.
            let (_, authority) = self
                .base_url
                .trim_end_matches('/')
                .split_once("://")
                .ok_or(ClientError::InvalidUnixSocket)?;
            let address = authority
                .parse::<std::net::SocketAddr>()
                .or_else(|_| format!("{authority}:80").parse())
                .map_err(|_| ClientError::InvalidUnixSocket)?;
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert(
                reqwest::header::HOST,
                HeaderValue::from_str(&address.to_string())
                    .map_err(|_| ClientError::InvalidUnixSocket)?,
            );
            transport = transport.unix_socket(path).default_headers(headers);
        }
        if plaintext && loopback {
            transport = transport.no_proxy();
        }
        if plaintext
            && loopback
            && base_url.host_str() == Some("localhost")
            && !self.allow_insecure_http
        {
            transport = transport.dns_resolver(Arc::new(LoopbackOnlyResolver(resolver)));
        } else {
            transport = transport.dns_resolver(Arc::new(resolver));
        }
        let client = transport.build().map_err(ClientError::http)?;

        Ok(HubClient {
            transport: Arc::new(HubTransport {
                client,
                base_url,
                hub_id: self.hub_id,
                history_id: self.history_id,
                identity: IdentityCheck::default(),
                json_timeout: self.json_timeout,
                handshake_timeout: self.handshake_timeout,
                event_idle_timeout: self.event_idle_timeout,
            }),
            api_token: None,
        })
    }
}

impl HubClient {
    pub fn builder(url: impl AsRef<str>) -> HubClientBuilder {
        HubClientBuilder {
            base_url: url.as_ref().to_owned(),
            hub_id: None,
            history_id: None,
            ca_cert_pem: None,
            #[cfg(unix)]
            unix_socket: None,
            allow_insecure_http: false,
            connect_timeout: Duration::from_secs(10),
            json_timeout: Duration::from_secs(40),
            handshake_timeout: Duration::from_secs(15),
            event_idle_timeout: Duration::from_secs(45),
        }
    }

    /// Attach an API token while retaining the existing connection pool and pins.
    #[must_use]
    pub fn with_api_token(&self, token: ApiToken) -> Self {
        Self {
            transport: Arc::clone(&self.transport),
            api_token: Some(Arc::new(token)),
        }
    }

    pub(crate) fn check_identity(
        &self,
        hub_id: HubId,
        history_id: HistoryId,
    ) -> Result<(), ClientError> {
        if self.transport.hub_id.is_some_and(|pinned| pinned != hub_id) {
            return Err(ClientError::HubIdentityMismatch);
        }
        if self
            .transport
            .history_id
            .is_some_and(|pinned| pinned != history_id)
        {
            return Err(ClientError::HistoryChanged);
        }
        Ok(())
    }

    fn require_pins(&self) -> Result<(), ClientError> {
        if self.transport.hub_id.is_none() || self.transport.history_id.is_none() {
            return Err(ClientError::MissingHistoryPin);
        }
        Ok(())
    }

    /// Verify both configured pins anonymously before a credentialed read such
    /// as [Self::me]. Clones share this successful check with pinned requests.
    /// Use [Self::info] to fetch the current identity on every call.
    pub async fn verify_identity(&self) -> Result<(), ClientError> {
        self.require_pins()?;
        self.verify_pins(&Auth::Api).await.map(drop)
    }

    pub(crate) fn public_get(&self, endpoint: &str) -> Result<RequestBuilder, ClientError> {
        Ok(self.transport.client.get(self.url(&[endpoint])?))
    }

    fn url(&self, path: &[&str]) -> Result<Url, ClientError> {
        let mut url = self.transport.base_url.clone();
        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|_| ClientError::InvalidHubUrl)?;
            segments.pop_if_empty().push("v1");
            for segment in path {
                segments.push(validate_segment(segment)?);
            }
        }
        Ok(url)
    }

    /// An incompatible Hub can ignore new headers. Verify its public contract
    /// before sending any pinned request or presenting an enrollment or node credential.
    pub(crate) async fn request(
        &self,
        method: Method,
        path: &[&str],
        auth: Auth<'_>,
    ) -> Result<RequestBuilder, ClientError> {
        Ok(self.request_with_deadline(method, path, auth).await?.0)
    }

    pub(crate) async fn request_with_deadline(
        &self,
        method: Method,
        path: &[&str],
        auth: Auth<'_>,
    ) -> Result<(RequestBuilder, Option<Instant>), ClientError> {
        let url = self.url(path)?;
        let requires_pins = method != Method::GET || !matches!(auth, Auth::Api);
        if requires_pins {
            self.require_pins()?;
        }
        let secret = match auth {
            Auth::Api | Auth::PinnedApi => self
                .api_token
                .as_ref()
                .ok_or(ClientError::MissingApiToken)?
                .expose_secret(),
            Auth::Enrollment(token) => token.expose_secret(),
            Auth::Node(token) => token.expose_secret(),
        };
        let mut request = self
            .transport
            .client
            .request(method, url)
            .header(HEADER_CONTRACT_VERSION, API_CONTRACT_VERSION);
        let mut deadline = None;
        if requires_pins {
            let (remaining, limit) = self.verify_pins(&auth).await?;
            deadline = Some(limit);
            if !matches!(auth, Auth::Node(_)) {
                request = request.timeout(remaining);
            }
        }
        if let Some(id) = self.transport.hub_id {
            request = request.header(HEADER_HUB_ID, id.to_string());
        }
        // On both feeds the cursor identifies the history. Leave a stale
        // position to the Hub so it can return 410 with the current bounds.
        let event_feed = !requires_pins && matches!(path, ["events"] | ["events", "stream"]);
        if !event_feed && let Some(id) = self.transport.history_id {
            request = request.header(HEADER_HISTORY_ID, id.to_string());
        }
        let mut bearer = Zeroizing::new(String::with_capacity("Bearer ".len() + secret.len()));
        bearer.push_str("Bearer ");
        bearer.push_str(secret);
        let mut header =
            HeaderValue::from_str(&bearer).map_err(|_| ClientError::InvalidCredential)?;
        header.set_sensitive(true);
        Ok((request.header(AUTHORIZATION, header), deadline))
    }

    // Every caller has its own budget, including time queued behind another
    // clone's check. A failed check never initializes the shared probe, and
    // dropping one caller keeps the in-flight probe alive for remaining waiters.
    async fn verify_pins(&self, auth: &Auth<'_>) -> Result<(Duration, Instant), ClientError> {
        let budget = match auth {
            Auth::Node(_) => self.transport.handshake_timeout,
            Auth::Api | Auth::PinnedApi | Auth::Enrollment(_) => self.transport.json_timeout,
        };
        let deadline = deadline_after(budget)?;
        let elapsed = || ClientError::Timeout("checking the Hub identity");
        let remaining = || {
            deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or_else(elapsed)
        };
        match auth {
            Auth::Api | Auth::PinnedApi => self.ensure_api_verified(deadline).await?,
            Auth::Enrollment(_) | Auth::Node(_) => {
                let budget = remaining()?;
                self.info_with_timeout(budget).await?;
            }
        }
        Ok((remaining()?, deadline))
    }

    async fn ensure_api_verified(&self, deadline: Instant) -> Result<(), ClientError> {
        self.transport
            .identity
            .run(deadline, || {
                let anon = HubClient {
                    transport: Arc::clone(&self.transport),
                    api_token: None,
                };
                Box::pin(async move {
                    anon.info_with_timeout(anon.transport.json_timeout)
                        .await
                        .map(drop)
                })
            })
            .await
    }

    pub(crate) fn json_timeout(&self) -> Duration {
        self.transport.json_timeout
    }

    pub(crate) async fn send(
        &self,
        request: RequestBuilder,
        timeout: RequestTimeout,
    ) -> Result<Response, ClientError> {
        let result = match timeout {
            RequestTimeout::Json => {
                let mut request = request.build().map_err(ClientError::http)?;
                request
                    .timeout_mut()
                    .get_or_insert(self.transport.json_timeout);
                self.transport.client.execute(request).await
            }
            RequestTimeout::Opening(timeout) => tokio::time::timeout(timeout, request.send())
                .await
                .map_err(|_| ClientError::Timeout("opening the connection"))?,
        };
        result.map_err(ClientError::http)
    }

    pub(crate) async fn json<T: DeserializeOwned>(
        &self,
        request: RequestBuilder,
        expected: &[StatusCode],
    ) -> Result<T, ClientError> {
        self.json_with_status(request, expected)
            .await
            .map(|(_, body)| body)
    }

    pub(crate) async fn json_with_status<T: DeserializeOwned>(
        &self,
        request: RequestBuilder,
        expected: &[StatusCode],
    ) -> Result<(StatusCode, T), ClientError> {
        let response = self.send(request, RequestTimeout::Json).await?;
        let response = expect_status(response, expected).await?;
        Ok((response.status(), decode_json(response).await?))
    }

    pub(crate) async fn empty(
        &self,
        request: RequestBuilder,
        expected: &[StatusCode],
    ) -> Result<(), ClientError> {
        let response = self.send(request, RequestTimeout::Json).await?;
        expect_status(response, expected).await?;
        Ok(())
    }

    pub(crate) fn handshake_timeout(&self) -> Duration {
        self.transport.handshake_timeout
    }

    pub(crate) fn event_idle_timeout(&self) -> Duration {
        self.transport.event_idle_timeout
    }
}

fn validate_segment(segment: &str) -> Result<&str, ClientError> {
    if matches!(segment, "" | "." | "..") {
        Err(ClientError::InvalidPathSegment)
    } else {
        Ok(segment)
    }
}

const MAX_CONCURRENT_DNS_LOOKUPS: usize = 32;

fn dns_lookup_slots() -> &'static Arc<tokio::sync::Semaphore> {
    static SLOTS: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();
    SLOTS.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_DNS_LOOKUPS)))
}

struct SystemResolver {
    slots: Arc<tokio::sync::Semaphore>,
}

impl SystemResolver {
    fn new() -> Self {
        Self {
            slots: Arc::clone(dns_lookup_slots()),
        }
    }
}

impl Resolve for SystemResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let slots = Arc::clone(&self.slots);
        Box::pin(async move {
            let permit = slots.try_acquire_owned().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "DNS lookup concurrency limit reached",
                )
            })?;
            let host = name.as_str().to_owned();
            let (tx, rx) = tokio::sync::oneshot::channel();
            std::thread::Builder::new()
                .name("eff-dns".into())
                .spawn(move || {
                    let _permit = permit;
                    let result = std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), 0))
                        .map(|addrs| addrs.collect::<Vec<_>>());
                    let _ = tx.send(result);
                })?;
            let resolved = rx
                .await
                .map_err(|_| io::Error::other("DNS resolution worker stopped"))??;
            Ok(Box::new(resolved.into_iter()) as Addrs)
        })
    }
}

struct LoopbackOnlyResolver<R>(R);

impl<R: Resolve> Resolve for LoopbackOnlyResolver<R> {
    fn resolve(&self, name: Name) -> Resolving {
        let resolved = self.0.resolve(name);
        Box::pin(async move { retain_loopback(resolved.await?) })
    }
}

fn retain_loopback(
    addrs: impl Iterator<Item = std::net::SocketAddr>,
) -> Result<Addrs, Box<dyn std::error::Error + Send + Sync>> {
    let addrs: Vec<_> = addrs.collect();
    if addrs.is_empty()
        || addrs
            .iter()
            .any(|addr| !canonicalize_ip(addr.ip()).is_loopback())
    {
        return Err(io::Error::other("localhost must resolve only to loopback addresses").into());
    }
    Ok(Box::new(addrs.into_iter()))
}

fn tls_config(ca_cert_pem: Option<&[u8]>) -> Result<ClientConfig, ClientError> {
    let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = ca_cert_pem {
        add_ca_certificates(&mut roots, pem)?;
    }
    let mut tls = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_| ClientError::TlsConfiguration)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(tls)
}

fn add_ca_certificates(roots: &mut RootCertStore, pem: &[u8]) -> Result<(), ClientError> {
    if pem.len() > MAX_PEM_BYTES {
        return Err(ClientError::InvalidCaBundle);
    }
    let boundaries =
        efferian_protocol::ca_certificate_count(pem).map_err(|_| ClientError::InvalidCaBundle)?;
    let mut count = 0;
    for section in <(SectionKind, Vec<u8>)>::pem_slice_iter(pem) {
        let (kind, der) = section.map_err(|_| ClientError::InvalidCaBundle)?;
        if kind != SectionKind::Certificate {
            return Err(ClientError::InvalidCaBundle);
        }
        roots
            .add(CertificateDer::from(der))
            .map_err(|_| ClientError::InvalidCaBundle)?;
        count += 1;
    }
    if count == 0 || count != boundaries {
        return Err(ClientError::InvalidCaBundle);
    }
    Ok(())
}

pub(crate) async fn expect_status(
    response: Response,
    expected: &[StatusCode],
) -> Result<Response, ClientError> {
    let status = response.status();
    if expected.contains(&status) {
        return Ok(response);
    }
    if status.is_redirection() {
        return Err(ClientError::UnexpectedRedirect(status));
    }
    let is_problem = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|header| header.to_str().ok())
        .and_then(|header| header.split(';').next())
        .is_some_and(|media_type| {
            media_type
                .trim()
                .eq_ignore_ascii_case(PROBLEM_JSON_MEDIA_TYPE)
        });
    if is_problem
        && let Ok(Ok(body)) = tokio::time::timeout(
            PROBLEM_READ_TIMEOUT,
            bounded_body(response, PROBLEM_RESPONSE_LIMIT),
        )
        .await
        && efferian_protocol::validate_strict_json(&body).is_ok()
        && let Ok(problem) = serde_json::from_slice::<ProblemDetails>(&body)
        && problem.status == status.as_u16()
    {
        return Err(ClientError::Problem {
            status,
            problem: Box::new(problem),
        });
    }
    Err(ClientError::UnexpectedHttpStatus(status))
}

pub(crate) fn deadline_after(budget: Duration) -> Result<Instant, ClientError> {
    Instant::now()
        .checked_add(budget)
        .ok_or(ClientError::InvalidTimeout)
}

pub(crate) async fn expect_status_before(
    response: Response,
    expected: &[StatusCode],
    deadline: Instant,
) -> Result<Response, ClientError> {
    let status = response.status();
    if expected.contains(&status) {
        return Ok(response);
    }
    tokio::time::timeout_at(deadline, expect_status(response, expected))
        .await
        .map_err(|_| ClientError::UnexpectedHttpStatus(status))?
}

pub(crate) async fn decode_json<T: DeserializeOwned>(response: Response) -> Result<T, ClientError> {
    let body = bounded_body(response, JSON_RESPONSE_LIMIT).await?;
    decode_object(&body)
}

pub(crate) async fn decode_strict_json_object(
    response: Response,
) -> Result<serde_json::Value, ClientError> {
    decode_json_with_depth(response, efferian_protocol::MAX_JSON_DEPTH).await
}

pub(crate) async fn decode_json_with_depth<T: DeserializeOwned>(
    response: Response,
    max_depth: usize,
) -> Result<T, ClientError> {
    let body = bounded_body(response, JSON_RESPONSE_LIMIT).await?;
    decode_object_with_depth(&body, max_depth)
}

// Serde's default struct decoder also accepts positional arrays. Every JSON
// success response on the Hub API is a named object, including credentials.
pub(crate) fn decode_object<T: DeserializeOwned>(body: &[u8]) -> Result<T, ClientError> {
    // Allow `+2` wrapper levels around embedded `MAX_JSON_DEPTH` payloads
    // (`ExecutionDetail.payload.value`), where `deserialize_optional_value`
    // independently enforces `MAX_JSON_DEPTH` on `value`.
    decode_object_with_depth(body, efferian_protocol::MAX_JSON_DEPTH + 2)
}

fn decode_object_with_depth<T: DeserializeOwned>(
    body: &[u8],
    max_depth: usize,
) -> Result<T, ClientError> {
    let mut strict = serde_json::Deserializer::from_slice(body);
    efferian_protocol::validate_strict_json_with_depth(&mut strict, max_depth)
        .map_err(ClientError::invalid_json)?;
    strict.end().map_err(ClientError::invalid_json)?;
    if let Some(offset) = efferian_protocol::first_lossy_json_number_offset(body) {
        let (line, column) = byte_offset_line_column(body, offset);
        return Err(ClientError::InvalidJson { line, column });
    }
    let mut decoder = serde_json::Deserializer::from_slice(body);
    let value = deserialize_object(&mut decoder).map_err(ClientError::invalid_json)?;
    decoder.end().map_err(ClientError::invalid_json)?;
    Ok(value)
}

fn byte_offset_line_column(bytes: &[u8], offset: usize) -> (usize, usize) {
    let prefix = &bytes[..offset.min(bytes.len())];
    let mut line = 1usize;
    let mut line_start = 0usize;
    for (idx, &byte) in prefix.iter().enumerate() {
        if byte == b'\n' {
            line += 1;
            line_start = idx + 1;
        }
    }
    let column = String::from_utf8_lossy(&prefix[line_start..])
        .chars()
        .count()
        + 1;
    (line, column)
}

pub(crate) async fn bounded_body(
    mut response: Response,
    limit: usize,
) -> Result<ZeroizingBytes, ClientError> {
    // Avoid unzeroized Vec reallocations when accumulating sensitive responses.
    let declared = response.content_length();
    if declared.is_some_and(|length| length > limit as u64) {
        return Err(ClientError::ResponseTooLarge { limit });
    }
    let cap_ceiling = declared.map_or(limit, |length| (length as usize).min(limit));
    let mut body = ZeroizingBytes::new();
    while let Some(chunk) = response.chunk().await.map_err(ClientError::http)? {
        if !body.append_capped(&chunk, cap_ceiling, limit) {
            return Err(ClientError::ResponseTooLarge { limit });
        }
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use std::{
        net::{SocketAddr, TcpListener},
        sync::atomic::{AtomicBool, Ordering},
    };

    use super::*;

    #[test]
    fn localhost_rejects_empty_and_mixed_dns_answers() -> Result<(), Box<dyn std::error::Error>> {
        assert!(retain_loopback(std::iter::empty()).is_err());
        let local = "[::ffff:127.1.2.3]:0".parse()?;
        let external = "192.0.2.1:0".parse()?;
        assert!(retain_loopback([local, external].into_iter()).is_err());
        assert!(retain_loopback([local].into_iter()).is_ok());
        Ok(())
    }

    struct MixedResolver {
        called: Arc<AtomicBool>,
        addrs: [SocketAddr; 2],
    }

    impl Resolve for MixedResolver {
        fn resolve(&self, name: Name) -> Resolving {
            assert_eq!(name.as_str(), "localhost");
            self.called.store(true, Ordering::Relaxed);
            let addrs = self.addrs;
            Box::pin(async move { Ok(Box::new(addrs.into_iter()) as Addrs) })
        }
    }

    #[tokio::test]
    async fn localhost_mixed_dns_answer_never_opens_tcp() -> Result<(), Box<dyn std::error::Error>>
    {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let called = Arc::new(AtomicBool::new(false));
        let client = HubClient::builder(format!("http://localhost:{}", address.port()))
            .json_timeout(Duration::from_secs(1))
            .build_with_localhost_resolver(MixedResolver {
                called: Arc::clone(&called),
                addrs: [address, "192.0.2.1:0".parse()?],
            })?;

        assert!(
            client
                .health()
                .await
                .is_err_and(|error| error.is_transport())
        );
        assert!(called.load(Ordering::Relaxed));
        assert!(matches!(
            listener.accept(),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock
        ));
        Ok(())
    }

    #[tokio::test]
    async fn identity_check_releases_probe_when_all_waiters_cancel() {
        let check = Arc::new(IdentityCheck::default());
        let entered = Arc::new(tokio::sync::Notify::new());
        let probe_token = Arc::new(());
        let weak_probe = Arc::downgrade(&probe_token);

        let c1 = Arc::clone(&check);
        let e1 = Arc::clone(&entered);
        let tok1 = Some(probe_token);
        let leader = tokio::spawn(async move {
            let mut tok = tok1;
            c1.run(Instant::now() + Duration::from_secs(5), move || {
                let held = tok.take();
                Box::pin(async move {
                    let _held = held;
                    e1.notify_one();
                    std::future::pending::<Result<(), ClientError>>().await
                })
            })
            .await
        });
        entered.notified().await;

        let c2 = Arc::clone(&check);
        let follower = tokio::spawn(async move {
            c2.run(Instant::now() + Duration::from_secs(5), || {
                Box::pin(async { Ok(()) })
            })
            .await
        });
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(10)).await;

        // Abort both waiters concurrently; neither may leave an orphaned probe behind.
        leader.abort();
        follower.abort();
        let _ = leader.await;
        let _ = follower.await;

        assert!(
            weak_probe.upgrade().is_none(),
            "probe future leaked after all waiters left"
        );
        let state = check.lock_state();
        assert_eq!(state.waiters, 0);
        assert!(state.probe.is_none());
    }

    #[tokio::test]
    #[allow(clippy::panic, reason = "test panic recovery in IdentityCheck")]
    async fn identity_check_discards_panicking_probe_for_queued_follower() {
        let check = Arc::new(IdentityCheck::default());
        let entered = Arc::new(tokio::sync::Notify::new());
        let release_panic = Arc::new(tokio::sync::Notify::new());

        let c1 = Arc::clone(&check);
        let e1 = Arc::clone(&entered);
        let r1 = Arc::clone(&release_panic);
        let leader = tokio::spawn(async move {
            c1.run(Instant::now() + Duration::from_secs(5), move || {
                Box::pin(async move {
                    e1.notify_one();
                    r1.notified().await;
                    panic!("simulated probe panic");
                })
            })
            .await
        });
        entered.notified().await;

        let c2 = Arc::clone(&check);
        let follower = tokio::spawn(async move {
            c2.run(Instant::now() + Duration::from_secs(5), || {
                Box::pin(async { Ok(()) })
            })
            .await
        });
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(10)).await;

        release_panic.notify_one();
        let leader_res = leader.await;
        assert!(leader_res.is_err());
        assert!(
            tokio::time::timeout(Duration::from_secs(2), follower)
                .await
                .is_ok_and(|res| res.is_ok_and(|inner| inner.is_ok())),
            "queued follower must discard the panicked probe and run a fresh check"
        );
    }

    #[tokio::test]
    async fn system_resolver_rejects_immediately_when_concurrency_slots_are_exhausted()
    -> Result<(), Box<dyn std::error::Error>> {
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let resolver = SystemResolver {
            slots: Arc::clone(&slots),
        };
        let held = slots.acquire_owned().await?;
        let name: Name = "localhost".parse()?;
        let err = resolver
            .resolve(name)
            .await
            .err()
            .ok_or("saturated DNS slots must fail fast")?;
        let io_err = err
            .downcast_ref::<io::Error>()
            .ok_or("expected io::Error on DNS saturation")?;
        assert_eq!(io_err.kind(), io::ErrorKind::WouldBlock);
        drop(held);
        let name: Name = "localhost".parse()?;
        assert!(resolver.resolve(name).await.is_ok());
        Ok(())
    }
}
