use std::{io, net::IpAddr, sync::Arc, time::Duration};

use efferian_protocol::{
    HubId, PROBLEM_JSON_MEDIA_TYPE, ProblemDetails, SecretString, canonicalize_ip,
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
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::ClientError;

pub(crate) const MAX_PEM_BYTES: usize = 1024 * 1024;
const JSON_RESPONSE_LIMIT: usize = 8 * 1024 * 1024;
const PROBLEM_RESPONSE_LIMIT: usize = 256 * 1024;
const PROBLEM_READ_TIMEOUT: Duration = Duration::from_secs(10);
const HUB_HEADER: &str = "x-efferian-hub";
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
    Public,
    Api,
    Enrollment(&'a EnrollmentToken),
    Node(&'a NodeToken),
}

#[derive(Clone, Copy)]
pub(crate) enum RequestTimeout {
    Json,
    Discover,
    Handshake,
}

struct HubTransport {
    client: reqwest::Client,
    base_url: Url,
    hub_id: Option<HubId>,
    json_timeout: Duration,
    discover_timeout: Duration,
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
    ca_cert_pem: Option<Vec<u8>>,
    allow_insecure_http: bool,
    connect_timeout: Duration,
    json_timeout: Duration,
    discover_timeout: Duration,
    handshake_timeout: Duration,
    event_idle_timeout: Duration,
}

impl HubClientBuilder {
    /// Pin the identity sent to the Hub, in addition to checking its TLS certificate.
    pub fn hub_id(mut self, hub_id: HubId) -> Self {
        self.hub_id = Some(hub_id);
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

    /// Set the total timeout for ordinary REST requests, including long polls.
    pub fn json_timeout(mut self, timeout: Duration) -> Self {
        self.json_timeout = timeout;
        self
    }

    /// Set the total timeout for upstream discovery.
    pub fn discover_timeout(mut self, timeout: Duration) -> Self {
        self.discover_timeout = timeout;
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
        self.build_with_localhost_resolver(TokioResolver)
    }

    fn build_with_localhost_resolver(
        self,
        resolver: impl Resolve + 'static,
    ) -> Result<HubClient, ClientError> {
        let (base_url, loopback) = hub_url(&self.base_url)?;
        let plaintext = base_url.scheme() == "http";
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
        if plaintext && loopback {
            transport = transport.no_proxy();
            if base_url.host_str() == Some("localhost") && !self.allow_insecure_http {
                transport = transport.dns_resolver(Arc::new(LoopbackOnlyResolver(resolver)));
            }
        }
        let client = transport.build().map_err(ClientError::http)?;

        Ok(HubClient {
            transport: Arc::new(HubTransport {
                client,
                base_url,
                hub_id: self.hub_id,
                json_timeout: self.json_timeout,
                discover_timeout: self.discover_timeout,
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
            ca_cert_pem: None,
            allow_insecure_http: false,
            connect_timeout: Duration::from_secs(10),
            json_timeout: Duration::from_secs(40),
            discover_timeout: Duration::from_secs(310),
            handshake_timeout: Duration::from_secs(15),
            event_idle_timeout: Duration::from_secs(45),
        }
    }

    /// Attach an API token while retaining the existing connection pool and Hub pin.
    #[must_use]
    pub fn with_api_token(&self, token: ApiToken) -> Self {
        Self {
            transport: Arc::clone(&self.transport),
            api_token: Some(Arc::new(token)),
        }
    }

    pub(crate) fn request(
        &self,
        method: Method,
        path: &[&str],
        auth: Auth<'_>,
    ) -> Result<RequestBuilder, ClientError> {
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
        let mut request = self.transport.client.request(method, url);

        if let Some(id) = self.transport.hub_id {
            request = request.header(HUB_HEADER, id.to_string());
        }
        let secret = match auth {
            Auth::Public => None,
            Auth::Api => Some(
                &self
                    .api_token
                    .as_ref()
                    .ok_or(ClientError::MissingApiToken)?
                    .0,
            ),
            Auth::Enrollment(token) => Some(&token.0),
            Auth::Node(token) => Some(&token.0),
        };
        if let Some(secret) = secret {
            let mut bearer = Zeroizing::new(String::with_capacity("Bearer ".len() + secret.len()));
            bearer.push_str("Bearer ");
            bearer.push_str(secret.expose_secret());
            let mut header =
                HeaderValue::from_str(&bearer).map_err(|_| ClientError::InvalidCredential)?;
            header.set_sensitive(true);
            request = request.header(AUTHORIZATION, header);
        }
        Ok(request)
    }

    pub(crate) async fn send(
        &self,
        request: RequestBuilder,
        timeout: RequestTimeout,
    ) -> Result<Response, ClientError> {
        let result = match timeout {
            RequestTimeout::Json => request.timeout(self.transport.json_timeout).send().await,
            RequestTimeout::Discover => {
                request
                    .timeout(self.transport.discover_timeout)
                    .send()
                    .await
            }
            RequestTimeout::Handshake => {
                tokio::time::timeout(self.handshake_timeout(), request.send())
                    .await
                    .map_err(|_| ClientError::Timeout("opening the connection"))?
            }
        };
        result.map_err(ClientError::http)
    }

    pub(crate) async fn json<T: DeserializeOwned>(
        &self,
        request: RequestBuilder,
        expected: &[StatusCode],
    ) -> Result<T, ClientError> {
        self.json_bounded(request, expected, JSON_RESPONSE_LIMIT)
            .await
    }

    pub(crate) async fn json_bounded<T: DeserializeOwned>(
        &self,
        request: RequestBuilder,
        expected: &[StatusCode],
        limit: usize,
    ) -> Result<T, ClientError> {
        let response = self.send(request, RequestTimeout::Json).await?;
        decode_json_bounded(expect_status(response, expected).await?, limit).await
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

fn hub_url(input: &str) -> Result<(Url, bool), ClientError> {
    let (scheme, rest) = input.split_once("://").ok_or(ClientError::InvalidHubUrl)?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(ClientError::InvalidHubUrl);
    }
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty()
        || authority.contains(['@', '%'])
        || input.contains(['?', '#', '\\'])
        || input
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err(ClientError::InvalidHubUrl);
    }
    let url = Url::parse(input).map_err(|_| ClientError::InvalidHubUrl)?;
    if url.port() == Some(0) || url.path().ends_with("//") {
        return Err(ClientError::InvalidHubUrl);
    }
    let loopback = match url.host().ok_or(ClientError::InvalidHubUrl)? {
        Host::Domain(host) => host == "localhost",
        Host::Ipv4(ip) => ip.is_loopback(),
        Host::Ipv6(ip) => canonicalize_ip(IpAddr::V6(ip)).is_loopback(),
    };
    Ok((url, loopback))
}

struct TokioResolver;

impl Resolve for TokioResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let resolved = tokio::net::lookup_host((name.as_str().to_owned(), 0)).await?;
            Ok(Box::new(resolved) as Addrs)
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
    let mut in_certificate = false;
    let mut boundaries = 0;
    for line in pem.split(|byte| matches!(*byte, b'\n' | b'\r')) {
        let line = line.trim_ascii();
        if line.starts_with(b"-----BEGIN ") {
            if in_certificate || line != b"-----BEGIN CERTIFICATE-----" {
                return Err(ClientError::InvalidCaBundle);
            }
            in_certificate = true;
        } else if line.starts_with(b"-----END ") {
            if !in_certificate || line != b"-----END CERTIFICATE-----" {
                return Err(ClientError::InvalidCaBundle);
            }
            in_certificate = false;
            boundaries += 1;
        }
    }
    if in_certificate || boundaries == 0 {
        return Err(ClientError::InvalidCaBundle);
    }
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
    if count != boundaries {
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
        && let Ok(problem) = serde_json::from_slice::<ProblemDetails>(&body)
    {
        return Err(ClientError::Problem {
            status,
            problem: Box::new(problem),
        });
    }
    Err(ClientError::UnexpectedHttpStatus(status))
}

pub(crate) async fn decode_json<T: DeserializeOwned>(response: Response) -> Result<T, ClientError> {
    decode_json_bounded(response, JSON_RESPONSE_LIMIT).await
}

async fn decode_json_bounded<T: DeserializeOwned>(
    response: Response,
    limit: usize,
) -> Result<T, ClientError> {
    let body = bounded_body(response, limit).await?;
    serde_json::from_slice(&body).map_err(ClientError::invalid_json)
}

async fn bounded_body(
    mut response: Response,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err(ClientError::ResponseTooLarge { limit });
    }
    let mut body = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.map_err(ClientError::http)? {
        if chunk.len() > limit - body.len() {
            return Err(ClientError::ResponseTooLarge { limit });
        }
        body.extend_from_slice(&chunk);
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
}
