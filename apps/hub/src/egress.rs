//! HTTP transport for Hub upstreams with URL and connection-time address checks.

mod bounded_http;

pub(crate) use bounded_http::{DiscoveryCleanup, DiscoveryHeaders, discover};

use std::sync::Arc;
use std::time::Duration;

use efferian_protocol::{
    EgressPolicy, EgressUrlMode, SsrfError, is_allowed_egress_ip, validate_egress_url,
};
use http::{HeaderMap, Method, header::HOST};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::{Body, Client, ClientBuilder, Response};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_IDLE_PER_HOST: usize = 32;

#[derive(Clone)]
pub(crate) struct EgressClient {
    client: Client,
    policy: Arc<EgressPolicy>,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum EgressError {
    #[error("the TLS provider must be installed before starting Hub egress")]
    MissingTlsProvider,
    #[error("cannot initialize Hub egress: {0}")]
    Build(#[source] reqwest::Error),
    #[error(transparent)]
    Url(#[from] SsrfError),
    #[error("the Host header is derived from the upstream URL")]
    HostOverride,
    #[error("upstream HTTP request failed")]
    Http(#[source] reqwest::Error),
}

impl EgressClient {
    pub(crate) fn new(policy: EgressPolicy) -> Result<Self, EgressError> {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            return Err(EgressError::MissingTlsProvider);
        }
        let policy = Arc::new(policy);
        let client = client_builder(Arc::clone(&policy), Arc::new(SystemResolver::new()))
            .build()
            .map_err(EgressError::Build)?;
        Ok(Self { client, policy })
    }

    /// Validate the target URL and assemble an outbound request without
    /// rehashing `headers` or performing network I/O (safe to run on
    /// `cpu_offload`).
    fn prepare_request(
        &self,
        method: Method,
        raw_url: &str,
        headers: HeaderMap,
        body: Option<Body>,
    ) -> Result<reqwest::Request, EgressError> {
        let url = validate_egress_url(raw_url, &self.policy, EgressUrlMode::RequireHttpsByDefault)?;
        if headers.contains_key(HOST) {
            return Err(EgressError::HostOverride);
        }
        let mut request = reqwest::Request::new(method, url);
        *request.headers_mut() = headers;
        *request.body_mut() = body;
        Ok(request)
    }

    async fn execute(&self, request: reqwest::Request) -> Result<Response, EgressError> {
        self.client
            .execute(request)
            .await
            .map_err(|error| EgressError::Http(error.without_url()))
    }

    /// Send to an upstream selected by URL. The URL supplies the HTTP authority
    /// and the TLS identity for the same connection.
    #[cfg(test)]
    async fn send(
        &self,
        method: Method,
        raw_url: &str,
        headers: HeaderMap,
        body: Option<Body>,
    ) -> Result<Response, EgressError> {
        let request = self.prepare_request(method, raw_url, headers, body)?;
        self.execute(request).await
    }
}

fn client_builder(policy: Arc<EgressPolicy>, resolver: Arc<dyn Resolve>) -> ClientBuilder {
    Client::builder()
        .use_rustls_tls()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .no_proxy()
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .pool_max_idle_per_host(MAX_IDLE_PER_HOST)
        .dns_resolver(Arc::new(ValidatingDnsResolver { policy, resolver }))
}

const MAX_CONCURRENT_DNS_LOOKUPS: usize = 16;

struct SystemResolver {
    slots: Arc<tokio::sync::Semaphore>,
}

impl SystemResolver {
    fn new() -> Self {
        Self {
            slots: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_DNS_LOOKUPS)),
        }
    }
}

impl Resolve for SystemResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let slots = Arc::clone(&self.slots);
        Box::pin(async move {
            let permit = slots.try_acquire_owned().map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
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
            let addrs = rx
                .await
                .map_err(|_| std::io::Error::other("DNS resolution worker stopped"))??;
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

struct ValidatingDnsResolver {
    policy: Arc<EgressPolicy>,
    resolver: Arc<dyn Resolve>,
}

#[derive(Debug, thiserror::Error)]
enum ResolutionRejected {
    #[error("upstream DNS returned no addresses")]
    Empty,
    #[error("upstream DNS returned an address denied by the egress policy")]
    Denied,
}

impl Resolve for ValidatingDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let lookup = self.resolver.resolve(name);
        let policy = Arc::clone(&self.policy);
        Box::pin(async move {
            let addrs = lookup.await?.collect::<Vec<_>>();
            if addrs.is_empty() {
                return Err(ResolutionRejected::Empty.into());
            }
            if addrs
                .iter()
                .any(|addr| !is_allowed_egress_ip(addr.ip(), &policy))
            {
                return Err(ResolutionRejected::Denied.into());
            }
            // The connector uses these checked socket addresses, with the original
            // hostname still in the URL for the HTTP authority and TLS identity.
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

#[cfg(test)]
mod tests;
