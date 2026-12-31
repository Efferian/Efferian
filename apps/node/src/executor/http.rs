use std::{
    error::Error as _,
    net::SocketAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};

use efferian_protocol::{
    BodyTruncationReason, EgressPolicy, ExecuteReqPayload, HttpMethod, ResolvedAction,
    TerminalExecutionState, error_codes, is_allowed_egress_ip,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, header::HOST};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};

use super::{
    Capture, Completed, ExecutionIdentity, MonotonicClock, RunContext, Stop, deadline, stopped,
};
use crate::Error;

pub(super) fn client(policy: EgressPolicy) -> Result<reqwest::Client, Error> {
    reqwest::Client::builder()
        .use_rustls_tls()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .connect_timeout(Duration::from_secs(10))
        .pool_max_idle_per_host(0)
        .dns_resolver(Arc::new(ValidatingDnsResolver {
            policy: Arc::new(policy),
            slots: Arc::clone(dns_lookup_slots()),
        }))
        .build()
        .map_err(|_| Error::Invalid("could not configure Node HTTP egress"))
}

const MAX_CONCURRENT_DNS_LOOKUPS: usize = 16;

fn dns_lookup_slots() -> &'static Arc<tokio::sync::Semaphore> {
    static SLOTS: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();
    SLOTS.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_DNS_LOOKUPS)))
}

struct ValidatingDnsResolver {
    policy: Arc<EgressPolicy>,
    slots: Arc<tokio::sync::Semaphore>,
}

#[derive(Debug, thiserror::Error)]
#[error("DNS answers violate Node egress policy")]
struct ResolutionRejected;

impl Resolve for ValidatingDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let policy = Arc::clone(&self.policy);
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
            let addresses: Vec<SocketAddr> = rx
                .await
                .map_err(|_| std::io::Error::other("DNS resolution worker stopped"))??;
            validate_answers(&addresses, &policy)?;
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}

fn validate_answers(
    addresses: &[SocketAddr],
    policy: &EgressPolicy,
) -> Result<(), ResolutionRejected> {
    if addresses.is_empty()
        || addresses
            .iter()
            .any(|addr| !is_allowed_egress_ip(addr.ip(), policy))
    {
        return Err(ResolutionRejected);
    }
    Ok(())
}

pub(super) fn request(
    client: &reqwest::Client,
    request: ExecuteReqPayload,
) -> Result<reqwest::Request, &'static str> {
    let invalid = error_codes::NODE_INVALID_REQUEST;
    let ResolvedAction::Http {
        method,
        url,
        headers,
        body,
    } = request.action
    else {
        return Err(invalid);
    };
    let mut header_map = HeaderMap::new();
    for (name, value, sensitive) in headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str(), false))
        .chain(
            request
                .http_auth_headers
                .iter()
                .map(|(name, value)| (name.as_str(), value.expose_secret(), true)),
        )
    {
        insert_header(&mut header_map, name, value, sensitive)?;
    }
    let method = match method {
        HttpMethod::Get => Method::GET,
        HttpMethod::Post => Method::POST,
        HttpMethod::Put => Method::PUT,
        HttpMethod::Patch => Method::PATCH,
        HttpMethod::Delete => Method::DELETE,
        HttpMethod::Head => Method::HEAD,
    };
    let mut request = client.request(method, url).headers(header_map);
    if let Some(body) = body {
        request = request.body(body);
    }
    request.build().map_err(|_| invalid)
}

fn insert_header(
    headers: &mut HeaderMap,
    name: &str,
    value: &str,
    sensitive: bool,
) -> Result<(), &'static str> {
    let invalid = error_codes::NODE_INVALID_REQUEST;
    let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| invalid)?;
    let mut value = HeaderValue::from_bytes(value.as_bytes()).map_err(|_| invalid)?;
    if name == HOST || headers.contains_key(&name) {
        return Err(invalid);
    }
    value.set_sensitive(sensitive);
    headers.insert(name, value);
    Ok(())
}

pub(super) async fn run(
    client: reqwest::Client,
    request: reqwest::Request,
    ctx: RunContext,
) -> Completed {
    let RunContext {
        execution,
        runtime,
        budget,
        mut stop,
        mut control,
        started,
    } = ctx;
    // HTTP actions cancel immediately on shutdown (zero grace period), so drop
    // `started` on entry and let shutdown collect the exact outcome (including
    // DNS/connect pre-start failures without synthesizing Unknown).
    drop(started);
    let stop_before = |reason: Stop| {
        let code = match reason {
            Stop::Revoked => error_codes::NODE_REVOKED,
            Stop::Shutdown => error_codes::NODE_SHUTTING_DOWN,
            _ => error_codes::CANCELLED,
        };
        Completed::failure(execution, code, false)
    };
    if *control.borrow() != Stop::Running {
        return stop_before(*control.borrow());
    }
    if *stop.borrow() != Stop::Running {
        return stop_before(*stop.borrow());
    }
    let Ok(start) = MonotonicClock::now() else {
        return Completed::failure(execution, error_codes::NODE_HTTP_CONNECT_FAILED, false);
    };
    let signal = stopped(&mut stop, &mut control);
    let expired = deadline(start, runtime);
    tokio::pin!(signal, expired);
    let mut response = tokio::select! {
        biased;
        response = client.execute(request) => match response {
            Ok(response) => response,
            Err(error) => return request_failed(execution, &error),
        },
        reason = &mut signal => {
            let code = match reason {
                Stop::Revoked => error_codes::NODE_REVOKED,
                Stop::Shutdown => error_codes::NODE_SHUTTING_DOWN,
                _ => error_codes::CANCELLED,
            };
            return unknown(execution, code);
        }
        () = &mut expired => return unknown(execution, error_codes::DEADLINE_EXCEEDED),
    };

    // The final status fixes the outcome. A later interruption can only
    // affect the completeness of the captured body. An informational 1xx
    // response returned without a final status leaves the outcome unknown.
    let status = response.status();
    if status.is_informational() {
        return unknown(execution, error_codes::NODE_HTTP_REQUEST_FAILED);
    }
    let mut capture = Capture::new(budget.stdout_bytes);
    let reason = tokio::select! {
        biased;
        complete = read_body(&mut response, &mut capture) => complete,
        reason = &mut signal => Some(match reason {
            Stop::Revoked => BodyTruncationReason::NodeRevoked,
            _ => BodyTruncationReason::Cancelled,
        }),
        () = &mut expired => Some(BodyTruncationReason::DeadlineExceeded),
    };
    let mut result = if status.is_success() {
        Completed::new(execution, TerminalExecutionState::Succeeded, true, None)
    } else {
        Completed::failure(execution, error_codes::HTTP_STATUS, true)
    };
    result.metadata.http_status = Some(status.as_u16());
    result.metadata.body_truncation_reason = reason;
    result.capture(capture, None);
    result
}

async fn read_body(
    response: &mut reqwest::Response,
    capture: &mut Capture,
) -> Option<BodyTruncationReason> {
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                capture.append(&chunk);
                if capture.overflow {
                    return Some(BodyTruncationReason::BodyLimit);
                }
            }
            Ok(None) => {
                capture.eof = true;
                return None;
            }
            Err(_) => return Some(BodyTruncationReason::BodyReadFailed),
        }
    }
}

fn unknown(execution: ExecutionIdentity, code: &'static str) -> Completed {
    Completed::new(execution, TerminalExecutionState::Unknown, true, Some(code))
}

fn request_failed(execution: ExecutionIdentity, error: &reqwest::Error) -> Completed {
    let mut current = error.source();
    while let Some(source) = current {
        if source.is::<ResolutionRejected>() {
            return Completed::failure(execution, error_codes::NODE_EGRESS_DENIED, false);
        }
        current = source.source();
    }
    if error.is_builder() {
        return Completed::failure(execution, error_codes::NODE_INVALID_REQUEST, false);
    }
    if error.is_connect() {
        Completed::failure(execution, error_codes::NODE_HTTP_CONNECT_FAILED, false)
    } else {
        unknown(execution, error_codes::NODE_HTTP_REQUEST_FAILED)
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_and_empty_dns_answers_are_rejected_as_a_whole()
    -> Result<(), Box<dyn std::error::Error>> {
        let policy = EgressPolicy::from_cidrs(&["127.0.0.1/32"], false)?;
        let permitted = "127.0.0.1:0".parse()?;
        let denied = "127.0.0.2:0".parse()?;
        assert!(validate_answers(&[permitted], &policy).is_ok());
        assert!(validate_answers(&[], &policy).is_err());
        assert!(validate_answers(&[permitted, denied], &policy).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn dns_resolver_rejects_immediately_when_concurrency_slots_are_exhausted()
    -> Result<(), Box<dyn std::error::Error>> {
        let policy = EgressPolicy::from_cidrs(&["127.0.0.1/32", "::1/128"], false)?;
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let resolver = ValidatingDnsResolver {
            policy: Arc::new(policy),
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
            .downcast_ref::<std::io::Error>()
            .ok_or("expected std::io::Error on DNS saturation")?;
        assert_eq!(io_err.kind(), std::io::ErrorKind::WouldBlock);
        drop(held);
        let name: Name = "localhost".parse()?;
        assert!(resolver.resolve(name).await.is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_and_revoked_http_before_start_report_failed_without_effect()
    -> Result<(), Box<dyn std::error::Error>> {
        use efferian_protocol::{
            ExecutionId, HistoryId, OutputBudget, PrincipalId, RequestId, RequestKey,
        };
        use tokio::sync::{oneshot, watch};

        let _ = rustls::crypto::ring::default_provider().install_default();

        for (stop_state, expected_code) in [
            (Stop::Cancel, error_codes::CANCELLED),
            (Stop::Revoked, error_codes::NODE_REVOKED),
            (Stop::Shutdown, error_codes::NODE_SHUTTING_DOWN),
        ] {
            let client = reqwest::Client::builder().no_proxy().build()?;
            let request = client.get("http://127.0.0.1:9/never").build()?;
            let (_, stop) = watch::channel(Stop::Running);
            let (_, control) = watch::channel(stop_state);
            let (started, _rx) = oneshot::channel();
            let completed = run(
                client,
                request,
                RunContext {
                    execution: ExecutionIdentity {
                        id: ExecutionId::new(),
                        key: RequestKey {
                            origin_history_id: HistoryId::new(),
                            caller_principal_id: PrincipalId::new_user(),
                            request_id: RequestId::new(),
                        },
                    },
                    runtime: Duration::from_secs(5),
                    budget: OutputBudget {
                        stdout_bytes: 1024,
                        stderr_bytes: 0,
                    },
                    stop,
                    control,
                    started,
                },
            )
            .await;
            assert_eq!(completed.metadata.state, TerminalExecutionState::Failed);
            assert!(!completed.metadata.effect_may_have_occurred);
            assert_eq!(
                completed.metadata.error_code.as_deref(),
                Some(expected_code)
            );
        }
        Ok(())
    }
}
