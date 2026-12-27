use std::{error::Error as _, net::SocketAddr, sync::Arc, time::Duration};

use efferian_protocol::{
    EgressPolicy, ExecuteReqPayload, HttpMethod, ResolvedAction, TerminalExecutionState,
    error_codes, is_allowed_egress_ip,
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
        .dns_resolver(Arc::new(ValidatingDnsResolver(Arc::new(policy))))
        .build()
        .map_err(|_| Error::Invalid("could not configure Node HTTP egress"))
}

struct ValidatingDnsResolver(Arc<EgressPolicy>);

#[derive(Debug, thiserror::Error)]
#[error("DNS answers violate Node egress policy")]
struct ResolutionRejected;

impl Resolve for ValidatingDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let policy = Arc::clone(&self.0);
        Box::pin(async move {
            let addresses: Vec<_> = tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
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
        output_limit,
        mut stop,
        mut control,
        started,
    } = ctx;
    // HTTP actions cancel immediately on shutdown (zero grace period), so drop
    // `started` on entry and let shutdown collect the exact outcome (including
    // DNS/connect pre-start failures without synthesizing Unknown).
    drop(started);
    if *control.borrow() != Stop::Running {
        return Completed::stopped_before_start(execution, *control.borrow());
    }
    if *stop.borrow() != Stop::Running {
        return Completed::stopped_before_start(execution, *stop.borrow());
    }
    let Ok(start) = MonotonicClock::now() else {
        return Completed::failure(execution, error_codes::NODE_HTTP_CONNECT_FAILED, false);
    };
    let mut capture = Capture::new(output_limit);
    let mut result = tokio::select! {
        biased;
        signal = stopped(&mut stop, &mut control) => Completed::stopped(execution, signal),
        () = deadline(start, runtime) => Completed::timed_out(execution),
        result = send(client, request, execution, &mut capture) => result,
    };
    result.capture(capture);
    result
}

async fn send(
    client: reqwest::Client,
    request: reqwest::Request,
    execution: ExecutionIdentity,
    capture: &mut Capture,
) -> Completed {
    let mut response = match client.execute(request).await {
        Ok(response) => response,
        Err(error) => return request_failed(execution, &error),
    };
    let status = response.status().as_u16();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                capture.append(false, &chunk);
                if capture.truncated {
                    break;
                }
            }
            Ok(None) => break,
            Err(_) => {
                return Completed::failure(execution, error_codes::NODE_HTTP_REQUEST_FAILED, true);
            }
        }
    }
    let mut result = if response.status().is_success() {
        Completed::new(execution, TerminalExecutionState::Succeeded, true, None)
    } else {
        Completed::failure(execution, error_codes::HTTP_STATUS, true)
    };
    result.metadata.http_status = Some(status);
    result
}

fn request_failed(execution: ExecutionIdentity, error: &reqwest::Error) -> Completed {
    let mut current = error.source();
    while let Some(source) = current {
        if source.is::<ResolutionRejected>() {
            return Completed::failure(execution, error_codes::NODE_EGRESS_DENIED, false);
        }
        current = source.source();
    }
    if error.is_connect() {
        Completed::failure(execution, error_codes::NODE_HTTP_CONNECT_FAILED, false)
    } else {
        Completed::failure(execution, error_codes::NODE_HTTP_REQUEST_FAILED, true)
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
}
