use std::{str::FromStr, sync::Arc};

use axum::{
    extract::{Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use efferian_protocol::{
    API_CONTRACT_VERSION, HEADER_CONTRACT_VERSION, HEADER_HISTORY_ID, HEADER_HUB_ID, HistoryId,
    HubId, error_codes as code,
};
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, StatusCode,
    header::{CACHE_CONTROL, HOST, ORIGIN},
};

use crate::config::{Authority, Origin};

use super::{ApiError, ApiResult};

pub(super) const BRIDGE_PATH: &str = "/v1/bridge/connect";
const NO_BUFFERING: HeaderName = HeaderName::from_static("x-accel-buffering");

pub(super) struct HeaderPolicy {
    pub hub_id: HubId,
    pub history_id: HistoryId,
    pub allowed_hosts: Vec<Authority>,
    pub allowed_origins: Vec<Origin>,
}

pub(super) async fn guard(
    State(policy): State<Arc<HeaderPolicy>>,
    request: Request,
    next: Next,
) -> Response {
    let no_buffering = request.uri().path() == "/v1/events/stream";
    let mut response = match policy.verify(&request) {
        Ok(()) => next.run(request).await,
        Err(error) => error.into_response(),
    };
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if no_buffering {
        response
            .headers_mut()
            .insert(NO_BUFFERING, HeaderValue::from_static("no"));
    }
    response
}

impl HeaderPolicy {
    fn verify(&self, request: &Request) -> ApiResult<()> {
        let headers = request.headers();
        let host: Authority = single_header(headers, HOST)?
            .ok_or_else(ApiError::bad_input)?
            .parse()
            .map_err(|_| ApiError::bad_input())?;
        if let Some(authority) = request.uri().authority() {
            let uri_host = authority
                .as_str()
                .parse()
                .map_err(|_| ApiError::bad_input())?;
            if host != uri_host {
                return Err(ApiError::bad_input());
            }
        }
        let health_probe = request.method() == Method::GET && request.uri().path() == "/v1/health";
        if !health_probe && !self.allowed_hosts.contains(&host) {
            return Err(ApiError::forbidden());
        }

        if let Some(origin) = single_header(headers, ORIGIN)? {
            if origin == "null" {
                return Err(ApiError::forbidden());
            }
            let origin = origin.parse().map_err(|_| ApiError::bad_input())?;
            if !self.allowed_origins.contains(&origin) {
                return Err(ApiError::forbidden());
            }
        }

        let method = request.method();
        let path = request.uri().path();
        verify_contract(headers, requires_contract(method, path))?;
        let required = requires_pins(method, path);
        verify_pin(
            headers,
            HEADER_HUB_ID,
            self.hub_id,
            required,
            code::HUB_IDENTITY_MISMATCH,
        )?;
        verify_pin(
            headers,
            HEADER_HISTORY_ID,
            self.history_id,
            required,
            code::HISTORY_CHANGED,
        )
    }
}

pub(super) fn requires_contract(method: &Method, path: &str) -> bool {
    *method != Method::GET || !matches!(path, "/v1/health" | "/v1/info" | "/v1/openapi.json")
}

pub(super) fn is_mutation(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

fn has_single_segment_after(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|rest| !rest.is_empty() && !rest.contains('/'))
}

pub(super) fn requires_pins(method: &Method, path: &str) -> bool {
    is_mutation(method)
        || (matches!(*method, Method::GET | Method::HEAD)
            && (path == BRIDGE_PATH
                || has_single_segment_after(path, "/v1/accounts/")
                || has_single_segment_after(path, "/v1/upstreams/")
                || has_single_segment_after(path, "/v1/profiles/")
                || has_single_segment_after(path, "/v1/executions/")))
}

fn verify_contract(headers: &HeaderMap, required: bool) -> ApiResult<()> {
    let raw = single_header(headers, HeaderName::from_static(HEADER_CONTRACT_VERSION))?;
    if let Some(raw) = raw {
        if raw.starts_with('+') || (raw.len() > 1 && raw.starts_with('0')) {
            return Err(ApiError::bad_input());
        }
        let version = raw.parse::<u32>().map_err(|_| ApiError::bad_input())?;
        if version == API_CONTRACT_VERSION {
            return Ok(());
        }
    } else if !required {
        return Ok(());
    }
    Err(
        ApiError::new(StatusCode::UPGRADE_REQUIRED, code::INCOMPATIBLE_CONTRACT)
            .with_extension("expected_contract_version", API_CONTRACT_VERSION.into()),
    )
}

fn verify_pin<T: FromStr + Eq>(
    headers: &HeaderMap,
    name: &'static str,
    expected: T,
    required: bool,
    mismatch: &'static str,
) -> ApiResult<()> {
    match single_header(headers, HeaderName::from_static(name))? {
        None if required => Err(ApiError::bad_input()),
        Some(raw) if raw.parse::<T>().map_err(|_| ApiError::bad_input())? != expected => {
            Err(ApiError::conflict(mismatch))
        }
        _ => Ok(()),
    }
}

pub(super) fn single_header(headers: &HeaderMap, name: HeaderName) -> ApiResult<Option<&str>> {
    let values = headers.get_all(name);
    let mut values = values.iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(ApiError::bad_input());
    }
    value.to_str().map(Some).map_err(|_| ApiError::bad_input())
}
