//! Streamable HTTP for a single stateless discovery. No retries, background
//! streams or HTTP sessions. JSON and SSE terminate at the same RPC decoder.

use std::{collections::HashMap, sync::Arc};

use bytes::Bytes;
use efferian_protocol::error_codes as code;
use futures_util::StreamExt;
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, StatusCode,
    header::{ACCEPT, ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_TYPE},
};
use rmcp::model::{ClientJsonRpcMessage, RequestId};
use rmcp::transport::streamable_http_client::{
    StreamableHttpClient, StreamableHttpError, StreamableHttpPostResponse as Post,
    StreamableHttpResponseLimits,
};

use super::{EgressClient, EgressError};
use crate::http::{ApiError, ApiResult};

mod discovery;
mod reply;
mod sse;

pub(crate) use discovery::{DiscoveryCleanup, DiscoveryHeaders, discover};
use discovery::{Expected, Scan};
use reply::{Frame, Reply};
use sse::SseStream;

const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_SSE_RESPONSE_BYTES: usize = 2 * MAX_RESPONSE_BYTES;
const MAX_SSE_NON_FINAL_FRAMES: usize = 64;
const JSON: &str = "application/json";
const EVENTS: &str = "text/event-stream";

#[derive(Clone)]
struct BoundedHttpClient {
    egress: EgressClient,
    scan: Arc<Scan>,
    // Keep `_worker_alive` after `scan` so Rust's top-to-bottom drop order
    // decrements `Arc<Scan>` strictly before closing `worker_done` in `discover`.
    _worker_alive: tokio::sync::watch::Receiver<()>,
}

// The worker may log its transport error. Keep the specific, safe API failure
// in the local scan and never pass provider text, headers or URLs to the SDK.
#[derive(Debug, thiserror::Error)]
#[error("upstream discovery failed")]
struct DiscoveryFailed;

type HttpError = StreamableHttpError<DiscoveryFailed>;
type Headers = HashMap<HeaderName, HeaderValue>;

fn invalid() -> ApiError {
    ApiError::new(StatusCode::BAD_GATEWAY, code::UPSTREAM_INVALID_RESPONSE)
}

fn unavailable() -> ApiError {
    ApiError::new(StatusCode::BAD_GATEWAY, code::UPSTREAM_UNAVAILABLE)
}

fn timed_out() -> ApiError {
    ApiError::new(StatusCode::GATEWAY_TIMEOUT, code::UPSTREAM_TIMEOUT)
}

impl StreamableHttpClient for BoundedHttpClient {
    type Error = DiscoveryFailed;

    async fn post_message(
        &self,
        uri: Arc<str>,
        message: ClientJsonRpcMessage,
        session: Option<Arc<str>>,
        auth: Option<String>,
        headers: Headers,
    ) -> Result<Post, HttpError> {
        self.post_message_with_response_limits(
            uri,
            message,
            session,
            auth,
            headers,
            Default::default(),
        )
        .await
    }

    async fn post_message_with_max_sse_event_size(
        &self,
        uri: Arc<str>,
        message: ClientJsonRpcMessage,
        session: Option<Arc<str>>,
        auth: Option<String>,
        headers: Headers,
        max_sse: usize,
    ) -> Result<Post, HttpError> {
        let mut limits = StreamableHttpResponseLimits::default();
        limits.max_sse_event_size = max_sse;
        self.post_message_with_response_limits(uri, message, session, auth, headers, limits)
            .await
    }

    async fn post_message_with_response_limits(
        &self,
        uri: Arc<str>,
        message: ClientJsonRpcMessage,
        session: Option<Arc<str>>,
        auth: Option<String>,
        headers: Headers,
        limits: StreamableHttpResponseLimits,
    ) -> Result<Post, HttpError> {
        // rmcp's bootstrap worker can outlive its caller while waiting for
        // response headers or SSE. Tie the whole POST to the owner's lifetime.
        let result = tokio::select! {
            biased;
            _ = self.scan.owner.closed() => Err(unavailable()),
            result = self.post(&uri, message, session, auth, headers, limits) => result,
        };
        match result {
            Ok(reply) => {
                if let Some(names) = reply.names {
                    self.scan.received(names);
                }
                Ok(Post::Json(reply.message, None))
            }
            Err(error) => {
                self.scan.failed(error);
                Err(HttpError::Client(DiscoveryFailed))
            }
        }
    }

    async fn get_stream(
        &self,
        _: Arc<str>,
        _: Option<Arc<str>>,
        _: Option<String>,
        _: Option<String>,
        _: Headers,
    ) -> Result<SseStream, HttpError> {
        Err(HttpError::ServerDoesNotSupportSse)
    }

    async fn delete_session(
        &self,
        _: Arc<str>,
        _: Arc<str>,
        _: Option<String>,
        _: Headers,
    ) -> Result<(), HttpError> {
        Err(HttpError::ServerDoesNotSupportDeleteSession)
    }
}

impl BoundedHttpClient {
    async fn post(
        &self,
        uri: &str,
        message: ClientJsonRpcMessage,
        session: Option<Arc<str>>,
        auth: Option<String>,
        headers: Headers,
        limits: StreamableHttpResponseLimits,
    ) -> ApiResult<Reply> {
        let ClientJsonRpcMessage::Request(request) = &message else {
            return Err(invalid());
        };
        // Credentials and the target URL stay outside the cloneable,
        // Debug-printable SDK config. Reject any foreign URI or SDK auth.
        if session.is_some() || auth.is_some() || uri != discovery::SDK_PLACEHOLDER_URI {
            return Err(invalid());
        }
        let expected = self.scan.begin(&request.request)?;
        let mut headers = HeaderMap::from_iter(headers);
        headers.insert(
            ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );
        headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
        headers.insert(CONTENT_TYPE, HeaderValue::from_static(JSON));
        let body = serde_json::to_vec(&message).map_err(|_| ApiError::internal())?;
        self.authorize(&mut headers).await?;
        let response = self
            .egress
            .send(Method::POST, self.scan.url(), headers, Some(body.into()))
            .await
            .map_err(|error| match error {
                EgressError::Http(error) if error.is_timeout() => timed_out(),
                _ => unavailable(),
            })?;
        self.read_post(response, &request.id, expected, limits)
            .await
    }

    async fn read_post(
        &self,
        response: reqwest::Response,
        id: &RequestId,
        expected: Expected,
        limits: StreamableHttpResponseLimits,
    ) -> ApiResult<Reply> {
        // Error bodies and authentication challenges are never drained or
        // forwarded. In particular a protocol rejection cannot start negotiation.
        match response.status() {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                return Err(ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    code::UPSTREAM_AUTH_FAILED,
                ));
            }
            StatusCode::REQUEST_TIMEOUT | StatusCode::GATEWAY_TIMEOUT => return Err(timed_out()),
            StatusCode::TOO_MANY_REQUESTS => return Err(unavailable()),
            status if status.is_server_error() => return Err(unavailable()),
            StatusCode::OK => {}
            _ => return Err(invalid()),
        }
        let media = media_type(&response)?;
        if media.eq_ignore_ascii_case(JSON) {
            let raw = read_json(
                response,
                limits.max_json_response_size.min(MAX_RESPONSE_BYTES),
            )
            .await?;
            return match self.decode(raw, id, expected).await? {
                Frame::Response(reply) => Ok(*reply),
                Frame::Notification => Err(invalid()),
            };
        }
        if !media.eq_ignore_ascii_case(EVENTS) {
            return Err(invalid());
        }

        // One POST owns this response. Read one frame at a time and stop
        // immediately at its reply, without reconnecting or accepting a later ID.
        // Bound total SSE bytes and non-final frames so an upstream cannot stall
        // the Hub's shared CPU-offload pool with endless notifications/keepalives.
        let mut ignored = 0usize;
        let mut frames = sse::bounded(response, limits.max_sse_event_size);
        while let Some(frame) = frames.next().await {
            let frame = frame.map_err(|error| {
                if sse::is_timeout(&error) {
                    timed_out()
                } else {
                    invalid()
                }
            })?;
            let is_message = matches!(frame.event.as_deref(), None | Some("" | "message"));
            let data = if is_message {
                frame.data.filter(|data| !data.trim().is_empty())
            } else {
                None
            };
            let Some(data) = data else {
                ignored += 1;
                if ignored > MAX_SSE_NON_FINAL_FRAMES {
                    return Err(invalid());
                }
                continue;
            };
            match self.decode(data.into(), id, expected).await? {
                Frame::Response(reply) => return Ok(*reply),
                Frame::Notification => {
                    ignored += 1;
                    if ignored > MAX_SSE_NON_FINAL_FRAMES {
                        return Err(invalid());
                    }
                }
            }
        }
        Err(invalid())
    }
}

fn media_type(response: &reqwest::Response) -> ApiResult<&str> {
    let headers = response.headers();
    let mut media = headers.get_all(CONTENT_TYPE).iter();
    let content_type = media
        .next()
        .and_then(|v| v.to_str().ok())
        .ok_or_else(invalid)?;
    if media.next().is_some()
        || headers.contains_key("mcp-session-id")
        || !headers.get_all(CONTENT_ENCODING).iter().all(|value| {
            value
                .to_str()
                .is_ok_and(|value| value.trim().eq_ignore_ascii_case("identity"))
        })
    {
        return Err(invalid());
    }
    Ok(content_type.split(';').next().unwrap_or_default().trim())
}

async fn read_json(response: reqwest::Response, limit: usize) -> ApiResult<Bytes> {
    if response
        .content_length()
        .is_some_and(|size| size > limit as u64)
    {
        return Err(invalid());
    }
    let mut stream = response.bytes_stream();
    let mut body = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| {
            if error.is_timeout() {
                timed_out()
            } else {
                invalid()
            }
        })?;
        if chunk.len() > limit - body.len() {
            return Err(invalid());
        }
        let next = body.len() + chunk.len();
        if next > body.capacity() {
            let target = body.capacity().saturating_mul(2).max(next).min(limit);
            body.try_reserve_exact(target - body.len())
                .map_err(|_| ApiError::internal())?;
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Bytes::from(body))
}

#[cfg(test)]
mod tests;
