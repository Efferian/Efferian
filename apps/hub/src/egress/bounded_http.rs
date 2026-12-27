//! Streamable HTTP framing and response budgets. This layer has no catalog,
//! execution state, credentials or retry policy.

use std::{collections::HashMap, sync::Arc, time::Duration};

use bytes::{Bytes, BytesMut};
use efferian_protocol::EgressPolicy;
use futures_util::StreamExt;
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, StatusCode,
    header::{ACCEPT, ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_TYPE},
};
use rmcp::model::{
    ClientJsonRpcMessage, ClientRequest, ErrorCode, ErrorData, RequestId, ServerJsonRpcMessage,
};
use rmcp::transport::streamable_http_client::{
    AuthRequiredError, HttpStatusError, InsufficientScopeError, StreamableHttpClient,
    StreamableHttpError, StreamableHttpPostResponse as Post, StreamableHttpResponseLimits,
};
use serde_json::{Value, json};

use super::{EgressClient, EgressError};

mod sse;
use sse::SseStream;

const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const JSON: &str = "application/json";
const EVENTS: &str = "text/event-stream";
const SESSION: &str = "mcp-session-id";

#[derive(Clone)]
pub(crate) struct BoundedHttpClient(EgressClient);

impl BoundedHttpClient {
    #[cfg_attr(not(test), allow(dead_code, reason = "upstream dispatch is closed"))]
    pub(crate) fn new(policy: EgressPolicy) -> std::result::Result<Self, EgressError> {
        EgressClient::new(policy).map(Self)
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum BoundedHttpError {
    #[error("invalid upstream request")]
    InvalidRequest,
    #[error("invalid upstream response")]
    InvalidResponse,
    #[error("upstream transport failed")]
    Transport,
}

type HttpError = StreamableHttpError<BoundedHttpError>;
type Result<T> = std::result::Result<T, HttpError>;
type Headers = HashMap<HeaderName, HeaderValue>;

fn invalid() -> HttpError {
    HttpError::Client(BoundedHttpError::InvalidResponse)
}

fn invalid_request() -> HttpError {
    HttpError::Client(BoundedHttpError::InvalidRequest)
}

fn transport_error() -> HttpError {
    HttpError::Client(BoundedHttpError::Transport)
}

impl StreamableHttpClient for BoundedHttpClient {
    type Error = BoundedHttpError;

    async fn post_message(
        &self,
        uri: Arc<str>,
        message: ClientJsonRpcMessage,
        session: Option<Arc<str>>,
        auth: Option<String>,
        headers: Headers,
    ) -> Result<Post> {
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
    ) -> Result<Post> {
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
    ) -> Result<Post> {
        let mut headers = request_headers(
            headers,
            session.as_deref(),
            auth,
            "application/json, text/event-stream",
        )?;
        headers.insert(CONTENT_TYPE, HeaderValue::from_static(JSON));
        let body = serde_json::to_vec(&message).map_err(|_| invalid_request())?;
        let response = self
            .0
            .send(Method::POST, &uri, headers, Some(body.into()))
            .await
            .map_err(|_| transport_error())?;
        read_post(response, session.is_some(), &message, limits).await
    }

    async fn get_stream(
        &self,
        _: Arc<str>,
        _: Option<Arc<str>>,
        _: Option<String>,
        _: Option<String>,
        _: Headers,
    ) -> Result<SseStream> {
        // A peer-supplied event ID alone cannot authorize an RPC continuation.
        Err(HttpError::ServerDoesNotSupportSse)
    }

    async fn get_stream_with_max_sse_event_size(
        &self,
        uri: Arc<str>,
        session: Option<Arc<str>>,
        event_id: Option<String>,
        auth: Option<String>,
        headers: Headers,
        _: usize,
    ) -> Result<SseStream> {
        self.get_stream(uri, session, event_id, auth, headers).await
    }

    async fn delete_session(
        &self,
        uri: Arc<str>,
        session: Arc<str>,
        auth: Option<String>,
        headers: Headers,
    ) -> Result<()> {
        let headers = request_headers(headers, Some(&session), auth, JSON)?;
        let response = tokio::time::timeout(
            Duration::from_secs(1),
            self.0.send(Method::DELETE, &uri, headers, None),
        )
        .await
        .map_err(|_| HttpError::ControlRequestTimeout)?
        .map_err(|_| transport_error())?;
        match response.status() {
            status if status.is_success() => Ok(()),
            StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_FOUND => {
                Err(HttpError::ServerDoesNotSupportDeleteSession)
            }
            status => Err(HttpStatusError::new(status.as_u16(), None).into()),
        }
    }
}

fn request_headers(
    sdk: Headers,
    session: Option<&str>,
    auth: Option<String>,
    accept: &'static str,
) -> Result<HeaderMap> {
    if auth.is_some() {
        return Err(invalid_request());
    }
    let mut headers = HeaderMap::from_iter(sdk);
    headers.insert(ACCEPT, HeaderValue::from_static(accept));
    headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    if let Some(session) = session {
        headers.insert(
            SESSION,
            HeaderValue::from_str(session).map_err(|_| invalid_request())?,
        );
    }
    Ok(headers)
}

async fn read_post(
    response: reqwest::Response,
    had_session: bool,
    message: &ClientJsonRpcMessage,
    limits: StreamableHttpResponseLimits,
) -> Result<Post> {
    let status = response.status();
    match status {
        StatusCode::UNAUTHORIZED => {
            return Err(HttpError::AuthRequired(AuthRequiredError::new(
                String::new(),
            )));
        }
        StatusCode::FORBIDDEN => {
            return Err(HttpError::InsufficientScope(InsufficientScopeError::new(
                String::new(),
                None,
            )));
        }
        StatusCode::NOT_FOUND if had_session => return Err(HttpError::SessionExpired),
        StatusCode::TOO_MANY_REQUESTS => {
            return Err(HttpStatusError::new(status.as_u16(), None).into());
        }
        status if !status.is_success() && !status.is_client_error() => {
            return Err(HttpStatusError::new(status.as_u16(), None).into());
        }
        _ => {}
    }
    let ClientJsonRpcMessage::Request(request) = message else {
        // One-way POST bodies must never answer an outstanding RPC.
        return if status.is_success() {
            Ok(Post::Accepted)
        } else {
            Err(HttpStatusError::new(status.as_u16(), None).into())
        };
    };
    let media = media_type(&response)?;
    if matches!(status, StatusCode::ACCEPTED | StatusCode::NO_CONTENT) {
        return Err(invalid());
    }
    let json = media.is_some_and(|media| media.eq_ignore_ascii_case(JSON));
    let mut limit = limits.max_json_response_size.min(MAX_RESPONSE_BYTES);
    if status.is_client_error() {
        limit = limit.min(limits.max_error_response_size);
        if matches!(request.request, ClientRequest::DiscoverRequest(_)) && !had_session {
            let body = if json {
                read_json(response, limit).await?
            } else {
                Bytes::new()
            };
            return Ok(Post::Json(
                discovery_rejection(&body, request.id.clone())?,
                None,
            ));
        }
    }
    let session = unique_header(response.headers(), SESSION)?
        .map(|session| {
            session
                .to_str()
                .ok()
                .filter(|id| !id.is_empty() && id.bytes().all(|b| (0x21..=0x7e).contains(&b)))
                .map(str::to_owned)
                .ok_or_else(invalid)
        })
        .transpose()?;
    if status.is_success() && media.is_some_and(|media| media.eq_ignore_ascii_case(EVENTS)) {
        return Ok(Post::Sse(
            sse::bounded(response, request.id.clone(), limits.max_sse_event_size),
            session,
        ));
    }
    if !json {
        return Err(invalid());
    }
    let raw = read_json(response, limit).await?;
    let mut reply = decode(&raw)?;
    if status.is_client_error() && !matches!(reply, ServerJsonRpcMessage::Error(_)) {
        return Err(invalid());
    }
    if !validate_reply(&mut reply, &request.id)? {
        return Err(invalid());
    }
    Ok(Post::Json(reply, session))
}

fn unique_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a HeaderValue>> {
    let mut values = headers.get_all(name).iter();
    let value = values.next();
    if values.next().is_some() {
        return Err(invalid());
    }
    Ok(value)
}

fn media_type(response: &reqwest::Response) -> Result<Option<&str>> {
    let headers = response.headers();
    if !headers.get_all(CONTENT_ENCODING).iter().all(|value| {
        value
            .to_str()
            .is_ok_and(|value| value.trim().eq_ignore_ascii_case("identity"))
    }) {
        return Err(invalid());
    }
    Ok(unique_header(headers, CONTENT_TYPE.as_str())?
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim))
}

fn decode(raw: &[u8]) -> Result<ServerJsonRpcMessage> {
    serde_json::from_slice(raw).map_err(|_| invalid())
}

fn discovery_rejection(raw: &[u8], id: RequestId) -> Result<ServerJsonRpcMessage> {
    let mut message = match decode(raw) {
        Ok(error @ ServerJsonRpcMessage::Error(_)) => error,
        _ => {
            return Ok(ServerJsonRpcMessage::error(
                ErrorData::invalid_request("upstream rejected discovery", None),
                Some(id),
            ));
        }
    };
    validate_reply(&mut message, &id)?;
    Ok(message)
}

fn validate_reply(message: &mut ServerJsonRpcMessage, id: &RequestId) -> Result<bool> {
    match message {
        ServerJsonRpcMessage::Error(response) => {
            response.error = match response.id.as_ref() {
                Some(actual) if actual == id => safe_discovery_error(&response.error),
                Some(_) => return Err(invalid()),
                None => ErrorData::invalid_request("upstream rejected discovery", None),
            };
            response.id = Some(id.clone());
        }
        ServerJsonRpcMessage::Response(response) if response.id == *id => {}
        ServerJsonRpcMessage::Response(_) => return Err(invalid()),
        _ => return Ok(false),
    }
    Ok(true)
}

fn safe_discovery_error(error: &ErrorData) -> ErrorData {
    let supported = (error.code == ErrorCode::UNSUPPORTED_PROTOCOL_VERSION).then(|| {
        let versions = error
            .data
            .as_ref()
            .and_then(|data| data.get("supported"))
            .and_then(Value::as_array);
        let supported: Vec<_> = ["2026-07-28", "2025-11-25"]
            .into_iter()
            .filter(|version| {
                versions.is_some_and(|versions| {
                    versions
                        .iter()
                        .any(|value| value.as_str() == Some(*version))
                })
            })
            .collect();
        json!({"supported": supported})
    });
    ErrorData::new(error.code, "upstream rejected the request", supported)
}

async fn read_json(response: reqwest::Response, limit: usize) -> Result<Bytes> {
    if response
        .content_length()
        .is_some_and(|size| size > limit as u64)
    {
        return Err(HttpError::ResponseBodyTooLarge { max_size: limit });
    }
    let mut stream = response.bytes_stream();
    let mut body = BytesMut::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| transport_error())?;
        if chunk.len() > limit - body.len() {
            return Err(HttpError::ResponseBodyTooLarge { max_size: limit });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body.freeze())
}

#[cfg(test)]
mod tests;
