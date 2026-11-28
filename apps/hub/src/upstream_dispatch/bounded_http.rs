use std::{collections::HashMap, sync::Arc, time::Duration};

use bytes::{Bytes, BytesMut};
use efferian_protocol::mcp_headers;
use futures_util::StreamExt;
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, StatusCode,
    header::{ACCEPT, ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_TYPE},
};
use rmcp::model::{
    ClientJsonRpcMessage, ClientRequest, ErrorCode, ErrorData, GetExtensions, RequestId,
    ServerJsonRpcMessage, ServerResult,
};
use rmcp::service::ClientInitializeError;
use rmcp::transport::streamable_http_client::{
    AuthRequiredError, HttpStatusError, InsufficientScopeError, StreamableHttpClient,
    StreamableHttpError, StreamableHttpPostResponse as Post, StreamableHttpResponseLimits,
};
use serde_json::{Value, json};

use crate::catalog::upstreams::MAX_DISCOVERED_TOOLS;
use crate::egress::{EgressClient, EgressError};

use super::pool::{Generation, PhysicalSlot};
use super::request::{ConnectionSpec, DiscoveryPermit, PolicyWatch, RequestTracker};
use super::{UpstreamDispatchError as Failure, UpstreamKey, validate_upstream_headers};

mod sse;
pub(super) use sse::ResumeRegistration;
use sse::{ResumeRegistry, SseStream};

pub(super) const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const JSON: &str = "application/json";
const EVENTS: &str = "text/event-stream";
const SESSION: &str = "mcp-session-id";
const VERSION: &str = "mcp-protocol-version";

#[derive(Clone)]
pub(super) struct BoundedHttpClient(Arc<Client>);

struct Client {
    egress: EgressClient,
    policy: Arc<PolicyWatch>,
    generation: Arc<Generation>,
    key: UpstreamKey,
    discover: Option<DiscoveryPermit>,
    config_headers: HeaderMap,
    auth: Option<efferian_protocol::HttpAuthSecret>,
    resumes: Arc<ResumeRegistry>,
    _slot: Arc<PhysicalSlot>,
}

#[derive(Clone, Copy, Debug, thiserror::Error)]
#[error("upstream MCP transport failed ({0:?})")]
pub(super) struct BoundedHttpError(Failure);

type HttpError = StreamableHttpError<BoundedHttpError>;
type Result<T> = std::result::Result<T, HttpError>;
type Headers = HashMap<HeaderName, HeaderValue>;

fn failed(failure: Failure) -> HttpError {
    HttpError::Client(BoundedHttpError(failure))
}

fn invalid() -> HttpError {
    failed(Failure::InvalidResponse)
}

fn classify(error: &HttpError) -> Failure {
    match error {
        HttpError::Client(error) => error.0,
        HttpError::AuthRequired(_) | HttpError::InsufficientScope(_) => Failure::AuthFailed,
        HttpError::SessionExpired => Failure::Disconnected,
        HttpError::HttpStatus(error) if error.status == 429 => Failure::Unavailable,
        HttpError::HttpStatus(error) if error.status >= 500 => Failure::Disconnected,
        _ => Failure::InvalidResponse,
    }
}

pub(super) struct BootstrapError;

impl BootstrapError {
    pub fn classify(error: ClientInitializeError) -> Failure {
        match error {
            ClientInitializeError::LegacyFallbackFailed { fallback, .. } => {
                Self::classify(*fallback)
            }
            ClientInitializeError::TransportError { error, .. } => error
                .error
                .downcast_ref::<HttpError>()
                .map(classify)
                .filter(|failure| matches!(failure, Failure::AuthFailed | Failure::PolicyChanged))
                .unwrap_or(Failure::Unavailable),
            _ => Failure::Unavailable,
        }
    }
}

impl BoundedHttpClient {
    pub fn new(
        egress: EgressClient,
        policy: Arc<PolicyWatch>,
        spec: ConnectionSpec,
        generation: Arc<Generation>,
        slot: Arc<PhysicalSlot>,
        max_requests: usize,
    ) -> std::result::Result<Self, Failure> {
        validate_upstream_headers(&spec.headers, spec.auth.as_ref())
            .map_err(|_| Failure::Unavailable)?;
        let mut config_headers = HeaderMap::with_capacity(spec.headers.len());
        for (name, value) in spec.headers {
            config_headers.insert(
                HeaderName::try_from(name).map_err(|_| Failure::Unavailable)?,
                HeaderValue::try_from(value).map_err(|_| Failure::Unavailable)?,
            );
        }
        Ok(Self(Arc::new(Client {
            egress,
            policy,
            generation,
            key: spec.key,
            discover: spec.authorization.discovery(),
            config_headers,
            auth: spec.auth.map(|auth| auth.secret),
            resumes: Arc::new(ResumeRegistry::new(max_requests)),
            _slot: slot,
        })))
    }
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
        _: Option<String>,
        headers: Headers,
        limits: StreamableHttpResponseLimits,
    ) -> Result<Post> {
        let client = &self.0;
        let request = match &message {
            ClientJsonRpcMessage::Request(request) => Some(request),
            _ => None,
        };
        let tracker =
            request.and_then(|request| request.request.extensions().get::<Arc<RequestTracker>>());
        let result = tokio::select! {
            biased;
            () = client.generation.io_ct.cancelled() => Err(failed(Failure::Unavailable)),
            result = async {
                if let Some(discover) = client.discover {
                    discover.check(&client.policy).map_err(failed)?;
                }
                let mut headers = client.headers(headers, session.as_deref(), "application/json, text/event-stream")?;
                headers.insert(CONTENT_TYPE, HeaderValue::from_static(JSON));
                if headers.get(VERSION).and_then(|value| value.to_str().ok()).is_some_and(|version| version >= "2026-07-28")
                    && let Some(tracker) = tracker
                {
                    headers.extend(tracker.params.iter().cloned());
                }
                let body = serde_json::to_vec(&message).map_err(|_| failed(Failure::Unavailable))?;
                if let Some(request) = request
                    && let Some(tracker) = tracker
                {
                    tracker.handoff(&client.policy, client.key, &request.id).await.map_err(failed)?;
                }
                let response = client.send(Method::POST, &uri, headers, Some(body)).await?;
                client.read_post(response, session.is_some(), &message, tracker.cloned(), limits).await
            } => result,
        };
        if let Err(error) = &result
            && let Some(tracker) = tracker
        {
            tracker.record(classify(error));
        }
        result
    }

    async fn get_stream(
        &self,
        uri: Arc<str>,
        session: Option<Arc<str>>,
        event_id: Option<String>,
        auth: Option<String>,
        headers: Headers,
    ) -> Result<SseStream> {
        self.get_stream_with_max_sse_event_size(
            uri,
            session,
            event_id,
            auth,
            headers,
            MAX_RESPONSE_BYTES,
        )
        .await
    }

    async fn get_stream_with_max_sse_event_size(
        &self,
        uri: Arc<str>,
        session: Option<Arc<str>>,
        event_id: Option<String>,
        _: Option<String>,
        headers: Headers,
        max_sse: usize,
    ) -> Result<SseStream> {
        let client = &self.0;
        let Some((event_id, resume)) = event_id.and_then(|id| client.resumes.lookup(&id)) else {
            return Err(HttpError::ServerDoesNotSupportSse);
        };
        if !resume.tracker.try_resume() {
            return Err(HttpError::ServerDoesNotSupportSse);
        }
        let result = tokio::select! {
            biased;
            () = client.generation.io_ct.cancelled() => Err(HttpError::ServerDoesNotSupportSse),
            () = resume.tracker.stream_rejection().cancelled() => Err(HttpError::ServerDoesNotSupportSse),
            result = async {
                if let Some(discover) = client.discover {
                    discover.check(&client.policy).map_err(failed)?;
                }
                let mut headers = client.headers(headers, session.as_deref(), EVENTS)?;
                headers.insert("last-event-id", HeaderValue::from_str(&event_id).map_err(|_| invalid())?);
                let response = client.send(Method::GET, &uri, headers, None).await?;
                client.check_status(response.status(), true)?;
                if response.status() == StatusCode::METHOD_NOT_ALLOWED {
                    return Err(HttpError::ServerDoesNotSupportSse);
                }
                let (encoding, content_type) = media_type(&response);
                if !encoding || !content_type.is_some_and(|value| value.eq_ignore_ascii_case(EVENTS)) {
                    return Err(invalid());
                }
                if !response.status().is_success() {
                    return Err(HttpStatusError::new(response.status().as_u16(), None).into());
                }
                Ok(sse::bounded(Arc::clone(client), response, sse::StreamRequest::Tracked(resume.clone()), max_sse))
            } => result,
        };
        match result {
            Err(error) if classify(&error) == Failure::PolicyChanged => {
                resume.tracker.record(Failure::PolicyChanged);
                Err(HttpError::ServerDoesNotSupportSse)
            }
            Err(
                error @ (HttpError::AuthRequired(_)
                | HttpError::InsufficientScope(_)
                | HttpError::SessionExpired),
            ) => {
                resume.tracker.record(Failure::Disconnected);
                Err(error)
            }
            Err(error)
                if classify(&error) == Failure::InvalidResponse
                    && !matches!(error, HttpError::ServerDoesNotSupportSse) =>
            {
                resume.tracker.record(Failure::InvalidResponse);
                Err(HttpError::ServerDoesNotSupportSse)
            }
            other => other,
        }
    }

    async fn delete_session(
        &self,
        uri: Arc<str>,
        session: Arc<str>,
        _: Option<String>,
        headers: Headers,
    ) -> Result<()> {
        let client = &self.0;
        let delete = async {
            let headers = client.headers(headers, Some(&session), JSON)?;
            let response = client.send(Method::DELETE, &uri, headers, None).await?;
            match response.status() {
                status if status.is_success() => Ok(()),
                StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_FOUND => {
                    Err(HttpError::ServerDoesNotSupportDeleteSession)
                }
                status => Err(HttpStatusError::new(status.as_u16(), None).into()),
            }
        };
        tokio::select! {
            biased;
            () = client.generation.delete_ct.cancelled() => Ok(()),
            result = tokio::time::timeout(Duration::from_secs(1), delete) => {
                result.unwrap_or(Err(HttpError::ControlRequestTimeout))
            }
        }
    }
}

impl Client {
    fn headers(
        &self,
        sdk: Headers,
        session: Option<&str>,
        accept: &'static str,
    ) -> Result<HeaderMap> {
        let mut headers = self.config_headers.clone();
        headers.extend(sdk);
        headers.insert(ACCEPT, HeaderValue::from_static(accept));
        headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
        if let Some(session) = session {
            headers.insert(
                SESSION,
                HeaderValue::from_str(session).map_err(|_| invalid())?,
            );
        }
        if let Some(auth) = &self.auth {
            let mut budget = usize::MAX;
            let (name, value) = auth
                .resolve_header(&mut budget)
                .map_err(|_| failed(Failure::Unavailable))?;
            let mut value = HeaderValue::from_str(value.expose_secret())
                .map_err(|_| failed(Failure::Unavailable))?;
            value.set_sensitive(true);
            headers.insert(
                HeaderName::try_from(name).map_err(|_| failed(Failure::Unavailable))?,
                value,
            );
        }
        Ok(headers)
    }

    async fn send(
        &self,
        method: Method,
        uri: &str,
        headers: HeaderMap,
        body: Option<Vec<u8>>,
    ) -> Result<reqwest::Response> {
        self.egress
            .send(method, uri, headers, body.map(reqwest::Body::from))
            .await
            .map_err(|error| match error {
                EgressError::Http(error) if !error.is_connect() && !error.is_builder() => {
                    failed(Failure::Disconnected)
                }
                _ => failed(Failure::Unavailable),
            })
    }

    fn check_status(&self, status: StatusCode, session_or_resume: bool) -> Result<()> {
        match status {
            StatusCode::UNAUTHORIZED => {
                self.generation.retire_ready();
                Err(HttpError::AuthRequired(AuthRequiredError::new(
                    String::new(),
                )))
            }
            StatusCode::FORBIDDEN => {
                self.generation.retire_ready();
                Err(HttpError::InsufficientScope(InsufficientScopeError::new(
                    String::new(),
                    None,
                )))
            }
            StatusCode::NOT_FOUND if session_or_resume => {
                self.generation.retire_ready();
                Err(HttpError::SessionExpired)
            }
            status if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() => {
                Err(HttpStatusError::new(status.as_u16(), None).into())
            }
            _ => Ok(()),
        }
    }

    async fn read_post(
        self: &Arc<Self>,
        response: reqwest::Response,
        had_session: bool,
        message: &ClientJsonRpcMessage,
        tracker: Option<Arc<RequestTracker>>,
        limits: StreamableHttpResponseLimits,
    ) -> Result<Post> {
        let status = response.status();
        self.check_status(status, had_session)?;
        let ClientJsonRpcMessage::Request(request) = message else {
            // A one-way POST has no RPC response. Its HTTP body must never
            // enter the SDK's shared handler for outstanding requests.
            return if status.is_success() {
                Ok(Post::Accepted)
            } else {
                Err(HttpStatusError::new(status.as_u16(), None).into())
            };
        };
        let (encoding, media) = media_type(&response);
        if !encoding || matches!(status, StatusCode::ACCEPTED | StatusCode::NO_CONTENT) {
            return Err(invalid());
        }
        let json = media.is_some_and(|media| media.eq_ignore_ascii_case(JSON));
        if matches!(request.request, ClientRequest::DiscoverRequest(_))
            && !had_session
            && status.is_client_error()
        {
            // Only the version hint is relevant to the lifecycle. Drop arbitrary
            // diagnostics from the upstream before handing over the error.
            let body = if json {
                read_json(
                    response,
                    limits.max_json_response_size.min(MAX_RESPONSE_BYTES),
                )
                .await?
            } else {
                // The lifecycle needs only the status of a plain rejection.
                Bytes::new()
            };
            return Ok(Post::Json(
                discovery_rejection(&body, request.id.clone())?,
                None,
            ));
        }
        let session = response
            .headers()
            .get(SESSION)
            .map(|session| {
                session
                    .to_str()
                    .ok()
                    .filter(|id| !id.is_empty() && id.bytes().all(|b| (0x21..=0x7e).contains(&b)))
                    .map(str::to_owned)
                    .ok_or_else(invalid)
            })
            .transpose()?;
        let resume = tracker.map(|tracker| sse::Resume {
            tracker,
            id: request.id.clone(),
        });
        if status.is_success() && media.is_some_and(|media| media.eq_ignore_ascii_case(EVENTS)) {
            return Ok(Post::Sse(
                sse::bounded(
                    Arc::clone(self),
                    response,
                    resume.map_or_else(
                        || sse::StreamRequest::Bootstrap(request.id.clone()),
                        sse::StreamRequest::Tracked,
                    ),
                    limits.max_sse_event_size,
                ),
                session,
            ));
        }
        if !json || (!status.is_success() && !status.is_client_error()) {
            return Err(invalid());
        }
        let limit = limits.max_json_response_size.min(MAX_RESPONSE_BYTES);
        let raw = read_json(response, limit).await?;
        let mut json: ServerJsonRpcMessage = decode(&raw)?;
        if !status.is_success() && !matches!(json, ServerJsonRpcMessage::Error(_)) {
            return Err(invalid());
        }
        if let Some(resume) = resume.as_ref() {
            if !self.validate_terminal(&json, resume)? {
                return Err(invalid());
            }
            resume.tracker.received(raw.len());
            #[cfg(test)]
            resume.tracker.pause_after_wire_reply().await;
        } else {
            // A single JSON body is complete; only SSE can carry more frames.
            if !matches!(
                json,
                ServerJsonRpcMessage::Response(_) | ServerJsonRpcMessage::Error(_)
            ) {
                return Err(invalid());
            }
            validate_bootstrap(&mut json, &request.id)?;
        }
        Ok(Post::Json(json, session))
    }

    fn validate_terminal(
        &self,
        message: &ServerJsonRpcMessage,
        resume: &sse::Resume,
    ) -> Result<bool> {
        match message {
            ServerJsonRpcMessage::Response(response) if response.id == resume.id => {
                match &response.result {
                    ServerResult::CallToolResult(_) if self.discover.is_none() => Ok(true),
                    ServerResult::ListToolsResult(result) if self.discover.is_some() => {
                        if result.tools.len() > MAX_DISCOVERED_TOOLS
                            || result.tools.iter().any(|tool| {
                                mcp_headers::validate(&Value::Object((*tool.input_schema).clone()))
                                    .is_err()
                            })
                        {
                            return Err(invalid());
                        }
                        Ok(true)
                    }
                    _ => Err(invalid()),
                }
            }
            ServerJsonRpcMessage::Error(_) | ServerJsonRpcMessage::Response(_) => Err(invalid()),
            _ => Ok(false),
        }
    }
}

fn media_type(response: &reqwest::Response) -> (bool, Option<&str>) {
    let headers = response.headers();
    let encoding_ok = headers.get_all(CONTENT_ENCODING).iter().all(|value| {
        value
            .to_str()
            .is_ok_and(|value| value.trim().eq_ignore_ascii_case("identity"))
    });
    let media = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim);
    (encoding_ok, media)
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
    validate_bootstrap(&mut message, &id)?;
    Ok(message)
}

fn validate_bootstrap(message: &mut ServerJsonRpcMessage, id: &RequestId) -> Result<()> {
    match message {
        ServerJsonRpcMessage::Error(response) => {
            response.error = match response.id.as_ref() {
                Some(actual) if actual == id => safe_discovery_error(&response.error),
                Some(_) => return Err(invalid()),
                None => ErrorData::invalid_request("upstream rejected discovery", None),
            };
            response.id = Some(id.clone());
        }
        ServerJsonRpcMessage::Response(response)
            if matches!(response.result, ServerResult::ListToolsResult(_)) =>
        {
            return Err(invalid());
        }
        _ => {}
    }
    Ok(())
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
        let chunk = chunk.map_err(|_| failed(Failure::Disconnected))?;
        if chunk.len() > limit - body.len() {
            return Err(HttpError::ResponseBodyTooLarge { max_size: limit });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body.freeze())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiation_preserves_only_correlated_supported_versions() -> crate::test_support::TestResult
    {
        let id = RequestId::Number(1);
        for (response_id, correlated) in [(Some(id.clone()), true), (None, false)] {
            let mut message = ServerJsonRpcMessage::error(
                ErrorData::new(
                    ErrorCode::UNSUPPORTED_PROTOCOL_VERSION,
                    "peer diagnostic",
                    Some(json!({"supported":["2025-11-25","other"],"detail":"peer diagnostic"})),
                ),
                response_id,
            );
            validate_bootstrap(&mut message, &id)?;
            let value = serde_json::to_value(message)?;
            assert_eq!(value["id"], 1);
            assert!(!value.to_string().contains("peer diagnostic"));
            if correlated {
                assert_eq!(value["error"]["data"], json!({"supported":["2025-11-25"]}));
            } else {
                assert_eq!(value["error"]["code"], -32600);
                assert!(value["error"].get("data").is_none());
            }
        }
        Ok(())
    }
}
