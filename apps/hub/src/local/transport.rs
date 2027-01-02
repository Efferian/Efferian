use std::sync::Arc;

use axum::{
    Router,
    body::to_bytes,
    extract::{Request, State},
    response::{IntoResponse, Response},
    routing::any,
};
use efferian_protocol::local::{CONTROL_LIMIT, ControlRequest, Reason};
use http::{
    HeaderMap, HeaderName, Method, StatusCode,
    header::{AUTHORIZATION, CACHE_CONTROL, CONNECTION, CONTENT_TYPE, HOST, ORIGIN},
};
use hyper::body::Body as _;
use tokio::{net::UnixListener, time::timeout};

use super::{CONTROL_IO, Controller};
use crate::operations::OperationError;

impl Controller {
    pub fn bind(
        self: &Arc<Self>,
        public: &Router,
    ) -> Result<(UnixListener, Router), OperationError> {
        self.launch.check_start(self.app.storage.lock_inode())?;
        let socket = self.bind_hub_socket()?;
        let listener = UnixListener::from_std(socket).map_err(|source| OperationError::PathIo {
            action: "listen on local Hub socket",
            path: self.launch.dir.root().join("hub.sock"),
            source,
        })?;
        let control = Router::new()
            .route("/_local/inspect", any(handle))
            .route("/_local/freeze", any(handle))
            .route("/_local/resume", any(handle))
            .route("/_local/finish", any(handle))
            .with_state(Arc::clone(self));
        // Cloning preserves all the shared public lanes, credentials and limits.
        // None of these control handlers exist in the TCP router.
        Ok((listener, public.clone().merge(control)))
    }
}

async fn handle(State(control): State<Arc<Controller>>, request: Request) -> Response {
    (
        [(CONNECTION, "close"), (CACHE_CONTROL, "no-store")],
        receive(control, request).await,
    )
        .into_response()
}

fn single(headers: &HeaderMap, name: HeaderName) -> Option<&str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

async fn receive(control: Arc<Controller>, request: Request) -> Result<Response, StatusCode> {
    let (parts, body) = request.into_parts();
    let headers = &parts.headers;
    let host = single(headers, HOST).ok_or(StatusCode::BAD_REQUEST)?;
    let address = control.app.config.listen;
    if !(host == address.to_string() || address.port() == 80 && host == "127.0.0.1")
        || headers.contains_key(ORIGIN)
        || headers.contains_key(AUTHORIZATION)
        || parts.uri.authority().is_some()
        || parts.uri.query().is_some()
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    if parts.method != Method::POST {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    if single(headers, CONTENT_TYPE) != Some("application/json") {
        return Err(StatusCode::BAD_REQUEST);
    }
    if body.size_hint().lower() > CONTROL_LIMIT as u64 {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let slots = if parts.uri.path() == "/_local/inspect" {
        &control.inspect_handlers
    } else {
        &control.mutation_handlers
    };
    let permit = Arc::clone(slots)
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let bytes = timeout(CONTROL_IO, to_bytes(body, CONTROL_LIMIT))
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
        .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
    let message = ControlRequest::decode(&bytes).map_err(|_| StatusCode::BAD_REQUEST)?;
    if message.command.path() != Some(parts.uri.path()) {
        return Err(StatusCode::BAD_REQUEST);
    }

    // A client losing the reply cannot cancel an accepted state transition.
    // The operation retains its slot even when the connection task exits.
    let reply = tokio::spawn(async move {
        let _slot = permit;
        control.execute(message).await
    })
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    .map_err(|reason| match reason {
        Reason::IdentityConflict => StatusCode::CONFLICT,
        Reason::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        Reason::Timeout => StatusCode::REQUEST_TIMEOUT,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    })?;
    let encoded = serde_json::to_vec(&reply).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if encoded.len() > CONTROL_LIMIT {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    Ok(([(CONTENT_TYPE, "application/json")], encoded).into_response())
}
