use efferian_protocol::MAX_BRIDGE_FRAME_BYTES;
use reqwest::{
    Method, StatusCode, Version,
    header::{
        CONNECTION, HeaderMap, HeaderName, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_EXTENSIONS,
        SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_PROTOCOL, SEC_WEBSOCKET_VERSION, UPGRADE,
    },
};
use tokio::time::Instant;
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        handshake::{client::generate_key, derive_accept_key},
        protocol::{Role, WebSocketConfig},
    },
};

use crate::{
    ClientError, HubClient, NodeToken,
    transport::{Auth, RequestTimeout, expect_status},
};

/// A verified Hub bridge connection. Use its `Stream` and `Sink` implementations
/// to receive and send WebSocket messages.
pub type BridgeConnection = WebSocketStream<reqwest::Upgraded>;
pub use tokio_tungstenite::tungstenite::Message as WebSocketMessage;

impl HubClient {
    /// Open an authenticated bridge connection with the node's credential.
    pub async fn bridge_connect(&self, token: &NodeToken) -> Result<BridgeConnection, ClientError> {
        let nonce = generate_key();
        let (request, deadline) = self
            .request_with_deadline(Method::GET, &["bridge", "connect"], Auth::Node(token))
            .await?;
        let deadline = deadline.ok_or(ClientError::Timeout("opening the connection"))?;
        let request = request
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header(SEC_WEBSOCKET_VERSION, "13")
            .header(SEC_WEBSOCKET_KEY, &nonce);

        let send_budget = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(ClientError::Timeout("opening the connection"))?;
        let response = self
            .send(request, RequestTimeout::Opening(send_budget))
            .await?;
        let status = response.status();
        let response = if status == StatusCode::SWITCHING_PROTOCOLS {
            response
        } else {
            tokio::time::timeout_at(
                deadline,
                expect_status(response, &[StatusCode::SWITCHING_PROTOCOLS]),
            )
            .await
            .map_err(|_| ClientError::UnexpectedHttpStatus(status))??
        };
        if response.version() != Version::HTTP_11
            || !valid_upgrade(response.headers(), &derive_accept_key(nonce.as_bytes()))
        {
            return Err(ClientError::InvalidWebSocketUpgrade);
        }
        let upgrade_budget = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(ClientError::Timeout("upgrading the WebSocket bridge"))?;
        let socket = tokio::time::timeout(upgrade_budget, response.upgrade())
            .await
            .map_err(|_| ClientError::Timeout("upgrading the WebSocket bridge"))?
            .map_err(ClientError::http)?;

        let config = WebSocketConfig::default()
            .max_frame_size(Some(MAX_BRIDGE_FRAME_BYTES))
            .max_message_size(Some(MAX_BRIDGE_FRAME_BYTES))
            .max_write_buffer_size(2 * MAX_BRIDGE_FRAME_BYTES);
        Ok(WebSocketStream::from_raw_socket(socket, Role::Client, Some(config)).await)
    }
}

fn valid_upgrade(headers: &HeaderMap, expected_accept: &str) -> bool {
    single_header(headers, UPGRADE)
        .is_some_and(|value| value.trim_ascii().eq_ignore_ascii_case(b"websocket"))
        && headers.get_all(CONNECTION).iter().any(|value| {
            value
                .as_bytes()
                .split(|byte| *byte == b',')
                .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"upgrade"))
        })
        && single_header(headers, SEC_WEBSOCKET_ACCEPT) == Some(expected_accept.as_bytes())
        && !headers.contains_key(SEC_WEBSOCKET_EXTENSIONS)
        && !headers.contains_key(SEC_WEBSOCKET_PROTOCOL)
}

fn single_header(headers: &HeaderMap, name: HeaderName) -> Option<&[u8]> {
    let all = headers.get_all(name);
    let mut values = all.iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    Some(value.as_bytes())
}
