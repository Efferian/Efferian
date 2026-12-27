//! Typed async access to the Efferian Hub API.
//!
//! Build a [HubClient] with the Hub URL and attach an [ApiToken] for authenticated
//! API calls. Pin both the [Hub ID](HubClientBuilder::hub_id) and the
//! [history ID](HubClientBuilder::history_id) before changing state. The client
//! verifies both against the public [HubClient::info] response before its first
//! mutation and before each enrollment exchange and bridge connection.
//!
//! Clones share a connection pool, TLS settings and immutable pins. Recovering a
//! Hub creates a new history. Verify it and build a new client to use that history.

mod api;
pub mod dto;
mod error;
mod events;
mod transport;
mod websocket;

pub use dto::*;
pub use efferian_protocol as protocol;
pub use error::ClientError;
pub use events::{EventStream, EventsPage};
pub use transport::{ApiToken, EnrollmentToken, HubClient, HubClientBuilder, NodeToken};
pub use websocket::{BridgeConnection, WebSocketMessage};
