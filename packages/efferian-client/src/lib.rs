//! Typed async access to the Efferian Hub API.
//!
//! Build a [HubClient] with the Hub URL and attach an [ApiToken] for authenticated
//! API calls. Pin both the [Hub ID](HubClientBuilder::hub_id) and the
//! [history ID](HubClientBuilder::history_id) before changing state, preparing
//! tools or reading accounts, upstreams, profiles and executions. The client verifies both against
//! the public [HubClient::info] response before its first such API request and
//! before each enrollment exchange and bridge connection.
//!
//! On Unix, `HubClientBuilder::unix_socket` keeps the loopback HTTP authority
//! and sends all requests and WebSocket upgrades over a trusted socket.
//!
//! [HubClient::plan_tool] and [HubClient::put_tool] prepare a revision without
//! executing it. [HubClient::test_tool] may cause external effects and never
//! retries a lost POST. Use [HubClient::get_execution] to read an accepted test.
//! Only [HubClient::discover_upstream] refreshes the external catalog.
//! Review the exact composition returned by [HubClient::plan_profile] before
//! passing its publication to [HubClient::publish_profile]. On a lost response,
//! retry the same publication, including its original base and dependencies.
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
