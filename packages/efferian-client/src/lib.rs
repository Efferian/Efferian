//! Typed async access to the Efferian Hub API.
//!
//! Build a [HubClient] with the Hub's URL and optional identity pin, then attach
//! an [ApiToken] for authenticated calls. Clients with different credentials can
//! share the same HTTP connection pool and TLS settings.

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
