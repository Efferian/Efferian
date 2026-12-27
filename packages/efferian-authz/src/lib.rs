//! Allow-only checks for trusted projections from a single authorization snapshot.
//!
//! Check activity before admitting work. Reload the context and resource from
//! the same snapshot at the point of use. For streams, intersect visibility
//! under the opening and current contexts using the event's recorded owner.

mod error;
mod events;
mod model;
mod node;
mod policy;
mod principal;
mod token;

pub use error::AuthzError;
pub use events::*;
pub use model::*;
pub use node::*;
pub use policy::{authorize_admin, check_active};
pub use principal::*;
pub use token::*;
