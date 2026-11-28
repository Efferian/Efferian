//! Request and response types for the Hub API.

mod catalog;
mod execution;
mod identity;
mod system;

pub use catalog::*;
pub use execution::*;
pub use identity::*;
pub use system::*;

use serde::{Deserialize, Deserializer, Serialize};

/// A page returned by a list operation. Pass the cursor back unchanged with
/// the same filters to read the next page.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

/// Standard pagination parameters. An omitted limit uses the Hub's default.
#[derive(Clone, Debug, Default, Serialize)]
pub struct PageQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

/// The outcome reported by the Hub for an upsert or publication.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Created,
    Updated,
    Unchanged,
}

// A field can be omitted on the wire but reject explicit null when specified.
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}
