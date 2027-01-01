//! Wire contracts and pure validation shared by Efferian applications.
//!
//! Pin both [`HubId`] and [`HistoryId`] before a mutation. Restoring a snapshot
//! preserves the former and replaces the latter. [`RequestKey`] records the
//! original history of an execution, its caller and its normalized request ID.
//! Parse [`EventCursor`] and [`PageCursor`] before checking their scope against
//! the current installation, authenticated subject and filters.
//!
//! Use [`ToolDefinition::validate`] for authored catalog input and
//! [`ToolDefinition::freeze_revision`] to snapshot the schema and its digest.
//! [`ToolDefinition::resolve_managed`] produces an [`ExecuteReqPayload`] from
//! an execution ID, request key, arguments and an authorized account. Node calls
//! [`ExecuteReqPayload::validate_resolved`] after [`decode_bridge_frame`], using
//! its own runtime and egress limits.
//!
//! [`validate_egress_url`] checks the URL before transport. The transport applies
//! [`is_allowed_egress_ip`] to resolved addresses and makes the connection to an
//! admitted address. File paths undergo local filesystem checks before use.
//!
//! Keep bridge buffers in the ownership returned by [`encode_bridge_frame`].
//! [`EventStreamFrame`] serializes to one JSON value per NDJSON line.
//! Enable `openapi` to export schemas for public API contracts.

pub const API_CONTRACT_VERSION: u32 = 2;
pub const CONTRACT_UPGRADE_TOKEN: &str = "efferian-v2";

pub const HEADER_CONTRACT_VERSION: &str = "x-efferian-contract";
pub const HEADER_HUB_ID: &str = "x-efferian-hub";
pub const HEADER_HISTORY_ID: &str = "x-efferian-history";

pub mod cursor;
pub mod digest;
pub mod domain;
pub mod id;
pub mod problem;

pub use cursor::*;
pub use digest::*;
pub use domain::*;
pub use id::*;
pub use problem::{PROBLEM_JSON_MEDIA_TYPE, ProblemDetails, error_codes};

pub mod action;
pub mod binding;
pub mod bridge;
pub mod event;
pub mod mcp_headers;
pub mod profile;
pub mod result;
#[cfg(feature = "schema-regex")]
mod schema_regex;
pub mod secret;
pub mod ssh_key;
pub mod ssrf;
mod strict_json;
pub mod token_limits;
pub mod tool;
pub mod tools_api;
pub mod upstreams;
pub mod validate;
mod validation_error;
mod wire;

pub use action::*;
pub use binding::*;
pub use bridge::*;
pub use event::*;
pub use profile::*;
pub use result::*;
#[cfg(feature = "schema-regex")]
pub use schema_regex::verify_deterministic_pattern;
pub use secret::*;
pub use ssh_key::*;
pub use ssrf::*;
pub use strict_json::{
    MAX_JSON_DEPTH, deserialize_strict_json, deserialize_strict_json_with_depth,
    find_lossy_json_number_path, first_lossy_json_number_offset, is_exact_json_number,
    parse_strict_json, validate_strict_json, validate_strict_json_with_depth,
};
pub use tool::*;
pub use tools_api::*;
pub use upstreams::*;
pub use validate::*;
pub use validation_error::{
    MAX_ERROR_PATH_SEGMENT_BYTES, ToolValidationError, ValidationError, truncate_json_pointer,
};
pub use wire::{
    KindFirstValue, ZeroizingBytes, deserialize_nonneg_i64, deserialize_object,
    deserialize_optional_nonneg_i64, deserialize_version, json_byte_len, json_fits_byte_limit,
    zeroize_string,
};
