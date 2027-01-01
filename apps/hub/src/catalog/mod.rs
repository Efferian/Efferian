//! Administrative preparation of immutable revisions and profile editions.

mod accounts;
mod profiles;
mod schema;
mod targets;
mod tools;
mod upstreams;

use std::num::NonZeroU64;

use efferian_protocol::{TokenId, error_codes};

use crate::{
    http::{ApiError, ApiResult, Held},
    vault::auth::VerifiedCredential,
};

pub(crate) use accounts::{
    check_account, decrypt_account, get_account, put_account, read_sealed_account,
};
pub(crate) use profiles::{disable_profile, get_profile, plan_profile, publish_profile};
pub(crate) use schema::{RevisionCompileRequest, SchemaCache, TestPreparePermit};
pub(crate) use tools::{plan_tool, put_tool};
pub(crate) use upstreams::{discover_upstream, get_upstream, put_upstream};

type Credential = VerifiedCredential<TokenId>;

fn invalid_input(path: impl Into<String>) -> ApiError {
    ApiError::bad_input().with_extension("path", path.into().into())
}

fn conflict() -> ApiError {
    ApiError::conflict(error_codes::REVISION_CONFLICT)
}

fn next_version(version: NonZeroU64) -> ApiResult<NonZeroU64> {
    version
        .checked_add(1)
        .filter(|next| i64::try_from(next.get()).is_ok())
        .ok_or_else(conflict)
}

#[cfg(test)]
mod tests;
