//! Shared accounts and immutable revisions of managed tools.

mod accounts;
mod schema;
mod targets;
mod tools;

use std::num::NonZeroU64;

use efferian_protocol::{TokenId, ValidationError, error_codes, validate_slug};

use crate::{
    http::{ApiError, ApiResult},
    vault::auth::VerifiedCredential,
};

pub(crate) use accounts::{
    check_account, decrypt_account, get_account, put_account, read_sealed_account,
};
pub(crate) use schema::{RevisionCompileRequest, SchemaCache};
pub(crate) use tools::{plan_tool, put_tool};

type Credential = VerifiedCredential<TokenId>;

fn check_slug(slug: &str) -> ApiResult<()> {
    validate_slug(slug).map_err(|_| {
        invalid_input("/slug").with_validation_error(ValidationError::InvalidField("slug"))
    })
}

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
