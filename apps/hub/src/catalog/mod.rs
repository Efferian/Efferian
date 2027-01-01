//! Administrative preparation of immutable revisions and profile editions.

mod accounts;
mod profiles;
mod schema;
mod targets;
mod tools;
mod upstreams;

use std::{num::NonZeroU64, sync::Arc};

use efferian_protocol::{TokenId, error_codes};
use tokio::sync::OwnedSemaphorePermit;

use crate::{
    http::{ApiError, ApiResult},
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

/// Owns a value alongside a shared bulkhead permit so `value` is always
/// dropped strictly before the underlying semaphore permit is released —
/// including on `?` errors, panics, drift retries, and `.await` cancellations.
pub(super) struct Held<T> {
    pub(super) value: T,
    pub(super) permit: Arc<OwnedSemaphorePermit>,
}

impl<T> Held<T> {
    pub(super) fn new(value: T, permit: OwnedSemaphorePermit) -> Self {
        Self {
            value,
            permit: Arc::new(permit),
        }
    }

    pub(super) fn shared(value: T, permit: Arc<OwnedSemaphorePermit>) -> Self {
        Self { value, permit }
    }

    pub(super) fn try_map<U>(self, f: impl FnOnce(T) -> ApiResult<U>) -> ApiResult<Held<U>> {
        let permit = self.permit;
        let value = f(self.value)?;
        Ok(Held { value, permit })
    }

    pub(super) fn finish<U>(self, f: impl FnOnce(T) -> ApiResult<U>) -> ApiResult<U> {
        let _permit = self.permit;
        f(self.value)
    }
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
