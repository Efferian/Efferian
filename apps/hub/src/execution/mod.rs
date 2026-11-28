pub(crate) mod invoke;
pub(crate) mod results;
pub(crate) mod state;

use crate::http::RouteGroups;
use crate::http::{ApiError, ApiResult};
use std::num::NonZeroU64;

use efferian_authz::{AuthContext, authorize_profile_discover};
use efferian_protocol::ProfileId;
use rusqlite::{Connection, OptionalExtension, params};

#[derive(Clone, Copy)]
pub(crate) struct McpRouteTarget {
    pub profile_id: ProfileId,
    pub pinned_version: Option<NonZeroU64>,
}

impl McpRouteTarget {
    pub(crate) fn active_version(self, conn: &Connection, ctx: &AuthContext) -> ApiResult<u64> {
        authorize_profile_discover(ctx, Some(self.profile_id))?;
        let pin = self
            .pinned_version
            .map(|version| i64::try_from(version.get()).map_err(|_| ApiError::bad_input()))
            .transpose()?;
        conn.prepare_cached(
            "SELECT pe.version FROM profiles p JOIN profile_editions pe
               ON pe.profile_id = p.profile_id AND pe.version = COALESCE(?2, p.published_version)
             WHERE p.profile_id = ?1 AND p.published_version > 0
               AND p.disabled_at_ms IS NULL AND pe.disabled_at_ms IS NULL",
        )?
        .query_row(params![self.profile_id.to_string(), pin], |row| row.get(0))
        .optional()?
        .ok_or_else(ApiError::not_found)
    }
}

pub(crate) fn routes() -> RouteGroups {
    invoke::routes().merge(state::routes())
}
