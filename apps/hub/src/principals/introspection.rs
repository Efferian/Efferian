use axum::{Json, extract::State};
use efferian_authz::{AuthContext, PrincipalAccess, authorize_admin, authorize_principal_manage};
use efferian_protocol::{Capability, Limit, PrincipalId, PrincipalKind, TokenId, UpstreamId};
use rusqlite::Connection;
use serde::Serialize;
use utoipa::ToSchema;
use utoipa_axum::{router::UtoipaMethodRouter, routes};

use crate::http::{ApiCaller, ApiError, ApiResult, AppState};
use crate::vault::auth::refresh_api_with_label;

use super::data::{Principal, owned_agent_principals, principal_by_id};

pub(super) fn me_route() -> UtoipaMethodRouter<AppState> {
    routes!(me)
}

#[derive(Serialize, ToSchema)]
struct OwnIdentity {
    principal: Principal,
    token_scope: CurrentTokenScope,
    owned_agents: Vec<OwnedAgent>,
    caller_bound_upstreams: Vec<CallerBoundUpstream>,
}

#[derive(Serialize, ToSchema)]
struct CurrentTokenScope {
    token_id: TokenId,
    label: String,
    max_capability: Option<Capability>,
    /// Null leaves the token unfiltered. An empty list excludes all targets.
    #[serde(with = "efferian_protocol::token_limits")]
    #[schema(max_items = 256)]
    limits: Option<Vec<Limit>>,
    withhold_sensitive: bool,
    expires_at_ms: Option<i64>,
}

#[derive(Serialize, ToSchema)]
struct OwnedAgent {
    principal_id: PrincipalId,
    name: String,
    disabled_at_ms: Option<i64>,
}

#[derive(Serialize, ToSchema)]
struct CallerBoundUpstream {
    upstream_id: UpstreamId,
    slug: String,
}

#[utoipa::path(
    get,
    path = "/v1/me",
    tag = "Principals",
    responses((status = 200, description = "Current caller identity and effective discovery scope", body = OwnIdentity)),
    security(("api_bearer" = []))
)]
async fn me(
    State(state): State<AppState>,
    ApiCaller(caller): ApiCaller,
) -> ApiResult<Json<OwnIdentity>> {
    let clock = state.clock;
    let identity = state
        .storage
        .read_snapshot(move |conn| -> ApiResult<_> {
            let (ctx, label) =
                refresh_api_with_label(conn, &caller.credential, clock.wall_now_ms())?;
            identity(conn, ctx, label)
        })
        .await?;
    Ok(Json(identity))
}

fn identity(conn: &Connection, ctx: AuthContext, label: String) -> ApiResult<OwnIdentity> {
    let principal =
        principal_by_id(conn, ctx.caller.principal_id)?.ok_or_else(ApiError::internal)?;
    let owned_agents = owned_agents(conn, &ctx)?;
    Ok(OwnIdentity {
        principal,
        token_scope: CurrentTokenScope {
            token_id: ctx.token.token_id,
            label,
            max_capability: ctx.token.max_capability,
            limits: ctx.token.limits,
            withhold_sensitive: ctx.token.withhold_sensitive,
            expires_at_ms: ctx.token.expires_at_ms,
        },
        owned_agents,
        caller_bound_upstreams: Vec::new(),
    })
}

fn owned_agents(conn: &Connection, ctx: &AuthContext) -> ApiResult<Vec<OwnedAgent>> {
    if authorize_admin(ctx).is_err() && ctx.caller.kind != PrincipalKind::Member {
        return Ok(Vec::new());
    }
    let agents = owned_agent_principals(conn, ctx.caller.principal_id)?;
    let mut visible = Vec::with_capacity(agents.len());
    for agent in agents {
        if authorize_principal_manage(ctx, &agent.view(), PrincipalAccess::Read).is_ok() {
            visible.push(OwnedAgent {
                principal_id: agent.principal_id,
                name: agent.name,
                disabled_at_ms: agent.disabled_at_ms,
            });
        }
    }
    Ok(visible)
}
