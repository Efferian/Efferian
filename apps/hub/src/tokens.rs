use std::collections::BTreeSet;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use efferian_authz::{
    AuthContext, AuthzError, OrchestratorLimits, TokenMintRequest, authorize_admin,
    authorize_token_metadata_read, authorize_token_mint, authorize_token_revoke,
};
use efferian_protocol::{
    ActorId, Capability, Limit, PrincipalId, PrincipalKind, PrincipalPrefix, ProblemDetails,
    SecretString, TokenId, error_codes,
};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::http::{
    ApiCaller, ApiError, ApiJson, ApiPath, ApiQuery, ApiResult, AppState, EmptyBody, OperatorScope,
    Page, PageScope, RouteGroups, SubjectOperatorCaller, TokenMintCaller, checked_page_limit,
    point_missing, require_unrestricted_operator,
};
use crate::operations::{active_token_count, normalize_token_label};
use crate::storage::{
    PriorityKind, WriteTxError, id, optional_scalar, read_principal, scalar_text,
};
use crate::vault::{
    IssuedCredential,
    auth::{read_token_limits, refresh_api},
};

pub(crate) fn routes() -> RouteGroups {
    RouteGroups {
        application: OpenApiRouter::new().routes(routes!(list_tokens, mint_token)),
        control: OpenApiRouter::new().routes(routes!(revoke_token)),
        ..RouteGroups::default()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubjectPageQuery {
    limit: Option<u16>,
    cursor: Option<String>,
    principal_id: Option<PrincipalId>,
}

#[derive(Serialize, ToSchema)]
struct TokenMetadata {
    token_id: TokenId,
    principal_id: PrincipalId,
    label: String,
    max_capability: Option<Capability>,
    /// Null leaves the token unfiltered. An empty list excludes all targets.
    #[serde(with = "efferian_protocol::token_limits")]
    #[schema(max_items = 256)]
    limits: Option<Vec<Limit>>,
    withhold_sensitive: bool,
    created_at_ms: i64,
    expires_at_ms: Option<i64>,
    revoked_at_ms: Option<i64>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct MintToken {
    principal_id: PrincipalId,
    label: String,
    max_capability: Option<Capability>,
    /// Omit or set to null for no target filter. An empty list excludes all targets.
    /// Nonempty limits are currently rejected with 400 invalid_input.
    #[serde(default, with = "efferian_protocol::token_limits")]
    #[schema(max_items = 256)]
    limits: Option<Vec<Limit>>,
    #[serde(default)]
    withhold_sensitive: bool,
    expires_at_ms: Option<i64>,
}

#[derive(Serialize, ToSchema)]
struct MintedToken {
    token_id: TokenId,
    #[schema(value_type = String, format = Password)]
    token: SecretString,
}

#[utoipa::path(
    get, path = "/v1/tokens", tag = "Tokens",
    security(("api_bearer" = [])),
    params(
        ("limit" = Option<u16>, Query, minimum = 1, maximum = 200, description = "Page size from 1 to 200 (default 50)"),
        ("cursor" = Option<String>, Query, description = "Opaque continuation for the same token filter"),
        ("principal_id" = Option<PrincipalId>, Query, description = "Filter by token subject"),
    ),
    responses(
        (status = 200, description = "Visible tokens page", body = Page<TokenMetadata>),
        (status = 404, description = "Filtered principal does not exist", body = ProblemDetails, content_type = "application/problem+json"),
    ),
)]
async fn list_tokens(
    State(app): State<AppState>,
    ApiCaller(caller): ApiCaller,
    ApiQuery(query): ApiQuery<SubjectPageQuery>,
) -> ApiResult<Json<Page<TokenMetadata>>> {
    let limit = checked_page_limit(query.limit)?;
    let scope = PageScope::tokens(&app.storage, query.principal_id);
    let clock = app.clock;
    let results = app
        .storage
        .read_snapshot::<_, ApiError>(move |conn| {
            let ctx = refresh_api(conn, &caller.credential, clock.wall_now_ms())?;
            let page = scope.validate(&ctx, query.cursor.as_deref())?;
            let items = read_tokens(conn, &ctx, query.principal_id, page.after_id(), limit)?;
            page.finish(items, limit, |row| row.token_id)
        })
        .await?;
    Ok(Json(results))
}

#[utoipa::path(
    post, path = "/v1/tokens", tag = "Tokens",
    security(("api_bearer" = [])),
    request_body = MintToken,
    responses(
        (status = 201, description = "API token issued", body = MintedToken),
        (status = 404, description = "Target principal does not exist", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Active token quota exceeded", body = ProblemDetails, content_type = "application/problem+json"),
    ),
)]
async fn mint_token(
    State(app): State<AppState>,
    TokenMintCaller(credential): TokenMintCaller,
    ApiJson(body): ApiJson<MintToken>,
) -> ApiResult<(StatusCode, Json<MintedToken>)> {
    let MintToken {
        principal_id,
        label,
        max_capability,
        limits,
        withhold_sensitive,
        expires_at_ms,
    } = body;
    let label = normalize_token_label(&label)
        .ok_or_else(ApiError::bad_input)?
        .to_owned();
    let limits_json = match limits.as_deref() {
        None => None,
        Some([]) => Some("[]"),
        Some(_) => return Err(ApiError::bad_input()),
    };

    // The principal prefix identifies the token family without a preflight lookup.
    let token_id = match principal_id.prefix() {
        PrincipalPrefix::Sp => TokenId::new_service(),
        PrincipalPrefix::Usr | PrincipalPrefix::Agt => TokenId::new_user_or_agent(),
    };
    let IssuedCredential {
        key_id,
        verifier,
        secret,
    } = app.vault.issue_token(token_id)?;
    let max_capability_text = max_capability.map(scalar_text).transpose()?;
    let payload_bytes = label.len() + limits_json.map_or(0, str::len) + verifier.len();
    let max_active_tokens = app.config.max_active_tokens_per_principal;
    let policy = OrchestratorLimits {
        agent_token_ttl_ms: app.config.orchestrator_agent_token_ttl_ms,
        enrollment_ttl_ms: app.config.orchestrator_enrollment_ttl_ms,
    };
    let request = TokenMintRequest {
        max_capability,
        limits,
        withhold_sensitive,
        expires_at_ms,
    };

    app.storage
        .execute_work::<_, ApiError, _>(payload_bytes, move |tx| {
            let conn = tx.conn();
            let now = tx.now_ms();
            let ctx = refresh_api(conn, &credential, now)?;
            require_unrestricted_operator(&ctx, OperatorScope::TokenMint)
                .map_err(WriteTxError::Domain)?;
            let target = read_principal(conn, principal_id)?
                .ok_or_else(|| WriteTxError::Domain(point_missing(&ctx, true)))?;
            authorize_token_mint(&ctx, &target, &request, &policy)?;
            if target.disabled_at_ms.is_some() {
                return Err(AuthzError::PrincipalDisabled.into());
            }
            if active_token_count(conn, principal_id, now)? >= max_active_tokens {
                return Err(WriteTxError::Domain(ApiError::conflict(
                    error_codes::QUOTA_EXCEEDED,
                )));
            }
            if !token_id.matches_kind(target.kind) {
                return Err(WriteTxError::InvalidDatabase(
                    "token family does not match principal kind",
                ));
            }
            tx.check_hard_storage_pressure()?;
            tx.conn()
                .prepare_cached(
                    "INSERT INTO auth_tokens (token_id, principal_id, created_by, label, key_id,
                verifier_hmac, max_capability, limits_json,
                withhold_sensitive, expires_at_ms, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                )?
                .execute(params![
                    token_id.to_string(),
                    principal_id.to_string(),
                    ctx.caller.principal_id.to_string(),
                    label,
                    key_id,
                    verifier.as_str(),
                    max_capability_text,
                    limits_json,
                    request.withhold_sensitive,
                    request.expires_at_ms,
                    now,
                ])?;
            Ok(())
        })
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(MintedToken {
            token_id,
            token: secret,
        }),
    ))
}

#[utoipa::path(
    post, path = "/v1/tokens/{id}/revoke", tag = "Tokens",
    security(("api_bearer" = [])),
    params(("id" = TokenId, Path, description = "Token ID")),
    responses(
        (status = 204, description = "Token revoked"),
        (status = 404, description = "Token does not exist", body = ProblemDetails, content_type = "application/problem+json"),
    ),
)]
async fn revoke_token(
    State(app): State<AppState>,
    SubjectOperatorCaller(credential): SubjectOperatorCaller,
    ApiPath(token_id): ApiPath<TokenId>,
    _: EmptyBody,
) -> ApiResult<StatusCode> {
    app.storage
        .execute_priority::<_, ApiError, _>(PriorityKind::RevokeToken, move |tx| {
            let conn = tx.conn();
            let ctx = refresh_api(conn, &credential, tx.now_ms())?;
            require_unrestricted_operator(&ctx, OperatorScope::SubjectOperator)
                .map_err(WriteTxError::Domain)?;
            let principal_id = conn
                .prepare_cached(
                    "SELECT t.principal_id FROM auth_tokens t
                     JOIN hub_meta h ON h.id = 1
                     WHERE t.token_id = ?1 AND t.principal_id IS NOT h.gc_purging_principal_id",
                )?
                .query_row([token_id.to_string()], |row| id(row, 0))
                .optional()?
                .ok_or_else(|| WriteTxError::Domain(point_missing(&ctx, true)))?;
            let target = read_principal(conn, principal_id)?
                .ok_or_else(|| WriteTxError::Domain(point_missing(&ctx, true)))?;
            authorize_token_revoke(&ctx, &target)?;
            tx.revoke_token(ActorId::Principal(ctx.caller.principal_id), token_id)?;
            Ok(())
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// Select visible tokens before taking the page window. The principal-specific
// query also serves as the fast path for an explicitly filtered list.
macro_rules! select_tokens {
    ($filter:literal) => {
        concat!(
            "SELECT r.token_id, r.principal_id, r.label, r.max_capability, r.limits_json, ",
            "r.withhold_sensitive, r.created_at_ms, r.expires_at_ms, r.revoked_at_ms ",
            "FROM auth_tokens r WHERE ",
            $filter,
            " AND r.token_id COLLATE BINARY > ?1 ORDER BY r.token_id COLLATE BINARY ASC LIMIT ?2"
        )
    };
}

fn read_tokens(
    conn: &Connection,
    ctx: &AuthContext,
    principal_id: Option<PrincipalId>,
    cursor: &str,
    limit: usize,
) -> ApiResult<Vec<TokenMetadata>> {
    let mut checked = BTreeSet::new();
    let caller = ctx.caller.principal_id;
    let (sql, subject) = if let Some(subject) = principal_id {
        let target = read_principal(conn, subject)?.ok_or_else(|| point_missing(ctx, false))?;
        authorize_token_metadata_read(ctx, &target)?;
        checked.insert(subject);
        (select_tokens!("r.principal_id = ?3"), Some(subject))
    } else if authorize_admin(ctx).is_ok() {
        (
            select_tokens!(
                "r.principal_id IS NOT (SELECT gc_purging_principal_id FROM hub_meta WHERE id = 1)"
            ),
            None,
        )
    } else if ctx.caller.kind == PrincipalKind::Member {
        (
            select_tokens!(
                "r.principal_id IN (SELECT p.principal_id FROM principals p JOIN hub_meta h ON h.id = 1
                 WHERE p.principal_id IS NOT h.gc_purging_principal_id
                   AND (p.principal_id = ?3 OR (p.kind = 'agent' AND p.owner_principal_id = ?3)))"
            ),
            Some(caller),
        )
    } else if ctx.caller.is_orchestrator {
        (
            select_tokens!(
                "r.principal_id IN (SELECT p.principal_id FROM principals p JOIN hub_meta h ON h.id = 1
                 WHERE p.principal_id IS NOT h.gc_purging_principal_id AND p.kind = 'agent'
                   AND p.owner_principal_id IS NULL AND p.managed_by_principal_id = ?3)"
            ),
            Some(caller),
        )
    } else {
        return Ok(Vec::new());
    };

    let mut stmt = conn.prepare_cached(sql)?;
    let mut rows = match subject {
        Some(subject) => stmt.query(params![cursor, limit + 1, subject.to_string()])?,
        None => stmt.query(params![cursor, limit + 1])?,
    };
    let mut items = Vec::new();
    while let Some(row) = rows.next()? {
        let item = token_row(row)?;
        if checked.insert(item.principal_id) {
            let target = read_principal(conn, item.principal_id)?.ok_or_else(ApiError::internal)?;
            authorize_token_metadata_read(ctx, &target)?;
        }
        items.push(item);
    }
    Ok(items)
}

fn token_row(row: &Row<'_>) -> rusqlite::Result<TokenMetadata> {
    Ok(TokenMetadata {
        token_id: id(row, 0)?,
        principal_id: id(row, 1)?,
        label: row.get(2)?,
        max_capability: optional_scalar(row, 3)?,
        limits: read_token_limits(row, 4)?,
        withhold_sensitive: row.get(5)?,
        created_at_ms: row.get(6)?,
        expires_at_ms: row.get(7)?,
        revoked_at_ms: row.get(8)?,
    })
}

#[cfg(test)]
mod tests;
