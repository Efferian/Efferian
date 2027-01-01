//! Register a Streamable HTTP destination and explicitly refresh its catalog.

use axum::{Json, extract::State, response::Response};
use efferian_protocol::{
    ProblemDetails, UpstreamDetail, UpstreamDiscoverRequest, UpstreamPutRequest,
    UpstreamPutResponse,
};
use http::StatusCode;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{
    Admin, ApiJson, ApiQuery, ApiResult, ApiSlug, AppState, EmptyBody, NoQuery, RouteGroups,
    outcome_status,
};
use crate::catalog;

pub(super) fn routes() -> RouteGroups {
    RouteGroups {
        application: OpenApiRouter::new()
            .routes(routes!(get_upstream, put_upstream))
            .routes(routes!(discover_upstream)),
        ..RouteGroups::default()
    }
}

/// Register an immutable destination or change its context approval.
/// Use a new slug for a different URL, header set or transport.
#[utoipa::path(
    put, path = "/v1/upstreams/{slug}", tag = "Upstreams",
    params(("slug" = String, Path, pattern = "^[a-z0-9][a-z0-9_-]{0,63}$")),
    request_body = UpstreamPutRequest,
    responses(
        (status = 200, description = "Updated or unchanged registration", body = UpstreamPutResponse),
        (status = 201, description = "New registration", body = UpstreamPutResponse),
        (status = 400, description = "invalid_input with a JSON pointer in extensions.path when applicable.", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "revision_conflict for a different destination, unavailable upstream or stale expectation", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "storage_pressure or overloaded", body = ProblemDetails, content_type = "application/problem+json")
    ),
    security(("api_bearer" = []))
)]
async fn put_upstream(
    State(state): State<AppState>,
    Admin(credential): Admin,
    ApiSlug(slug): ApiSlug,
    _: ApiQuery<NoQuery>,
    ApiJson(request): ApiJson<UpstreamPutRequest>,
) -> ApiResult<(StatusCode, Json<UpstreamPutResponse>)> {
    let result = catalog::put_upstream(&state, &credential, slug, request).await?;
    Ok((outcome_status(result.outcome), Json(result)))
}

/// Read registration metadata and the last successful catalog without network access.
#[utoipa::path(
    get, path = "/v1/upstreams/{slug}", tag = "Upstreams",
    params(("slug" = String, Path, pattern = "^[a-z0-9][a-z0-9_-]{0,63}$")),
    responses(
        (status = 200, description = "Upstream metadata and stored tool contracts", body = UpstreamDetail),
        (status = 400, description = "invalid_input with a JSON pointer in extensions.path when applicable.", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Upstream not found", body = ProblemDetails, content_type = "application/problem+json")
    ),
    security(("api_bearer" = []))
)]
async fn get_upstream(
    State(state): State<AppState>,
    Admin(credential): Admin,
    ApiSlug(slug): ApiSlug,
    _: ApiQuery<NoQuery>,
    _: EmptyBody,
) -> ApiResult<Response> {
    let bytes = catalog::get_upstream(&state, &credential, slug).await?;
    Ok(super::catalog_json(StatusCode::OK, bytes))
}

/// Fetch the complete tool list and replace the cache only on success.
/// Authenticated discovery requires a shared HTTP account pinned to this upstream.
#[utoipa::path(
    post, path = "/v1/upstreams/{slug}/discover", tag = "Upstreams",
    params(("slug" = String, Path, pattern = "^[a-z0-9][a-z0-9_-]{0,63}$")),
    request_body = UpstreamDiscoverRequest,
    responses(
        (status = 200, description = "Newly discovered catalog", body = UpstreamDetail),
        (status = 400, description = "invalid_input with a JSON pointer in extensions.path when applicable.", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "revision_conflict for a stale destination, credential or concurrent discovery", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 502, description = "upstream_auth_failed, upstream_invalid_response or upstream_unavailable", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "storage_pressure or overloaded", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 504, description = "upstream_timeout", body = ProblemDetails, content_type = "application/problem+json")
    ),
    security(("api_bearer" = []))
)]
async fn discover_upstream(
    State(state): State<AppState>,
    Admin(credential): Admin,
    ApiSlug(slug): ApiSlug,
    _: ApiQuery<NoQuery>,
    ApiJson(request): ApiJson<UpstreamDiscoverRequest>,
) -> ApiResult<Response> {
    let bytes = catalog::discover_upstream(&state, &credential, slug, request).await?;
    Ok(super::catalog_json(StatusCode::OK, bytes))
}
