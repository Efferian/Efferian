//! Review and conditionally publish one complete profile.

use axum::{Json, extract::State, response::Response};
use efferian_protocol::{
    DisableProfileRequest, DisableProfileResponse, EditionId, Outcome, ProblemDetails, ProfilePlan,
    ProfilePlanRequest, ProfileState, Publication, PublishResponse,
};
use http::StatusCode;
use serde::Deserialize;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{
    Admin, ApiJson, ApiQuery, ApiResult, ApiSlug, AppState, EmptyBody, NoQuery, RouteGroups,
    SizedApiJson,
};
use crate::catalog;

pub(super) fn routes() -> RouteGroups {
    RouteGroups {
        application: OpenApiRouter::new()
            .routes(routes!(plan_profile))
            .routes(routes!(publish_profile))
            .routes(routes!(get_profile)),
        control: OpenApiRouter::new().routes(routes!(disable_profile)),
        ..RouteGroups::default()
    }
}

/// Preview the ordered composition and affected grants on one read-only snapshot.
/// No plan is stored and no revisions are reserved.
#[utoipa::path(
    post, path = "/v1/profiles/{slug}/plan", tag = "Profiles",
    params(("slug" = String, Path, pattern = "^[a-z0-9][a-z0-9_-]{0,63}$")),
    request_body = ProfilePlanRequest,
    responses(
        (status = 200, description = "Exact publication, predicted outcome, diff and target-specific grant impact", body = ProfilePlan),
        (status = 400, description = "invalid_input with a JSON pointer in extensions.path when applicable.", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "revision_conflict for a reserved name or a stale or unavailable dependency", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 413, description = "body_too_large for an oversized normalized publication or impact report", body = ProblemDetails, content_type = "application/problem+json")
    ),
    security(("api_bearer" = []))
)]
async fn plan_profile(
    State(state): State<AppState>,
    Admin(credential): Admin,
    ApiSlug(slug): ApiSlug,
    _: ApiQuery<NoQuery>,
    SizedApiJson(request, body_bytes): SizedApiJson<ProfilePlanRequest>,
) -> ApiResult<Response> {
    let plan = catalog::plan_profile(&state, &credential, slug, request, body_bytes).await?;
    Ok(super::catalog_json(StatusCode::OK, plan))
}

/// Publish a reviewed composition at its expected base. A validated retry of the
/// active composition returns its ID without writing another edition or event.
#[utoipa::path(
    post, path = "/v1/profiles/{slug}/publish", tag = "Profiles",
    params(("slug" = String, Path, pattern = "^[a-z0-9][a-z0-9_-]{0,63}$")),
    request_body = Publication,
    responses(
        (status = 200, description = "Unchanged active edition", body = PublishResponse),
        (status = 201, description = "New edition on first publication or replacement", body = PublishResponse),
        (status = 400, description = "invalid_input with a JSON pointer in extensions.path when applicable.", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "revision_conflict for a stale base, access revision or dependency", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 413, description = "body_too_large for an oversized normalized publication or impact report", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "storage_pressure or overloaded", body = ProblemDetails, content_type = "application/problem+json")
    ),
    security(("api_bearer" = []))
)]
async fn publish_profile(
    State(state): State<AppState>,
    Admin(credential): Admin,
    ApiSlug(slug): ApiSlug,
    _: ApiQuery<NoQuery>,
    SizedApiJson(request, body_bytes): SizedApiJson<Publication>,
) -> ApiResult<Response> {
    let (outcome, bytes) =
        catalog::publish_profile(&state, &credential, slug, request, body_bytes).await?;
    let status = match outcome {
        Outcome::Created | Outcome::Updated => StatusCode::CREATED,
        Outcome::Unchanged => StatusCode::OK,
    };
    Ok(super::catalog_json(status, bytes))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileQuery {
    edition_id: Option<EditionId>,
}

/// Read profile state and either the active edition or an exact retained edition.
#[utoipa::path(
    get, path = "/v1/profiles/{slug}", tag = "Profiles",
    params(
        ("slug" = String, Path, pattern = "^[a-z0-9][a-z0-9_-]{0,63}$"),
        ("edition_id" = Option<EditionId>, Query, nullable = false)
    ),
    responses(
        (status = 200, description = "Profile state and requested edition, or null when disabled and no ID was requested", body = ProfileState),
        (status = 400, description = "invalid_input with a JSON pointer in extensions.path when applicable.", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "The profile does not exist or the requested edition is not retained under it", body = ProblemDetails, content_type = "application/problem+json")
    ),
    security(("api_bearer" = []))
)]
async fn get_profile(
    State(state): State<AppState>,
    Admin(credential): Admin,
    ApiSlug(slug): ApiSlug,
    ApiQuery(query): ApiQuery<ProfileQuery>,
    _: EmptyBody,
) -> ApiResult<Response> {
    let profile = catalog::get_profile(&state, &credential, slug, query.edition_id).await?;
    Ok(super::catalog_json(StatusCode::OK, profile))
}

/// Disable exactly the named active edition while retaining its audit history.
#[utoipa::path(
    post, path = "/v1/profiles/{slug}/disable", tag = "Profiles",
    params(("slug" = String, Path, pattern = "^[a-z0-9][a-z0-9_-]{0,63}$")),
    request_body = DisableProfileRequest,
    responses(
        (status = 200, description = "Disabled profile and new access revision", body = DisableProfileResponse),
        (status = 400, description = "invalid_input with a JSON pointer in extensions.path when applicable.", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Profile not found", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "revision_conflict for stale expectations or an already disabled profile", body = ProblemDetails, content_type = "application/problem+json")
    ),
    security(("api_bearer" = []))
)]
async fn disable_profile(
    State(state): State<AppState>,
    Admin(credential): Admin,
    ApiSlug(slug): ApiSlug,
    _: ApiQuery<NoQuery>,
    ApiJson(request): ApiJson<DisableProfileRequest>,
) -> ApiResult<Json<DisableProfileResponse>> {
    catalog::disable_profile(&state, &credential, slug, request)
        .await
        .map(Json)
}
