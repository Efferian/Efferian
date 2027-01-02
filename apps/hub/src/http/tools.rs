//! Administrative routes for staging tools and testing managed revisions.

use axum::{
    Json,
    extract::{FromRequestParts, State},
    response::Response,
};
use efferian_protocol::{
    AccountPutRequest, AccountPutResponse, ExecutionDetail, ExecutionId, MAX_WAIT_MS,
    ProblemDetails, SharedAccount, ToolPlan, ToolPlanRequest, ToolPutRequest, ToolPutResponse,
    ToolTestRequest, ValidationError,
};
use http::{StatusCode, request::Parts};
use serde::Deserialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{
    Admin, ApiError, ApiPath, ApiQuery, ApiResult, ApiSlug, AppState, CandidateRawJson, EmptyBody,
    NoQuery, RouteGroups, SizedApiJson, TestRawJson, outcome_status,
};
use crate::{
    catalog,
    execution::{admission, detail},
};

pub(super) fn routes() -> RouteGroups {
    RouteGroups {
        application: OpenApiRouter::new()
            .routes(routes!(get_account, put_account))
            .routes(routes!(plan_tool))
            .routes(routes!(put_tool))
            .routes(routes!(test_tool))
            .routes(routes!(get_execution)),
        ..RouteGroups::default()
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum SharedVisibility {
    Shared,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountQuery {
    #[serde(rename = "visibility")]
    _visibility: SharedVisibility,
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct ExecutionQuery {
    wait_ms: u32,
    sensitive: bool,
}

struct ValidatedExecutionQuery(ExecutionQuery);

impl<S: Send + Sync> FromRequestParts<S> for ValidatedExecutionQuery {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> ApiResult<Self> {
        let ApiQuery(query) = ApiQuery::<ExecutionQuery>::from_request_parts(parts, state).await?;
        if query.wait_ms > MAX_WAIT_MS {
            return Err(ApiError::bad_input()
                .with_extension("path", "/wait_ms".into())
                .with_validation_error(ValidationError::InvalidField("wait_ms")));
        }
        Ok(Self(query))
    }
}

/// Read shared account metadata without opening the secret.
#[utoipa::path(
    get, path = "/v1/accounts/{slug}", tag = "Accounts",
    params(("slug" = String, Path, pattern = "^[a-z0-9][a-z0-9_-]{0,63}$"), ("visibility" = inline(SharedVisibility), Query)),
    responses(
        (status = 200, description = "Shared account metadata", body = SharedAccount),
        (status = 400, description = "invalid_input with a JSON pointer in extensions.path when applicable", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Shared account not found", body = ProblemDetails, content_type = "application/problem+json")
    ),
    security(("api_bearer" = []))
)]
async fn get_account(
    State(state): State<AppState>,
    Admin(credential): Admin,
    ApiSlug(slug): ApiSlug,
    _: ApiQuery<AccountQuery>,
    _: EmptyBody,
) -> ApiResult<Json<SharedAccount>> {
    catalog::get_account(&state, &credential, slug)
        .await
        .map(Json)
}

/// Create a shared account or rotate its secret at a known version.
/// The account target is immutable. An upstream requires HTTP authentication.
#[utoipa::path(
    put, path = "/v1/accounts/{slug}", tag = "Accounts",
    params(("slug" = String, Path, pattern = "^[a-z0-9][a-z0-9_-]{0,63}$"), ("visibility" = inline(SharedVisibility), Query)),
    request_body = AccountPutRequest,
    responses(
        (status = 200, description = "Updated or unchanged account", body = AccountPutResponse),
        (status = 201, description = "Created account", body = AccountPutResponse),
        (status = 400, description = "invalid_input with a JSON pointer in extensions.path when applicable", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "revision_conflict for account identity, target, kind or secret version mismatch", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "storage_pressure when storage budget is insufficient", body = ProblemDetails, content_type = "application/problem+json")
    ),
    security(("api_bearer" = []))
)]
async fn put_account(
    State(state): State<AppState>,
    Admin(credential): Admin,
    ApiSlug(slug): ApiSlug,
    _: ApiQuery<AccountQuery>,
    SizedApiJson(request, body_bytes): SizedApiJson<AccountPutRequest>,
) -> ApiResult<(StatusCode, Json<AccountPutResponse>)> {
    let result = catalog::put_account(&state, &credential, slug, request, body_bytes).await?;
    Ok((outcome_status(result.outcome), Json(result)))
}

/// Check a managed example or a cached upstream contract without writes or execution.
#[utoipa::path(
    post, path = "/v1/tools/{slug}/plan", tag = "Tools",
    params(("slug" = String, Path, pattern = "^[a-z0-9][a-z0-9_-]{0,63}$")),
    request_body = ToolPlanRequest,
    responses(
        (status = 200, description = "Predicted change with the current base and fixed dependencies", body = ToolPlan),
        (status = 400, description = "invalid_input or invalid_arguments with a JSON pointer in extensions.path when applicable", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "revision_conflict for an unavailable target, stale account or upstream contract, or incompatible tool", body = ProblemDetails, content_type = "application/problem+json")
    ),
    security(("api_bearer" = []))
)]
async fn plan_tool(
    State(state): State<AppState>,
    Admin(credential): Admin,
    ApiSlug(slug): ApiSlug,
    _: ApiQuery<NoQuery>,
    raw: CandidateRawJson,
) -> ApiResult<Json<ToolPlan>> {
    catalog::plan_tool(&state, &credential, slug, raw)
        .await
        .map(Json)
}

/// Stage the planned version without publishing or running it.
#[utoipa::path(
    put, path = "/v1/tools/{slug}", tag = "Tools",
    params(("slug" = String, Path, pattern = "^[a-z0-9][a-z0-9_-]{0,63}$")),
    request_body = ToolPutRequest,
    responses(
        (status = 200, description = "Updated or unchanged revision", body = ToolPutResponse),
        (status = 201, description = "First revision", body = ToolPutResponse),
        (status = 400, description = "invalid_input or invalid_arguments with a JSON pointer in extensions.path when applicable", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "revision_conflict for an unavailable target, stale version, account or upstream contract, or incompatible tool", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "storage_pressure or overloaded while resolving the target set", body = ProblemDetails, content_type = "application/problem+json")
    ),
    security(("api_bearer" = []))
)]
async fn put_tool(
    State(state): State<AppState>,
    Admin(credential): Admin,
    ApiSlug(slug): ApiSlug,
    _: ApiQuery<NoQuery>,
    raw: CandidateRawJson,
) -> ApiResult<(StatusCode, Json<ToolPutResponse>)> {
    let result = catalog::put_tool(&state, &credential, slug, raw).await?;
    Ok((outcome_status(result.outcome), Json(result)))
}

/// Run one fixed managed revision on one Node. This can cause external effects.
#[utoipa::path(
    post, path = "/v1/tools/{slug}/test", tag = "Tools",
    params(("slug" = String, Path, pattern = "^[a-z0-9][a-z0-9_-]{0,63}$")),
    request_body = ToolTestRequest,
    responses(
        (status = 200, description = "Terminal test, including failures and any available output", body = ExecutionDetail),
        (status = 202, description = "Active test with its execution ID", body = ExecutionDetail),
        (status = 400, description = "invalid_input, invalid_arguments or request_id_expired with extensions.path when applicable", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Tool or revision not found", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "revision_conflict or request_id_conflict", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 429, description = "node_busy when Node execution capacity is exhausted", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "node_offline, storage_pressure or admission_closed. During local shutdown, admission_closed rejects new tests without dispatch. Authorized replays remain available", body = ProblemDetails, content_type = "application/problem+json")
    ),
    security(("api_bearer" = []))
)]
async fn test_tool(
    State(state): State<AppState>,
    Admin(credential): Admin,
    ApiSlug(slug): ApiSlug,
    _: ApiQuery<NoQuery>,
    raw: TestRawJson,
) -> ApiResult<Response> {
    let (outcome, wait_ms) = admission::admit(&state, &credential, slug, raw).await?;
    let result = detail::after_admission(&state, &credential, outcome, wait_ms).await?;
    let status = if result.state().is_terminal() {
        StatusCode::OK
    } else {
        StatusCode::ACCEPTED
    };
    Ok(result.into_json_response(status))
}

/// Read an administrative test. Output is withheld unless explicitly requested.
#[utoipa::path(
    get, path = "/v1/executions/{id}", tag = "Executions",
    params(("id" = ExecutionId, Path), ("wait_ms" = Option<u32>, Query, minimum = 0, maximum = 25_000), ("sensitive" = Option<bool>, Query)),
    responses(
        (status = 200, description = "Current state of this test", body = ExecutionDetail),
        (status = 400, description = "invalid_input with a JSON pointer in extensions.path when applicable", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Test execution not found", body = ProblemDetails, content_type = "application/problem+json")
    ),
    security(("api_bearer" = []))
)]
async fn get_execution(
    State(state): State<AppState>,
    Admin(credential): Admin,
    ApiPath(id): ApiPath<ExecutionId>,
    ValidatedExecutionQuery(query): ValidatedExecutionQuery,
    _: EmptyBody,
) -> ApiResult<Response> {
    detail::get(&state, &credential, id, query.wait_ms, query.sensitive)
        .await
        .map(|detail| detail.into_json_response(StatusCode::OK))
}
