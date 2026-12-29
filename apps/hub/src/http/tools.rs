//! Administrative routes for one managed revision and one explicit test.

use axum::{
    Json,
    extract::{FromRequestParts, State},
    response::Response,
};
use efferian_protocol::{
    AccountPutRequest, AccountPutResponse, ExecutionDetail, ExecutionId, ProblemDetails,
    SharedAccount, TokenId, ToolPlan, ToolPlanRequest, ToolPutRequest, ToolPutResponse,
    ToolTestRequest,
};
use http::{StatusCode, request::Parts};
use serde::Deserialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{
    ApiCaller, ApiError, ApiJson, ApiPath, ApiQuery, ApiResult, AppState, EmptyBody, RouteGroups,
    outcome_status,
};
use crate::{
    catalog,
    execution::{admission, detail},
    vault::auth::VerifiedCredential,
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

// The storage types also describe upstream references. The only public
// definitions are managed candidates, which require a schema and description.
pub(super) fn document_managed_schemas(doc: &mut utoipa::openapi::OpenApi) {
    use utoipa::openapi::{
        RefOr,
        schema::{ObjectBuilder, Schema, SchemaType, Type},
    };

    let Some(components) = &mut doc.components else {
        return;
    };
    let schemas = &mut components.schemas;
    if let Some(RefOr::T(Schema::OneOf(spec))) = schemas.get_mut("ToolSpec") {
        spec.items.retain(|variant| {
            let RefOr::T(Schema::Object(object)) = variant else { return false };
            let Some(RefOr::T(Schema::Object(tag))) = object.properties.get("kind") else { return false };
            matches!(tag.enum_values.as_deref(), Some([value]) if matches!(value.as_str(), Some("command" | "script" | "http" | "ssh")))
        });
        schemas.remove("UpstreamAccountMode");
    }
    if let Some(RefOr::T(Schema::Object(def))) = schemas.get_mut("ToolDefinition") {
        def.required
            .extend(["description".into(), "input_schema".into()]);
        def.properties.insert(
            "description".into(),
            ObjectBuilder::new()
                .schema_type(Type::String)
                .min_length(Some(1))
                .into(),
        );
        def.properties.insert(
            "input_schema".into(),
            ObjectBuilder::new()
                .description(Some(
                    "Draft 2020-12 object schema with local references only.",
                ))
                .property(
                    "type",
                    ObjectBuilder::new()
                        .schema_type(Type::String)
                        .enum_values(Some(["object"])),
                )
                .required("type")
                .additional_properties(Some(ObjectBuilder::new().schema_type(SchemaType::AnyValue)))
                .into(),
        );
    }
    if let Some(RefOr::T(Schema::Object(detail))) = schemas.get_mut("ExecutionDetail") {
        detail.properties.insert(
            "invoke_kind".into(),
            ObjectBuilder::new()
                .schema_type(Type::String)
                .enum_values(Some(["tool_test"]))
                .into(),
        );
        detail.properties.insert(
            "preview_truncated".into(),
            ObjectBuilder::new()
                .schema_type(Type::Boolean)
                .enum_values(Some([false]))
                .into(),
        );
    }
    schemas.remove("InvokeKind");
    if let Some(RefOr::T(Schema::OneOf(secret))) = schemas.get_mut("AccountSecretPayload") {
        for variant in &mut secret.items {
            let RefOr::T(Schema::Object(object)) = variant else {
                continue;
            };
            let is_kv = matches!(
                object.properties.get("kind"),
                Some(RefOr::T(Schema::Object(tag)))
                    if matches!(tag.enum_values.as_deref(), Some([value]) if value.as_str() == Some("secret_kv"))
            );
            if is_kv
                && let Some(RefOr::T(Schema::Object(entries))) =
                    object.properties.get_mut("entries")
            {
                entries.min_properties = Some(1);
                entries.max_properties = Some(efferian_protocol::MAX_SECRET_KV_ENTRIES);
            }
        }
    }
    // Enforce uniqueItems on node ID arrays and exact int64 maximum on version fields.
    let set_unique_items = |schema: &mut RefOr<Schema>| {
        if let RefOr::T(Schema::Array(array)) = schema {
            array.unique_items = true;
        }
    };
    if let Some(RefOr::T(Schema::OneOf(selector))) = schemas.get_mut("TargetSelector") {
        for variant in &mut selector.items {
            if let RefOr::T(Schema::Object(object)) = variant
                && let Some(node_ids) = object.properties.get_mut("node_ids")
            {
                set_unique_items(node_ids);
            }
        }
    }
    for (name, field) in [
        ("ToolCandidate", "pinned_node_ids"),
        ("ToolPins", "node_ids"),
    ] {
        if let Some(RefOr::T(Schema::Object(object))) = schemas.get_mut(name)
            && let Some(prop) = object.properties.get_mut(field)
        {
            set_unique_items(prop);
        }
    }
    let set_max_i64 = |schema: &mut RefOr<Schema>| {
        if let RefOr::T(Schema::Object(prop)) = schema {
            prop.maximum = Some(utoipa::Number::Int(i64::MAX as isize));
        }
    };
    for (name, field) in [
        ("SharedAccount", "secret_version"),
        ("AccountPin", "secret_version"),
        ("ToolPlan", "proposed_version"),
        ("ToolPutResponse", "tool_version"),
        ("ToolTestRequest", "tool_version"),
        ("ExecutionDetail", "tool_version"),
        ("ExecutionDetail", "credential_version"),
    ] {
        if let Some(RefOr::T(Schema::Object(object))) = schemas.get_mut(name)
            && let Some(prop) = object.properties.get_mut(field)
        {
            set_max_i64(prop);
        }
    }
    for (name, field) in [
        ("AccountExpected", "secret_version"),
        ("ToolExpected", "last_version"),
    ] {
        if let Some(RefOr::T(Schema::OneOf(tagged))) = schemas.get_mut(name) {
            for variant in &mut tagged.items {
                if let RefOr::T(Schema::Object(object)) = variant
                    && let Some(prop) = object.properties.get_mut(field)
                {
                    set_max_i64(prop);
                }
            }
        }
    }
}

// Extract parts before ApiJson can poll an untrusted body. The resource
// snapshot and any writer command recheck this authorization independently.
struct Admin(VerifiedCredential<TokenId>);

impl<S: Send + Sync> FromRequestParts<S> for Admin {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> ApiResult<Self> {
        let ApiCaller(caller) = ApiCaller::from_request_parts(parts, state).await?;
        caller.admin_authz?;
        Ok(Self(caller.credential))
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoQuery {}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct ExecutionQuery {
    wait_ms: u32,
    sensitive: bool,
}

/// Read shared account metadata without opening the secret.
#[utoipa::path(
    get, path = "/v1/accounts/{slug}", tag = "Accounts",
    params(("slug" = String, Path, pattern = "^[a-z0-9][a-z0-9_-]{0,63}$"), ("visibility" = inline(SharedVisibility), Query)),
    responses(
        (status = 200, description = "Shared account metadata", body = SharedAccount),
        (status = 404, description = "Shared account not found", body = ProblemDetails, content_type = "application/problem+json")
    ),
    security(("api_bearer" = []))
)]
async fn get_account(
    State(state): State<AppState>,
    Admin(credential): Admin,
    ApiPath(slug): ApiPath<String>,
    _: ApiQuery<AccountQuery>,
    _: EmptyBody,
) -> ApiResult<Json<SharedAccount>> {
    catalog::get_account(&state, &credential, slug)
        .await
        .map(Json)
}

/// Create a shared account or rotate its secret at a known version.
#[utoipa::path(
    put, path = "/v1/accounts/{slug}", tag = "Accounts",
    params(("slug" = String, Path, pattern = "^[a-z0-9][a-z0-9_-]{0,63}$"), ("visibility" = inline(SharedVisibility), Query)),
    request_body = AccountPutRequest,
    responses(
        (status = 200, description = "Updated or unchanged account", body = AccountPutResponse),
        (status = 201, description = "Created account", body = AccountPutResponse),
        (status = 409, description = "Account identity, kind or secret version conflict", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "Insufficient storage budget", body = ProblemDetails, content_type = "application/problem+json")
    ),
    security(("api_bearer" = []))
)]
async fn put_account(
    State(state): State<AppState>,
    Admin(credential): Admin,
    ApiPath(slug): ApiPath<String>,
    _: ApiQuery<AccountQuery>,
    ApiJson(request): ApiJson<AccountPutRequest>,
) -> ApiResult<(StatusCode, Json<AccountPutResponse>)> {
    let result = catalog::put_account(&state, &credential, slug, request).await?;
    Ok((outcome_status(result.outcome), Json(result)))
}

/// Validate the example and resolve the target set without writes or execution.
#[utoipa::path(
    post, path = "/v1/tools/{slug}/plan", tag = "Tools",
    params(("slug" = String, Path, pattern = "^[a-z0-9][a-z0-9_-]{0,63}$")),
    request_body = ToolPlanRequest,
    responses(
        (status = 200, description = "Predicted change with the current base and fixed dependencies", body = ToolPlan),
        (status = 400, description = "invalid_input or invalid_arguments with a JSON pointer in extensions.path", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "revision_conflict for an unavailable target, stale account or incompatible tool", body = ProblemDetails, content_type = "application/problem+json")
    ),
    security(("api_bearer" = []))
)]
async fn plan_tool(
    State(state): State<AppState>,
    Admin(credential): Admin,
    ApiPath(slug): ApiPath<String>,
    _: ApiQuery<NoQuery>,
    ApiJson(request): ApiJson<ToolPlanRequest>,
) -> ApiResult<Json<ToolPlan>> {
    catalog::plan_tool(&state, &credential, slug, request)
        .await
        .map(Json)
}

/// Conditionally stage a managed revision without publishing or running it.
#[utoipa::path(
    put, path = "/v1/tools/{slug}", tag = "Tools",
    params(("slug" = String, Path, pattern = "^[a-z0-9][a-z0-9_-]{0,63}$")),
    request_body = ToolPutRequest,
    responses(
        (status = 200, description = "Updated or unchanged revision", body = ToolPutResponse),
        (status = 201, description = "First revision", body = ToolPutResponse),
        (status = 400, description = "invalid_input or invalid_arguments with a JSON pointer in extensions.path", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "revision_conflict for an unavailable target, stale account or incompatible tool", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "Insufficient storage budget or contention while resolving the target set", body = ProblemDetails, content_type = "application/problem+json")
    ),
    security(("api_bearer" = []))
)]
async fn put_tool(
    State(state): State<AppState>,
    Admin(credential): Admin,
    ApiPath(slug): ApiPath<String>,
    _: ApiQuery<NoQuery>,
    ApiJson(request): ApiJson<ToolPutRequest>,
) -> ApiResult<(StatusCode, Json<ToolPutResponse>)> {
    let result = catalog::put_tool(&state, &credential, slug, request).await?;
    Ok((outcome_status(result.outcome), Json(result)))
}

/// Run one fixed revision on one Node. This can cause external effects.
#[utoipa::path(
    post, path = "/v1/tools/{slug}/test", tag = "Tools",
    params(("slug" = String, Path, pattern = "^[a-z0-9][a-z0-9_-]{0,63}$")),
    request_body = ToolTestRequest,
    responses(
        (status = 200, description = "Terminal test, including failures and any available output", body = ExecutionDetail),
        (status = 202, description = "Active test with its execution ID", body = ExecutionDetail),
        (status = 400, description = "Invalid arguments or expired request ID", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Tool or revision not found", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Revision or request identity conflict", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 429, description = "Node execution capacity exhausted", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "Node is offline or storage is under pressure", body = ProblemDetails, content_type = "application/problem+json")
    ),
    security(("api_bearer" = []))
)]
async fn test_tool(
    State(state): State<AppState>,
    Admin(credential): Admin,
    ApiPath(slug): ApiPath<String>,
    _: ApiQuery<NoQuery>,
    ApiJson(request): ApiJson<ToolTestRequest>,
) -> ApiResult<Response> {
    let wait_ms = request.wait_ms.unwrap_or_default();
    let outcome = admission::admit(&state, &credential, slug, request).await?;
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
        (status = 404, description = "Test execution not found", body = ProblemDetails, content_type = "application/problem+json")
    ),
    security(("api_bearer" = []))
)]
async fn get_execution(
    State(state): State<AppState>,
    Admin(credential): Admin,
    ApiPath(id): ApiPath<ExecutionId>,
    ApiQuery(query): ApiQuery<ExecutionQuery>,
    _: EmptyBody,
) -> ApiResult<Response> {
    detail::get(&state, &credential, id, query.wait_ms, query.sensitive)
        .await
        .map(|detail| detail.into_json_response(StatusCode::OK))
}
