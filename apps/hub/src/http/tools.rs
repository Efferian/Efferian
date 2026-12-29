//! Administrative routes for one managed revision and one explicit test.

use axum::{
    Json,
    extract::{FromRequestParts, State},
    response::Response,
};
use efferian_protocol::{
    AccountPutRequest, AccountPutResponse, ExecutionDetail, ExecutionId, MAX_WAIT_MS,
    ProblemDetails, RequestId, SharedAccount, ToolPlan, ToolPlanRequest, ToolPutRequest,
    ToolPutResponse, ToolTestRequest, ValidationError,
};
use http::{StatusCode, request::Parts};
use serde::Deserialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{
    Admin, ApiError, ApiPath, ApiQuery, ApiResult, ApiSlug, AppState, EmptyBody, RouteGroups,
    SizedApiJson, outcome_status,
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
        let mut expanded = Vec::with_capacity(spec.items.len() + 2);
        for variant in std::mem::take(&mut spec.items) {
            let RefOr::T(Schema::Object(object)) = variant else {
                continue;
            };
            let Some(RefOr::T(Schema::Object(tag))) = object.properties.get("kind") else {
                continue;
            };
            let Some(kind) = tag.enum_values.as_deref().and_then(|values| match values {
                [value] => value.as_str(),
                _ => None,
            }) else {
                continue;
            };
            match kind {
                "command" | "script" => {
                    let mut text_variant = object.clone();
                    text_variant.properties.insert(
                        "io".into(),
                        ObjectBuilder::new()
                            .schema_type(Type::String)
                            .enum_values(Some(["text"]))
                            .into(),
                    );
                    let mut json_variant = object;
                    json_variant.properties.insert(
                        "io".into(),
                        ObjectBuilder::new()
                            .schema_type(Type::String)
                            .enum_values(Some(["json"]))
                            .into(),
                    );
                    if let Some(RefOr::T(Schema::Array(args))) =
                        json_variant.properties.get_mut("args")
                    {
                        args.max_items = Some(0);
                    }
                    if let Some(RefOr::T(Schema::Object(max_output))) =
                        json_variant.properties.get_mut("max_output_bytes")
                    {
                        max_output.minimum = Some(utoipa::Number::Int(1));
                    }
                    expanded.push(RefOr::T(Schema::Object(text_variant)));
                    expanded.push(RefOr::T(Schema::Object(json_variant)));
                }
                "http" => expanded.push(RefOr::T(Schema::Object(object))),
                "ssh" => {
                    let mut identity_variant = object.clone();
                    identity_variant.properties.remove("account_id");
                    identity_variant
                        .required
                        .retain(|field| field != "account_id");
                    if !identity_variant
                        .required
                        .iter()
                        .any(|field| field == "identity_file")
                    {
                        identity_variant.required.push("identity_file".into());
                    }
                    let mut account_variant = object;
                    account_variant.properties.remove("identity_file");
                    account_variant
                        .required
                        .retain(|field| field != "identity_file");
                    if !account_variant
                        .required
                        .iter()
                        .any(|field| field == "account_id")
                    {
                        account_variant.required.push("account_id".into());
                    }
                    expanded.push(RefOr::T(Schema::Object(identity_variant)));
                    expanded.push(RefOr::T(Schema::Object(account_variant)));
                }
                _ => {}
            }
        }
        spec.items = expanded;
        schemas.remove("UpstreamAccountMode");
        schemas.remove("IoMode");
    }
    if let Some(RefOr::T(Schema::Object(def))) = schemas.get_mut("ToolDefinition") {
        def.required
            .extend(["description".into(), "input_schema".into()]);
        def.properties.insert(
            "description".into(),
            ObjectBuilder::new()
                .schema_type(Type::String)
                .min_length(Some(1))
                .pattern(Some("[^\\s\\u0085]"))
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
        detail
            .properties
            .insert("request_id".into(), RequestId::canonical_schema());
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
#[utoipa::path(
    put, path = "/v1/accounts/{slug}", tag = "Accounts",
    params(("slug" = String, Path, pattern = "^[a-z0-9][a-z0-9_-]{0,63}$"), ("visibility" = inline(SharedVisibility), Query)),
    request_body = AccountPutRequest,
    responses(
        (status = 200, description = "Updated or unchanged account", body = AccountPutResponse),
        (status = 201, description = "Created account", body = AccountPutResponse),
        (status = 400, description = "invalid_input with a JSON pointer in extensions.path when applicable", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "revision_conflict for account identity, kind or secret version mismatch", body = ProblemDetails, content_type = "application/problem+json"),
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

/// Validate the example and resolve the target set without writes or execution.
#[utoipa::path(
    post, path = "/v1/tools/{slug}/plan", tag = "Tools",
    params(("slug" = String, Path, pattern = "^[a-z0-9][a-z0-9_-]{0,63}$")),
    request_body = ToolPlanRequest,
    responses(
        (status = 200, description = "Predicted change with the current base and fixed dependencies", body = ToolPlan),
        (status = 400, description = "invalid_input or invalid_arguments with a JSON pointer in extensions.path when applicable", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "revision_conflict for an unavailable target, stale account or incompatible tool", body = ProblemDetails, content_type = "application/problem+json")
    ),
    security(("api_bearer" = []))
)]
async fn plan_tool(
    State(state): State<AppState>,
    Admin(credential): Admin,
    ApiSlug(slug): ApiSlug,
    _: ApiQuery<NoQuery>,
    SizedApiJson(request, body_bytes): SizedApiJson<ToolPlanRequest>,
) -> ApiResult<Json<ToolPlan>> {
    catalog::plan_tool(&state, &credential, slug, request, body_bytes)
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
        (status = 400, description = "invalid_input or invalid_arguments with a JSON pointer in extensions.path when applicable", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "revision_conflict for an unavailable target, stale account or incompatible tool", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "storage_pressure or overloaded while resolving the target set", body = ProblemDetails, content_type = "application/problem+json")
    ),
    security(("api_bearer" = []))
)]
async fn put_tool(
    State(state): State<AppState>,
    Admin(credential): Admin,
    ApiSlug(slug): ApiSlug,
    _: ApiQuery<NoQuery>,
    SizedApiJson(request, body_bytes): SizedApiJson<ToolPutRequest>,
) -> ApiResult<(StatusCode, Json<ToolPutResponse>)> {
    let result = catalog::put_tool(&state, &credential, slug, request, body_bytes).await?;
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
        (status = 400, description = "invalid_input, invalid_arguments or request_id_expired with extensions.path when applicable", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Tool or revision not found", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "revision_conflict or request_id_conflict", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 429, description = "node_busy when Node execution capacity is exhausted", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "node_offline, storage_pressure or admission_closed", body = ProblemDetails, content_type = "application/problem+json")
    ),
    security(("api_bearer" = []))
)]
async fn test_tool(
    State(state): State<AppState>,
    Admin(credential): Admin,
    ApiSlug(slug): ApiSlug,
    _: ApiQuery<NoQuery>,
    SizedApiJson(request, body_bytes): SizedApiJson<ToolTestRequest>,
) -> ApiResult<Response> {
    let wait_ms = request.wait_ms.unwrap_or_default();
    let outcome = admission::admit(&state, &credential, slug, request, body_bytes).await?;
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
