use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::State,
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use efferian_authz::authorize_admin;
use efferian_protocol::{
    API_CONTRACT_VERSION, CONTRACT_UPGRADE_TOKEN, HistoryId, HubId, PROBLEM_JSON_MEDIA_TYPE,
    ProblemDetails,
};
use http::{
    HeaderMap, Method, StatusCode,
    header::{CONTENT_TYPE, ETAG, IF_NONE_MATCH},
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use utoipa::{
    Modify, OpenApi, ToSchema,
    openapi::{
        Content, Ref, RefOr, Required,
        header::Header,
        path::{Operation, ParameterBuilder, ParameterIn},
        response::ResponseBuilder,
        schema::{ObjectBuilder, Schema, Type},
        security::{Http, HttpAuthScheme, SecurityScheme},
    },
};
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::storage::StorageStatus;
use crate::vault::auth::refresh_api;

use super::{Admin, ApiResult, AppState, RouteGroups, admission, cursor_schema, headers};

#[derive(OpenApi)]
#[openapi(
    info(title = "Efferian Hub", version = env!("CARGO_PKG_VERSION")),
    components(schemas(ProblemDetails)),
    modifiers(&BearerSecurity)
)]
struct ApiDoc;

struct BearerSecurity;

impl Modify for BearerSecurity {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        for name in ["api_bearer", "enrollment_bearer", "node_bearer"] {
            components.add_security_scheme(
                name,
                SecurityScheme::Http(Http::new(HttpAuthScheme::Bearer)),
            );
        }
    }
}

pub(super) fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::with_openapi(ApiDoc::openapi())
        .routes(routes!(health))
        .routes(routes!(info))
        .routes(routes!(openapi))
}

pub(super) fn admin_routes() -> RouteGroups {
    RouteGroups {
        application: OpenApiRouter::new().routes(routes!(admin_status)),
        ..RouteGroups::default()
    }
}

pub(super) fn complete_operations(
    doc: &mut utoipa::openapi::OpenApi,
    include_catalog: bool,
) -> Result<(), &'static str> {
    if include_catalog {
        super::catalog_schemas::complete(doc)?;
    }
    for (template, path) in &mut doc.paths.paths {
        for (method, operation) in [
            (Method::GET, &mut path.get),
            (Method::HEAD, &mut path.head),
            (Method::OPTIONS, &mut path.options),
            (Method::TRACE, &mut path.trace),
            (Method::POST, &mut path.post),
            (Method::PUT, &mut path.put),
            (Method::PATCH, &mut path.patch),
            (Method::DELETE, &mut path.delete),
        ] {
            if let Some(operation) = operation {
                operation.operation_id = Some(operation_id(&method, template));
                document_parameters(operation, &method, template);
                document_operation_errors(operation, &method, template);
            }
        }
    }
    Ok(())
}

fn contract_schema() -> RefOr<Schema> {
    ObjectBuilder::new()
        .schema_type(Type::Integer)
        .enum_values(Some([API_CONTRACT_VERSION]))
        .into()
}

fn document_parameters(operation: &mut Operation, method: &Method, path: &str) {
    let params = operation.parameters.get_or_insert_with(Vec::new);
    for param in params.iter_mut() {
        if param.parameter_in == ParameterIn::Query
            && matches!(param.name.as_str(), "cursor" | "after")
        {
            param.schema = Some(cursor_schema().into());
        }
    }
    let pins = headers::requires_pins(method, path);
    let history = if matches!(path, "/v1/events" | "/v1/events/stream") {
        "Omit to validate a cursor against the current history. An explicitly stale history returns 409."
    } else {
        "Expected history."
    };
    for (name, required, schema, description) in [
        (
            "X-Efferian-Contract",
            headers::requires_contract(method, path),
            contract_schema(),
            "Exact contract version in canonical decimal form.",
        ),
        (
            "X-Efferian-Hub",
            pins,
            Ref::from_schema_name("HubId").into(),
            "Expected Hub identity.",
        ),
        (
            "X-Efferian-History",
            pins,
            Ref::from_schema_name("HistoryId").into(),
            history,
        ),
    ] {
        params.push(
            ParameterBuilder::new()
                .name(name)
                .parameter_in(ParameterIn::Header)
                .required(if required {
                    Required::True
                } else {
                    Required::False
                })
                .schema(Some(schema))
                .description(Some(description))
                .build(),
        );
    }
}

fn operation_id(method: &Method, template: &str) -> String {
    let mut id = method.as_str().to_ascii_lowercase();
    for segment in template.trim_start_matches('/').split('/') {
        id.push('_');
        if segment.starts_with('{') {
            id.push_str("by_");
        }
        for ch in segment.trim_matches(['{', '}']).chars() {
            id.push(if ch.is_ascii_alphanumeric() { ch } else { '_' });
        }
    }
    id
}

fn document_operation_errors(operation: &mut Operation, method: &Method, path: &str) {
    use StatusCode as Status;

    let mut problems = vec![
        (
            Status::BAD_REQUEST,
            "invalid_input for malformed headers, missing required identity pins or invalid input.",
        ),
        (Status::FORBIDDEN, "The request is forbidden."),
        (
            Status::CONFLICT,
            "hub_identity_mismatch or history_changed for a different Hub or history. Neither error is retryable.",
        ),
        (
            Status::UPGRADE_REQUIRED,
            "incompatible_contract for a missing required or unsupported version. The non-retryable response includes extensions.expected_contract_version and the efferian-v2 Upgrade token.",
        ),
    ];
    if operation
        .security
        .as_ref()
        .is_some_and(|rules| !rules.is_empty())
    {
        problems.extend([
            (
                Status::UNAUTHORIZED,
                "The credential is absent or inactive.",
            ),
            (
                Status::INTERNAL_SERVER_ERROR,
                "The Hub could not complete the request.",
            ),
            (
                Status::SERVICE_UNAVAILABLE,
                if admission::requires_live(method, path) {
                    "admission_closed in recovery is not retryable. The Hub may also be overloaded."
                } else {
                    "The Hub is temporarily unable to admit the request."
                },
            ),
        ]);
    }
    if operation
        .parameters
        .iter()
        .flatten()
        .any(|param| param.name == "cursor")
    {
        problems.push((Status::GONE, "resync_required for a different Hub, history, subject, route or filter. Restart the list without a cursor."));
    }
    if headers::requires_pins(method, path) && path != headers::BRIDGE_PATH
        || operation.request_body.is_some()
    {
        problems.extend([
            (
                Status::REQUEST_TIMEOUT,
                "The request body stalled while being read.",
            ),
            (
                Status::PAYLOAD_TOO_LARGE,
                "The request body exceeds the route limit.",
            ),
        ]);
    }
    if operation
        .request_body
        .as_ref()
        .is_some_and(|body| body.content.contains_key("application/json"))
    {
        problems.push((
            Status::UNSUPPORTED_MEDIA_TYPE,
            "A JSON content type is required.",
        ));
    }

    for (status, description) in problems {
        let response = operation
            .responses
            .responses
            .entry(status.as_str().to_owned())
            .or_insert_with(|| {
                ResponseBuilder::new()
                    .content(
                        PROBLEM_JSON_MEDIA_TYPE,
                        Content::new(Some(Ref::from_schema_name("ProblemDetails"))),
                    )
                    .build()
                    .into()
            });
        // Keep route-specific errors and headers when the shared policy can
        // reject a request with the same HTTP status.
        if let RefOr::T(response) = response {
            if !response.description.is_empty() {
                if !response.description.ends_with('.') {
                    response.description.push('.');
                }
                response.description.push(' ');
            }
            response.description.push_str(description);
            if status == Status::UPGRADE_REQUIRED {
                let mut protocols = vec![CONTRACT_UPGRADE_TOKEN];
                if path == headers::BRIDGE_PATH {
                    response.description.push_str(" A failed WebSocket handshake returns invalid_input with Upgrade websocket and Sec-WebSocket-Version 13.");
                    protocols.push("websocket");
                }
                response.headers.insert(
                    "Connection".to_owned(),
                    Header::new(
                        ObjectBuilder::new()
                            .schema_type(Type::String)
                            .description(Some(
                                "HTTP Connection token list containing Upgrade (may also include close).",
                            ))
                            .pattern(Some(
                                "^(?:[A-Za-z0-9!#$%&'*+.^_`|~-]+,\\s*)*Upgrade(?:\\s*,\\s*[A-Za-z0-9!#$%&'*+.^_`|~-]+)*$",
                            )),
                    ),
                );
                response.headers.insert(
                    "Upgrade".to_owned(),
                    Header::new(
                        ObjectBuilder::new()
                            .schema_type(Type::String)
                            .enum_values(Some(protocols)),
                    ),
                );
            } else if status == Status::UNAUTHORIZED {
                response.headers.insert(
                    "WWW-Authenticate".to_owned(),
                    Header::new(
                        ObjectBuilder::new()
                            .schema_type(Type::String)
                            .enum_values(Some(["Bearer"])),
                    ),
                );
            } else if status == Status::REQUEST_TIMEOUT {
                response.headers.insert(
                    "Connection".to_owned(),
                    Header::new(
                        ObjectBuilder::new()
                            .schema_type(Type::String)
                            .enum_values(Some(["close"])),
                    ),
                );
            }
        }
    }
}

#[derive(Serialize, ToSchema)]
struct HubHealth {
    status: &'static str,
}

#[utoipa::path(
    get,
    path = "/v1/health",
    tag = "System",
    security(),
    responses((status = 200, description = "The Hub is alive", body = HubHealth))
)]
async fn health() -> Json<HubHealth> {
    Json(HubHealth { status: "ok" })
}

#[derive(Serialize, ToSchema)]
struct HubInfo {
    hub_id: HubId,
    history_id: HistoryId,
    #[schema(schema_with = contract_schema)]
    contract_version: u32,
    version: &'static str,
}

#[utoipa::path(
    get,
    path = "/v1/info",
    tag = "System",
    security(),
    responses((status = 200, description = "Hub identity and version", body = HubInfo))
)]
async fn info(State(state): State<AppState>) -> Json<HubInfo> {
    Json(HubInfo {
        hub_id: *state.storage.hub_id(),
        history_id: *state.storage.history_id(),
        contract_version: API_CONTRACT_VERSION,
        version: env!("CARGO_PKG_VERSION"),
    })
}

#[derive(Serialize, ToSchema)]
struct AdminStatus {
    #[serde(flatten)]
    storage: StorageStatus,
    gc_error_count: u64,
    online_nodes_count: usize,
    upstream_pool_connections: usize,
    active_upstream_executions: usize,
}

#[utoipa::path(
    get,
    path = "/v1/admin/status",
    tag = "System",
    responses((status = 200, description = "Current Hub storage and runtime status", body = AdminStatus)),
    security(("api_bearer" = []))
)]
async fn admin_status(
    State(state): State<AppState>,
    Admin(credential): Admin,
) -> ApiResult<Json<AdminStatus>> {
    let clock = state.clock;
    let (storage, active_upstream_executions) = state
        .storage
        .status_snapshot_with(move |conn| -> ApiResult<usize> {
            let ctx = refresh_api(conn, &credential, clock.wall_now_ms())?;
            authorize_admin(&ctx)?;
            Ok(conn.query_row(
                "SELECT count(*) FROM executions
                 WHERE executor_kind = 'upstream' AND state IN ('accepted', 'running')",
                [],
                |row| row.get(0),
            )?)
        })
        .await?;
    Ok(Json(AdminStatus {
        storage,
        gc_error_count: state.storage.gc_error_count(),
        online_nodes_count: state.bridge.online_nodes_count(),
        upstream_pool_connections: 0,
        active_upstream_executions,
    }))
}

#[utoipa::path(
    get,
    path = "/v1/openapi.json",
    tag = "System",
    security(),
    params(("If-None-Match" = Option<String>, Header, nullable = false, description = "ETag from a previous response")),
    responses(
        (status = 200, description = "OpenAPI 3.1 document", content_type = "application/json",
            headers(("ETag", description = "Current document version"))),
        (status = 304, description = "The document is unchanged",
            headers(("ETag", description = "Current document version")))
    )
)]
async fn openapi(
    Extension(artifact): Extension<Arc<OpenApiArtifact>>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    if etag_matches(&headers, artifact.etag.as_bytes()) {
        return Ok((StatusCode::NOT_MODIFIED, [(ETAG, artifact.etag.as_str())]).into_response());
    }
    Ok((
        [
            (ETAG, artifact.etag.as_str()),
            (CONTENT_TYPE, "application/json"),
        ],
        artifact.bytes.clone(),
    )
        .into_response())
}

pub(super) struct OpenApiArtifact {
    pub(super) bytes: Bytes,
    etag: String,
}

impl OpenApiArtifact {
    pub fn build(doc: &utoipa::openapi::OpenApi) -> Result<Self, serde_json::Error> {
        let bytes = build_openapi_bytes(doc)?;
        let digest = Sha256::digest(&bytes);
        let mut etag = String::with_capacity(66);
        const HEX: &[u8; 16] = b"0123456789abcdef";
        etag.push('"');
        for byte in digest {
            etag.push(char::from(HEX[usize::from(byte >> 4)]));
            etag.push(char::from(HEX[usize::from(byte & 15)]));
        }
        etag.push('"');
        Ok(Self { bytes, etag })
    }
}

pub fn build_openapi_bytes(doc: &utoipa::openapi::OpenApi) -> Result<Bytes, serde_json::Error> {
    let mut bytes = serde_json::to_vec_pretty(doc)?;
    bytes.push(b'\n');
    Ok(Bytes::from(bytes))
}

fn etag_matches(headers: &HeaderMap, expected: &[u8]) -> bool {
    let values = headers.get_all(IF_NONE_MATCH);
    let mut fields = values.iter();
    let Some(first) = fields.next() else {
        return false;
    };
    if trim_ows(first.as_bytes()) == b"*" {
        return fields.next().is_none();
    }

    let mut matched = false;
    for field in std::iter::once(first).chain(fields) {
        let Some(field_match) = etag_list_matches(field.as_bytes(), expected) else {
            return false;
        };
        matched |= field_match;
    }
    matched
}

fn etag_list_matches(mut field: &[u8], expected: &[u8]) -> Option<bool> {
    let mut matched = false;
    loop {
        field = trim_ows(field);
        if field.is_empty() {
            return Some(matched);
        }
        if let Some(rest) = field.strip_prefix(b",") {
            field = rest;
            continue;
        }

        let tag = field.strip_prefix(b"W/").unwrap_or(field);
        let opaque = tag.strip_prefix(b"\"")?;
        let end = opaque.iter().position(|byte| *byte == b'"')?;
        if !opaque[..end]
            .iter()
            .all(|byte| matches!(byte, b'!' | b'#'..=b'~' | 0x80..=0xff))
        {
            return None;
        }
        let tag_end = end + 2;
        matched |= &tag[..tag_end] == expected;
        field = trim_ows(&tag[tag_end..]);
        if field.is_empty() {
            return Some(matched);
        }
        field = field.strip_prefix(b",")?;
    }
}

fn trim_ows(mut bytes: &[u8]) -> &[u8] {
    while matches!(bytes.first(), Some(b' ' | b'\t')) {
        bytes = &bytes[1..];
    }
    while matches!(bytes.last(), Some(b' ' | b'\t')) {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
}
