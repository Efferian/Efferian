//! Stateless Streamable HTTP access to published Hub profiles.

mod catalog;
mod result;
mod wait;

use std::{num::NonZeroU64, sync::Arc, time::Duration};

use axum::{
    extract::{FromRequestParts, Request, State},
    middleware::{Next, from_fn_with_state},
    response::{IntoResponse, Response},
    routing::any_service,
};
use efferian_authz::{AuthContext, authorize_profile_discover};
use efferian_protocol::{
    ExecutionId, MAX_WAIT_MS, NodeId, RequestId, validate_public_tool_name, validate_resource_name,
    validate_slug,
};
use http::{Method, StatusCode, header::AUTHORIZATION, request::Parts};
use rmcp::service::RequestContext;
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::never::NeverSessionManager,
};
use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ErrorCode, Implementation,
        ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig,
    },
};
use rusqlite::Connection;
use serde::{Deserialize, Deserializer, de::DeserializeOwned};
use serde_json::{Map, Value, json};
use utoipa_axum::router::OpenApiRouter;

use crate::execution::{
    McpRouteTarget,
    invoke::{McpInvokeOptions, ProfileInvokeRequest, admit_profile_edition, published_profile},
    state::{Sensitive, cancel_execution_row},
};
use crate::http::{
    ApiCaller, ApiError, ApiPath, ApiResult, AppState, MCP_LIMIT, checked_page_limit,
};
use crate::vault::auth::refresh_api;

type Context = RequestContext<RoleServer>;
type Arguments = Map<String, Value>;

pub(crate) fn routes(state: AppState) -> OpenApiRouter<AppState> {
    let config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_sse_keep_alive(Some(Duration::from_secs(10)))
        .with_sse_retry(None)
        .with_max_request_body_bytes(MCP_LIMIT)
        .disable_allowed_hosts()
        .disable_allowed_origins();
    let handler = Gateway(state.clone());
    let service = StreamableHttpService::new(
        move || Ok(handler.clone()),
        Arc::new(NeverSessionManager::default()),
        config,
    );
    OpenApiRouter::new()
        .route("/mcp/{slug}", any_service(service.clone()))
        .route("/mcp/{slug}/v/{version}", any_service(service))
        .layer(from_fn_with_state(state, route_gate))
}

#[derive(Clone)]
struct RouteContext {
    caller: ApiCaller,
    slug: String,
    target: McpRouteTarget,
    version: u64,
    expires_at_ms: Option<i64>,
}

impl RouteContext {
    async fn snapshot<T: Send + 'static>(
        &self,
        state: &AppState,
        f: impl FnOnce(&Connection, &AuthContext, u64) -> ApiResult<T> + Send + 'static,
    ) -> ApiResult<T> {
        let target = self.target;
        let proof = self.caller.0.credential.clone();
        let clock = Arc::clone(&state.clock);
        state
            .storage
            .read_snapshot(move |conn| {
                let ctx = refresh_api(conn, &proof, clock.wall_now_ms())?;
                let version = target.active_version(conn, &ctx)?;
                f(conn, &ctx, version)
            })
            .await
    }
}

#[derive(Deserialize)]
struct RouteParams {
    slug: String,
    version: Option<String>,
}

async fn route_gate(State(state): State<AppState>, request: Request, next: Next) -> Response {
    if request.method() != Method::POST {
        return next.run(request).await;
    }
    let (mut parts, body) = request.into_parts();
    let route = async {
        let ApiPath(params) =
            ApiPath::<RouteParams>::from_request_parts(&mut parts, &state).await?;
        let caller = ApiCaller::from_request_parts(&mut parts, &state).await?;
        resolve_route(&state, params, caller).await
    }
    .await;
    match route {
        Ok(route) => {
            parts.headers.remove(AUTHORIZATION);
            parts.extensions.insert(route);
            next.run(Request::from_parts(parts, body)).await
        }
        Err(error) => error.into_response(),
    }
}

async fn resolve_route(
    state: &AppState,
    params: RouteParams,
    caller: ApiCaller,
) -> ApiResult<RouteContext> {
    validate_slug(&params.slug).map_err(|_| ApiError::bad_input())?;
    let pinned_version = params
        .version
        .map(|value| {
            if !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ApiError::bad_input());
            }
            value
                .parse::<NonZeroU64>()
                .ok()
                .filter(|version| i64::try_from(version.get()).is_ok())
                .ok_or_else(ApiError::bad_input)
        })
        .transpose()?;
    let clock = Arc::clone(&state.clock);
    let proof = caller.0.credential.clone();
    let slug = params.slug.clone();
    let (target, version, expires_at_ms) = state
        .storage
        .read_snapshot(move |conn| -> ApiResult<_> {
            let ctx = refresh_api(conn, &proof, clock.wall_now_ms())?;
            let Some((profile_id, _)) = published_profile(conn, &slug)? else {
                authorize_profile_discover(&ctx, None)?;
                return Err(ApiError::not_found());
            };
            let target = McpRouteTarget {
                profile_id,
                pinned_version,
            };
            let version = target.active_version(conn, &ctx)?;
            Ok((target, version, ctx.token.expires_at_ms))
        })
        .await?;
    Ok(RouteContext {
        caller,
        slug: params.slug,
        target,
        version,
        expires_at_ms,
    })
}

fn route_context(ctx: &Context) -> Result<RouteContext, ErrorData> {
    ctx.extensions
        .get::<Parts>()
        .and_then(|parts| parts.extensions.get::<RouteContext>())
        .cloned()
        .ok_or_else(internal)
}

#[derive(Clone)]
struct Gateway(AppState);

impl ServerHandler for Gateway {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_server_info(
            Implementation::new("efferian-hub", env!("CARGO_PKG_VERSION")),
        )
    }

    async fn list_tools(
        &self,
        params: Option<PaginatedRequestParams>,
        ctx: Context,
    ) -> Result<ListToolsResult, ErrorData> {
        let route = route_context(&ctx)?;
        catalog::list(&self.0, &route, params.and_then(|params| params.cursor))
            .await
            .map_err(|error| {
                if error.status() == StatusCode::BAD_REQUEST {
                    invalid_params("Invalid or stale cursor. Restart tools/list without a cursor.")
                } else if error.status().is_server_error() {
                    internal()
                } else {
                    revoked()
                }
            })
    }

    async fn call_tool(
        &self,
        params: CallToolRequestParams,
        ctx: Context,
    ) -> Result<CallToolResponse, ErrorData> {
        let route = route_context(&ctx)?;
        let name = params.name.as_ref();
        let arguments = params.arguments.unwrap_or_default();
        let control = efferian_protocol::RESERVED_CONTROL_TOOL_NAMES.contains(&name);
        let options = InvocationOptions::from_meta(&ctx, control)?;
        let outcome = self.call(&route, &ctx, name, arguments, options).await;
        let result = match outcome {
            Ok(result) => Ok(result),
            Err(ToolFailure::Protocol(error)) => Err(error),
            Err(ToolFailure::Domain(error)) => result::tool_error(error, name),
            Err(ToolFailure::Invocation(error, handle)) => result::tool_error(error, &handle),
        }?;
        Ok(result.into())
    }
}

impl Gateway {
    async fn call(
        &self,
        route: &RouteContext,
        ctx: &Context,
        name: &str,
        args: Arguments,
        options: InvocationOptions,
    ) -> Result<CallToolResult, ToolFailure> {
        match name {
            "efferian_search" => {
                let Search { query, limit } = parse(args)?;
                let limit = checked_page_limit(limit)
                    .map_err(|_| invalid_params("limit must be between 1 and 200"))?;
                let items = catalog::search(&self.0, route, query, limit).await?;
                Ok(result::structured(json!({"items": items}), false))
            }
            "efferian_inspect" => {
                let Handle { handle } = parse(args)?;
                validate_public_tool_name(&handle)
                    .map_err(|_| invalid_params("Invalid tool handle"))?;
                Ok(result::structured(
                    catalog::inspect(&self.0, route, handle).await?,
                    false,
                ))
            }
            "efferian_execution_get" => {
                let ReadExecution {
                    execution_id,
                    wait_ms,
                    sensitive,
                } = parse(args)?;
                let wait_ms = wait_budget(wait_ms)?
                    .unwrap_or(efferian_protocol::DEFAULT_MCP_EXECUTION_GET_WAIT_MS);
                let detail = wait::execution_detail(
                    &self.0,
                    route,
                    ctx,
                    execution_id,
                    u64::from(wait_ms),
                    Sensitive::Requested(sensitive.unwrap_or(true)),
                    None,
                )
                .await?;
                result::execution(detail, self.0.clock.wall_now_ms(), result::Operation::Get)
            }
            "efferian_execution_cancel" => {
                let CancelExecution { execution_id } = parse(args)?;
                let (_, metadata) = cancel_execution_row(
                    &self.0,
                    route.caller.clone(),
                    execution_id,
                    Some(route.target),
                )
                .await?;
                let mut payload =
                    json!({"execution_id": execution_id, "state": metadata.fields.state});
                if let Some(at) = metadata.fields.cancel_requested_at_ms {
                    payload["cancel_requested_at_ms"] = at.into();
                }
                Ok(result::structured(payload, false))
            }
            "efferian_invoke" => {
                let Invoke {
                    handle,
                    arguments,
                    target,
                    request_id,
                    wait_ms,
                } = parse(args)?;
                let options = InvocationOptions {
                    target,
                    request_id,
                    wait_ms,
                };
                self.invoke(route, ctx, handle, arguments, options, false)
                    .await
            }
            direct => {
                self.invoke(route, ctx, direct.to_owned(), args, options, true)
                    .await
            }
        }
    }

    async fn invoke(
        &self,
        route: &RouteContext,
        ctx: &Context,
        handle: String,
        arguments: Arguments,
        options: InvocationOptions,
        direct_call: bool,
    ) -> Result<CallToolResult, ToolFailure> {
        validate_public_tool_name(&handle).map_err(|_| invalid_params("Invalid tool handle"))?;
        if options.target.as_deref().is_some_and(|target| {
            NodeId::parse(target).is_err() && validate_resource_name(target).is_err()
        }) {
            return Err(invalid_params("Invalid node name or ID").into());
        }
        let request = ProfileInvokeRequest {
            public_name: handle.clone(),
            arguments,
            target: options.target,
            request_id: options.request_id,
            wait_ms: wait_budget(options.wait_ms)?,
        };
        let admitted = admit_profile_edition(
            &self.0,
            &route.caller.0,
            route.slug.clone(),
            route.target.pinned_version,
            request,
            Some(McpInvokeOptions {
                route: route.target,
                direct_call,
            }),
        )
        .await
        .map_err(|error| ToolFailure::invoke(error, handle))?;
        let id = admitted.outcome.execution_id;
        let replayed = admitted.outcome.replayed;
        let wait_ms = admitted.wait_ms;
        let detail = wait::execution_detail(
            &self.0,
            route,
            ctx,
            id,
            wait_ms,
            Sensitive::IfTerminal,
            Some(admitted),
        )
        .await?;
        result::execution(
            detail,
            self.0.clock.wall_now_ms(),
            result::Operation::Invoke { replayed },
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Search {
    #[serde(default, deserialize_with = "present")]
    query: Option<String>,
    #[serde(default, deserialize_with = "present")]
    limit: Option<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Handle {
    handle: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadExecution {
    execution_id: ExecutionId,
    #[serde(default, deserialize_with = "present")]
    wait_ms: Option<u32>,
    #[serde(default, deserialize_with = "present")]
    sensitive: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CancelExecution {
    execution_id: ExecutionId,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Invoke {
    handle: String,
    #[serde(default)]
    arguments: Arguments,
    #[serde(default, deserialize_with = "present")]
    target: Option<String>,
    #[serde(default, deserialize_with = "present")]
    request_id: Option<RequestId>,
    #[serde(default, deserialize_with = "present")]
    wait_ms: Option<u32>,
}

#[derive(Default)]
struct InvocationOptions {
    target: Option<String>,
    request_id: Option<RequestId>,
    wait_ms: Option<u32>,
}

impl InvocationOptions {
    fn from_meta(ctx: &Context, control: bool) -> Result<Self, ErrorData> {
        let mut options = Self::default();
        for (name, value) in &ctx.meta.0.0 {
            let Some(key) = name.strip_prefix("efferian/") else {
                continue;
            };
            if control {
                return Err(invalid_params(
                    "efferian metadata is only accepted on direct tools",
                ));
            }
            match key {
                "target" => {
                    options.target = Some(
                        value
                            .as_str()
                            .ok_or_else(|| invalid_params("Invalid efferian/target"))?
                            .to_owned(),
                    )
                }
                "request_id" => {
                    options.request_id = Some(
                        serde_json::from_value(value.clone())
                            .map_err(|_| invalid_params("Invalid efferian/request_id"))?,
                    )
                }
                "wait_ms" => {
                    options.wait_ms = Some(
                        serde_json::from_value(value.clone())
                            .map_err(|_| invalid_params("Invalid efferian/wait_ms"))?,
                    )
                }
                _ => return Err(invalid_params("Unknown efferian metadata key")),
            }
        }
        Ok(options)
    }
}

fn parse<T: DeserializeOwned>(arguments: Arguments) -> Result<T, ErrorData> {
    serde_json::from_value(Value::Object(arguments))
        .map_err(|_| invalid_params("Invalid tool parameters"))
}

fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

fn wait_budget(wait_ms: Option<u32>) -> Result<Option<u32>, ErrorData> {
    if wait_ms.is_some_and(|wait| wait > MAX_WAIT_MS) {
        return Err(invalid_params("wait_ms must be between 0 and 25000"));
    }
    Ok(wait_ms)
}

enum ToolFailure {
    Protocol(ErrorData),
    Domain(ApiError),
    Invocation(ApiError, String),
}

impl ToolFailure {
    fn invoke(error: ApiError, handle: String) -> Self {
        Self::Invocation(error, handle)
    }
}

impl From<ApiError> for ToolFailure {
    fn from(error: ApiError) -> Self {
        Self::Domain(error)
    }
}

impl From<ErrorData> for ToolFailure {
    fn from(error: ErrorData) -> Self {
        Self::Protocol(error)
    }
}

fn internal() -> ErrorData {
    ErrorData::internal_error("Hub could not complete the request", None)
}

fn invalid_params(message: &'static str) -> ErrorData {
    ErrorData::invalid_params(message, None)
}

fn revoked() -> ErrorData {
    ErrorData::new(ErrorCode(-32001), "authorization or route revoked", None)
}

#[cfg(test)]
mod tests;
