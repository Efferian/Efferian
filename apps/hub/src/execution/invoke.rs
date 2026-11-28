//! Admission and authorized discovery for exact tool revisions.

pub(crate) mod discovery;
mod selection;
#[cfg(test)]
mod tests;

use std::num::NonZeroU64;
use std::sync::Arc;

use axum::{
    extract::{FromRequestParts, State},
    response::Response,
};
use efferian_authz::{
    AuthContext, ExecutionAccess, authorize_admin, authorize_execution_access,
    authorize_profile_invoke_replay, check_profile_invoke_metadata,
};
use efferian_protocol::{
    DEFAULT_INLINE_WAIT_MS, DEFAULT_REQUEST_ID_MAX_AGE_MS, DEFAULT_REQUEST_ID_MAX_FUTURE_SKEW_MS,
    DiscoveryMode, ExecutionId, ExecutionMode, MAX_WAIT_MS, PreparedArgumentsDigest,
    ProblemDetails, ProfileId, ProfileToolBinding, RequestId, error_codes as code,
    validate_public_tool_name, validate_slug,
};
use http::{StatusCode, request::Parts};
use rusqlite::{Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{Map, Value};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::McpRouteTarget;
use super::state::{
    ExecutionDetail, ExecutionMetadata, execution_auth_target, invocation_response,
};
use crate::catalog::accounts::load_account_secret;
use crate::http::{
    ApiCaller, ApiError, ApiJson, ApiPath, ApiQuery, ApiResult, AppState, RouteGroups,
};
use crate::storage::{
    InvokeOutcome, InvokeReplayInput, InvokeResource, InvokeWriteError, RecordedInvocation,
    RevocationWatch, StorageError, WriteTx, WriteTxError, id, lookup_invocation_replay,
};
use crate::vault::auth::{AuthenticatedApi, refresh_invoke};

pub(crate) use selection::recheck_upstream;
use selection::{Candidate, Dispatch, Prepared, resolve_candidate};

const DIGEST_OFFLOAD_BYTES: usize = 64 * 1024;
const EXECUTION_ROW_WORK_BYTES: usize = 512;

pub(super) fn routes() -> RouteGroups {
    RouteGroups {
        application: OpenApiRouter::new()
            .routes(routes!(profile_invoke))
            .routes(routes!(tool_test))
            .merge(discovery::routes()),
        ..RouteGroups::default()
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProfileInvokeRequest {
    pub(crate) public_name: String,
    #[serde(default)]
    #[schema(value_type = Object)]
    pub(crate) arguments: Map<String, Value>,
    pub(crate) target: Option<String>,
    pub(crate) request_id: Option<RequestId>,
    #[schema(maximum = 25_000)]
    pub(crate) wait_ms: Option<u32>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct ToolTestRequest {
    #[serde(default)]
    #[schema(value_type = Object)]
    arguments: Map<String, Value>,
    target: Option<String>,
    request_id: Option<RequestId>,
    #[schema(maximum = 25_000, default = 15_000)]
    wait_ms: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolTestQuery {
    version: Option<u64>,
}

#[utoipa::path(
    post, path = "/v1/profiles/{slug}/invoke", tag = "Executions",
    params(("slug" = String, Path, description = "Profile slug")),
    request_body = ProfileInvokeRequest,
    security(("api_bearer" = [])),
    responses(
        (status = 200, description = "Terminal execution", body = ExecutionDetail),
        (status = 202, description = "Active execution", body = ExecutionMetadata),
        (status = 400, description = "`invalid_input`, `invalid_arguments`, `request_id_expired` or `ambiguous_target`. For `ambiguous_target`, `extensions.available_targets` is an array of visible ready node names, for example [\"node-a\", \"node-b\"].", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "`forbidden`, `principal_disabled`, `owner_disabled`, `managed_by_disabled` or `account_not_bound`. For `account_not_bound`, `extensions.reason` and `extensions.upstream_slug` identify the binding issue.", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "`not_found` for an unavailable profile, tool or target.", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "`request_id_conflict`, `tool_disabled` or `hub_identity_mismatch`.", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 410, description = "`tool_not_found` or `account_not_found` for a deleted dependency of the edition.", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 429, description = "`node_busy` or `upstream_busy`.", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "`node_offline`, `overloaded` or `storage_pressure`.", body = ProblemDetails, content_type = "application/problem+json"),
    )
)]
async fn profile_invoke(
    State(state): State<AppState>,
    caller: ApiCaller,
    _: AcceptingExecutions,
    ApiPath(slug): ApiPath<String>,
    ApiJson(request): ApiJson<ProfileInvokeRequest>,
) -> ApiResult<Response> {
    invoke_profile_edition(&state, caller, slug, None, request).await
}

pub(crate) struct AdmittedExecution {
    pub outcome: InvokeOutcome,
    pub wait_ms: u64,
    pub revocations: RevocationWatch,
    pub caller_context: AuthContext,
    pub route_edition: Option<(ProfileId, u64)>,
}

#[derive(Clone, Copy)]
pub(crate) struct McpInvokeOptions {
    pub route: McpRouteTarget,
    pub direct_call: bool,
}

/// Shared typed admission for the current REST edition and an edition selected
/// by an in-process gateway. A retired edition is never eligible for new work.
pub(crate) async fn admit_profile_edition(
    state: &AppState,
    caller: &AuthenticatedApi,
    slug: String,
    edition: Option<NonZeroU64>,
    request: ProfileInvokeRequest,
    mcp: Option<McpInvokeOptions>,
) -> ApiResult<AdmittedExecution> {
    if !state.execution.is_accepting() {
        return Err(ApiError::overloaded());
    }
    validate_public_tool_name(&request.public_name).map_err(|_| ApiError::bad_input())?;
    let mut input = InvokeInput::new(
        Resource::Profile { slug, edition },
        request.public_name,
        request.arguments,
        request.target,
        request.request_id,
        request.wait_ms,
    )
    .await?;
    input.mcp = mcp;
    admit_input(state, caller, input).await
}

/// Shared HTTP response wrapper for the current REST edition and an edition
/// selected by an in-process gateway.
pub(crate) async fn invoke_profile_edition(
    state: &AppState,
    caller: ApiCaller,
    slug: String,
    edition: Option<NonZeroU64>,
    request: ProfileInvokeRequest,
) -> ApiResult<Response> {
    let admitted = admit_profile_edition(state, &caller.0, slug, edition, request, None).await?;
    invocation_response(
        state,
        caller,
        admitted.outcome,
        admitted.wait_ms,
        admitted.revocations,
        Some(admitted.caller_context),
    )
    .await
}

#[utoipa::path(
    post, path = "/v1/tools/{slug}/test", tag = "Tools",
    params(
        ("slug" = String, Path, description = "Tool slug"),
        ("version" = Option<u64>, Query, minimum = 1, description = "Exact revision; defaults to the current revision"),
    ),
    request_body = ToolTestRequest,
    security(("api_bearer" = [])),
    responses(
        (status = 200, description = "Terminal execution", body = ExecutionDetail),
        (status = 202, description = "Active execution", body = ExecutionMetadata),
        (status = 400, description = "`invalid_input`, `invalid_arguments`, `request_id_expired` or `ambiguous_target`. For `ambiguous_target`, `extensions.available_targets` is an array of visible ready node names, for example [\"node-a\", \"node-b\"].", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "`admin_human_required`, `token_narrowed`, `forbidden` or a disabled caller or parent. For `account_not_bound`, `extensions.reason` and `extensions.upstream_slug` identify the binding issue.", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "`not_found` for an unavailable tool, revision or target.", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "`request_id_conflict`, `tool_disabled` or `hub_identity_mismatch`.", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 410, description = "`tool_not_found` or `account_not_found` for a deleted dependency of the revision.", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 429, description = "`node_busy` or `upstream_busy`.", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "`node_offline`, `overloaded` or `storage_pressure`.", body = ProblemDetails, content_type = "application/problem+json"),
    )
)]
async fn tool_test(
    State(state): State<AppState>,
    caller: ApiCaller,
    _: AcceptingExecutions,
    ApiPath(slug): ApiPath<String>,
    ApiQuery(query): ApiQuery<ToolTestQuery>,
    ApiJson(request): ApiJson<ToolTestRequest>,
) -> ApiResult<Response> {
    let version = query
        .version
        .map(|version| {
            i64::try_from(version).map_err(|_| ApiError::bad_input())?;
            NonZeroU64::new(version).ok_or_else(ApiError::bad_input)
        })
        .transpose()?;
    let input = InvokeInput::new(
        Resource::Tool {
            slug: slug.clone(),
            version,
        },
        slug,
        request.arguments,
        request.target,
        request.request_id,
        request.wait_ms,
    )
    .await?;
    let admitted = admit_input(&state, &caller.0, input).await?;
    invocation_response(
        &state,
        caller,
        admitted.outcome,
        admitted.wait_ms,
        admitted.revocations,
        Some(admitted.caller_context),
    )
    .await
}

struct AcceptingExecutions;

impl FromRequestParts<AppState> for AcceptingExecutions {
    type Rejection = ApiError;

    async fn from_request_parts(_: &mut Parts, state: &AppState) -> ApiResult<Self> {
        if state.execution.is_accepting() {
            Ok(Self)
        } else {
            Err(ApiError::overloaded())
        }
    }
}

enum Resource {
    Profile {
        slug: String,
        edition: Option<NonZeroU64>,
    },
    Tool {
        slug: String,
        version: Option<NonZeroU64>,
    },
}

struct InvokeInput {
    resource: Resource,
    public_name: String,
    arguments: Map<String, Value>,
    digest: PreparedArgumentsDigest,
    target: Option<String>,
    request_id: RequestId,
    supplied_request_id: bool,
    wait_ms: Option<u32>,
    mcp: Option<McpInvokeOptions>,
}

fn estimate_arguments_bytes(arguments: &Map<String, Value>) -> usize {
    let mut bytes = 2usize;
    let mut stack = Vec::new();
    for (k, v) in arguments {
        bytes = bytes.saturating_add(k.len() + 4);
        stack.push(v);
    }
    while let Some(node) = stack.pop() {
        if bytes >= DIGEST_OFFLOAD_BYTES {
            return bytes;
        }
        match node {
            Value::Null | Value::Bool(_) => bytes = bytes.saturating_add(5),
            Value::Number(_) => bytes = bytes.saturating_add(16),
            Value::String(s) => bytes = bytes.saturating_add(s.len() + 2),
            Value::Array(items) => {
                bytes = bytes.saturating_add(2);
                stack.extend(items);
            }
            Value::Object(map) => {
                bytes = bytes.saturating_add(2);
                for (k, v) in map {
                    bytes = bytes.saturating_add(k.len() + 4);
                    stack.push(v);
                }
            }
        }
    }
    bytes
}

impl InvokeInput {
    async fn new(
        resource: Resource,
        public_name: String,
        arguments: Map<String, Value>,
        target: Option<String>,
        request_id: Option<RequestId>,
        wait_ms: Option<u32>,
    ) -> ApiResult<Self> {
        let slug = match &resource {
            Resource::Profile { slug, .. } | Resource::Tool { slug, .. } => slug,
        };
        validate_slug(slug).map_err(|_| ApiError::bad_input())?;
        if wait_ms.is_some_and(|wait| wait > MAX_WAIT_MS) {
            return Err(ApiError::bad_input());
        }
        if target.as_ref().is_some_and(String::is_empty) {
            return Err(invalid_arguments());
        }
        let (arguments, digest) = if estimate_arguments_bytes(&arguments) >= DIGEST_OFFLOAD_BYTES {
            tokio::task::spawn_blocking(move || {
                let digest =
                    PreparedArgumentsDigest::new(&arguments).map_err(|_| invalid_arguments())?;
                Ok::<_, ApiError>((arguments, digest))
            })
            .await
            .map_err(|_| ApiError::internal())??
        } else {
            let digest =
                PreparedArgumentsDigest::new(&arguments).map_err(|_| invalid_arguments())?;
            (arguments, digest)
        };
        Ok(Self {
            resource,
            public_name,
            arguments,
            digest,
            target,
            request_id: request_id.unwrap_or_else(RequestId::new),
            supplied_request_id: request_id.is_some(),
            wait_ms,
            mcp: None,
        })
    }

    fn check_freshness(&self, now_ms: i64) -> ApiResult<()> {
        if self.supplied_request_id {
            self.request_id
                .validate_freshness(
                    now_ms,
                    DEFAULT_REQUEST_ID_MAX_AGE_MS,
                    DEFAULT_REQUEST_ID_MAX_FUTURE_SKEW_MS,
                )
                .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, code::REQUEST_ID_EXPIRED))?;
        }
        Ok(())
    }

    fn wait_for(&self, binding: Option<&ProfileToolBinding>) -> u64 {
        u64::from(self.wait_ms.unwrap_or_else(|| {
            binding.map_or(DEFAULT_INLINE_WAIT_MS, |binding| {
                match binding.execution_mode {
                    ExecutionMode::Auto => binding.inline_wait_ms.unwrap_or(DEFAULT_INLINE_WAIT_MS),
                    ExecutionMode::Async => 0,
                }
            })
        }))
    }
}

async fn admit_input(
    state: &AppState,
    caller: &AuthenticatedApi,
    input: InvokeInput,
) -> ApiResult<AdmittedExecution> {
    let revocations = state.storage.subscribe_revocations()?;
    let input = Arc::new(input);
    // A concurrent catalog change can invalidate prepared credentials or the
    // selected session. Rebuild once in a fresh snapshot before asking the
    // client to retry. Every writer pass checks replay before using the plan.
    for _ in 0..2 {
        let preparation = preflight(state, caller, Arc::clone(&input)).await?;
        let queued_bytes = input
            .public_name
            .len()
            .saturating_add(input.target.as_ref().map_or(0, String::len))
            .saturating_add(EXECUTION_ROW_WORK_BYTES);
        let writer = state.clone();
        let proof = caller.clone();
        let input = Arc::clone(&input);
        let runtime = tokio::runtime::Handle::current();
        let admitted = state
            .storage
            .execute_work(queued_bytes, move |tx| {
                admit(tx, writer, &proof, &input, preparation, runtime)
            })
            .await?;
        if let Admission::Execution(admitted) = admitted {
            let AdmittedWrite {
                outcome,
                wait_ms,
                caller_context,
                route_edition,
            } = *admitted;
            return Ok(AdmittedExecution {
                outcome,
                wait_ms,
                revocations,
                caller_context,
                route_edition,
            });
        }
    }
    Err(ApiError::overloaded())
}

enum PreflightError {
    Storage(StorageError),
    Domain(ApiError),
}

impl From<StorageError> for PreflightError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

impl From<ApiError> for PreflightError {
    fn from(error: ApiError) -> Self {
        Self::Domain(error)
    }
}

impl From<crate::vault::auth::CredentialError> for PreflightError {
    fn from(error: crate::vault::auth::CredentialError) -> Self {
        match error {
            crate::vault::auth::CredentialError::Storage(error) => Self::Storage(error),
            other => Self::Domain(other.into()),
        }
    }
}

impl From<rusqlite::Error> for PreflightError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Storage(error.into())
    }
}

async fn preflight(
    state: &AppState,
    caller: &AuthenticatedApi,
    input: Arc<InvokeInput>,
) -> ApiResult<Option<(Candidate, ApiResult<Prepared>)>> {
    let principal_id = caller.principal_id;
    let proof = caller.credential.clone();
    let reader = state.clone();
    let query = Arc::clone(&input);
    let candidate = state
        .storage
        .read_snapshot(move |conn| -> Result<_, PreflightError> {
            let now = reader.clock.wall_now_ms();
            let ctx = refresh_invoke(conn, &proof, now)?;
            let resource = identify_resource(conn, &ctx, &query.resource)?;
            if query.supplied_request_id
                && lookup_invocation_replay(conn, ctx.caller.principal_id, query.request_id)?
                    .is_some()
            {
                return Ok(None);
            }
            if !reader.execution.is_accepting() {
                return if query.supplied_request_id {
                    Ok(None)
                } else {
                    Err(PreflightError::Domain(ApiError::overloaded()))
                };
            }
            let candidate = resolve_candidate(conn, &ctx, &reader, resource, &query)?;
            let envelope = candidate
                .account
                .as_ref()
                .map(|account| load_account_secret(conn, account))
                .transpose();
            Ok(Some((candidate, envelope)))
        })
        .await;
    let (candidate, envelope) = match candidate {
        Ok(Some(found)) => found,
        Ok(None) => return Ok(None),
        Err(PreflightError::Storage(error)) => return Err(error.into()),
        Err(PreflightError::Domain(error)) => {
            if !input.supplied_request_id {
                return Err(error);
            }
            // A durable replay may have appeared since this read snapshot.
            // Treat the writer as the authority when the caller supplied a request_id.
            return Ok(None);
        }
    };
    let supplied_request_id = input.supplied_request_id;
    let state = state.clone();
    let (candidate, prepared) = tokio::task::spawn_blocking(move || {
        let id = ExecutionId::new();
        let prepared = envelope.and_then(|envelope| {
            candidate.prepare(
                &state,
                id,
                principal_id,
                &input.arguments,
                envelope.as_deref(),
            )
        });
        (candidate, prepared)
    })
    .await
    .map_err(|_| ApiError::internal())?;
    if !supplied_request_id {
        let prepared = prepared?;
        return Ok(Some((candidate, Ok(prepared))));
    }
    Ok(Some((candidate, prepared)))
}

enum Admission {
    Reprepare,
    Execution(Box<AdmittedWrite>),
}

struct AdmittedWrite {
    outcome: InvokeOutcome,
    wait_ms: u64,
    caller_context: AuthContext,
    route_edition: Option<(ProfileId, u64)>,
}

fn admit(
    tx: &mut WriteTx<'_>,
    state: AppState,
    caller: &AuthenticatedApi,
    input: &InvokeInput,
    preparation: Option<(Candidate, ApiResult<Prepared>)>,
    runtime: tokio::runtime::Handle,
) -> Result<Admission, WriteTxError<ApiError>> {
    let ctx = refresh_invoke(tx.conn(), &caller.credential, tx.now_ms())?;
    let resource = identify_resource(tx.conn(), &ctx, &input.resource)?;
    let route_edition = if let Some(options) = input.mcp {
        let InvokeResource::Profile {
            profile_id,
            version,
        } = resource
        else {
            return Err(ApiError::internal().into());
        };
        if options.route.profile_id != profile_id
            || options.route.active_version(tx.conn(), &ctx)? != version.get()
        {
            return Err(ApiError::not_found().into());
        }
        Some((profile_id, version.get()))
    } else {
        None
    };
    if let Some(recorded) =
        tx.lookup_invocation_replay(ctx.caller.principal_id, input.request_id)?
    {
        return replay(tx, ctx, resource, &recorded, input, route_edition);
    }
    let current = resolve_candidate(tx.conn(), &ctx, &state, resource, input)?;
    let Some((previous, prepared)) = preparation else {
        return Ok(Admission::Reprepare);
    };
    if !current.matches(&previous) {
        return Ok(Admission::Reprepare);
    }
    let prepared = prepared?;
    let wait_ms = input.wait_for(current.binding.as_ref());
    let reservation = current.register_dispatch(tx, &state, &ctx, &prepared)?;
    let write = current.execution_write(tx.now_ms(), &state, &ctx, input, prepared.execution_id);
    let deadline_at_ms = write.deadline_at_ms;
    let outcome = tx.insert_execution(write).map_err(write_error)?;
    match prepared.dispatch {
        Dispatch::Node(request) => {
            current.send_to_node(tx, state.bridge, *request);
        }
        Dispatch::Upstream(mut request) => {
            let Some(reservation) = reservation else {
                return Err(WriteTxError::InvalidDatabase(
                    "upstream reservation missing",
                ));
            };
            let timeout = current.runtime.min(std::time::Duration::from_millis(
                state.config.upstream_hard_timeout_ms,
            ));
            let principal_id = ctx.caller.principal_id;
            request.permit = Some(current.upstream_permit(&state, caller, &ctx, input)?);
            tx.on_commit(move || {
                runtime.spawn(super::results::run_upstream(
                    state,
                    *request,
                    reservation,
                    principal_id,
                    timeout,
                    deadline_at_ms,
                ));
            });
        }
    }
    Ok(Admission::Execution(Box::new(AdmittedWrite {
        outcome,
        wait_ms,
        caller_context: ctx,
        route_edition,
    })))
}

fn replay(
    tx: &WriteTx<'_>,
    ctx: AuthContext,
    resource: InvokeResource,
    recorded: &RecordedInvocation,
    input: &InvokeInput,
    route_edition: Option<(ProfileId, u64)>,
) -> Result<Admission, WriteTxError<ApiError>> {
    let target = execution_auth_target(
        tx.conn(),
        recorded.caller_principal_id,
        recorded.profile_id,
        recorded.node_id,
    )?;
    match resource {
        InvokeResource::Profile { profile_id, .. } => {
            authorize_profile_invoke_replay(&ctx, Some(profile_id), &target)?;
            if let Resource::Profile {
                edition: Some(requested),
                ..
            } = &input.resource
                && recorded.profile_version != Some(requested.get())
            {
                return Err(ApiError::conflict(code::REQUEST_ID_CONFLICT).into());
            }
        }
        InvokeResource::ToolTest { .. } => {
            authorize_admin(&ctx)?;
            authorize_execution_access(&ctx, Some(&target), ExecutionAccess::ReadMetadata)?;
        }
    }
    let outcome = tx
        .verify_invocation_replay(
            recorded,
            &InvokeReplayInput {
                resource,
                public_name: &input.public_name,
                requested_target: input.target.as_deref(),
                arguments: &input.digest,
            },
        )
        .map_err(write_error)?;
    if input.mcp.is_some_and(|options| options.direct_call) {
        let available = outcome
            .replayed_binding
            .as_ref()
            .is_some_and(|(mode, binding)| allows_direct(*mode, binding));
        if !available {
            return Err(ApiError::not_found().into());
        }
    }
    let wait_ms = if outcome.snapshot.state.is_terminal() {
        0
    } else {
        input.wait_for(
            outcome
                .replayed_binding
                .as_ref()
                .map(|(_, binding)| binding),
        )
    };
    Ok(Admission::Execution(Box::new(AdmittedWrite {
        outcome,
        wait_ms,
        caller_context: ctx,
        route_edition,
    })))
}

pub(super) fn allows_direct(mode: DiscoveryMode, binding: &ProfileToolBinding) -> bool {
    match mode {
        DiscoveryMode::Full => true,
        DiscoveryMode::Curated => binding.curated_featured,
        DiscoveryMode::Search => false,
    }
}

fn identify_resource(
    conn: &Connection,
    ctx: &AuthContext,
    resource: &Resource,
) -> ApiResult<InvokeResource> {
    match resource {
        Resource::Profile { slug, edition } => {
            let Some((profile_id, current)) = published_profile(conn, slug)? else {
                check_profile_invoke_metadata(ctx, None, None)?;
                return Err(ApiError::not_found());
            };
            Ok(InvokeResource::Profile {
                profile_id,
                version: edition.unwrap_or(current),
            })
        }
        Resource::Tool { slug, version } => {
            authorize_admin(ctx)?;
            let (tool_id, current): (_, u64) = conn
                .prepare_cached("SELECT tool_id, current_version FROM tools WHERE slug = ?1")?
                .query_row([slug], |row| Ok((id(row, 0)?, row.get(1)?)))
                .optional()?
                .ok_or_else(ApiError::not_found)?;
            let current = NonZeroU64::new(current).ok_or_else(ApiError::internal)?;
            Ok(InvokeResource::ToolTest {
                tool_id,
                resolved_version: version.unwrap_or(current),
                requested_version: *version,
            })
        }
    }
}

pub(crate) fn published_profile(
    conn: &Connection,
    slug: &str,
) -> ApiResult<Option<(efferian_protocol::ProfileId, NonZeroU64)>> {
    let published: Option<(_, u64)> = conn
        .prepare_cached(
            "SELECT profile_id, published_version FROM profiles
         WHERE slug = ?1 AND disabled_at_ms IS NULL AND published_version > 0",
        )?
        .query_row([slug], |row| Ok((id(row, 0)?, row.get(1)?)))
        .optional()?;
    published
        .map(|(profile_id, version)| {
            let version = NonZeroU64::new(version).ok_or_else(ApiError::internal)?;
            Ok((profile_id, version))
        })
        .transpose()
}

pub(super) fn invalid_arguments() -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, code::INVALID_ARGUMENTS)
}

fn write_error(error: WriteTxError<InvokeWriteError>) -> WriteTxError<ApiError> {
    match error {
        WriteTxError::Domain(InvokeWriteError::RequestIdConflict) => {
            ApiError::conflict(code::REQUEST_ID_CONFLICT).into()
        }
        WriteTxError::Domain(InvokeWriteError::BindingUnavailable) => ApiError::not_found().into(),
        WriteTxError::Domain(_) => ApiError::internal().into(),
        WriteTxError::StoragePressure => WriteTxError::StoragePressure,
        WriteTxError::LastAdmin => WriteTxError::LastAdmin,
        WriteTxError::InvalidDatabase(message) => WriteTxError::InvalidDatabase(message),
        WriteTxError::Sqlite(error) => WriteTxError::Sqlite(error),
    }
}
