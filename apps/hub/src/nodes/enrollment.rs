use std::collections::BTreeSet;
use std::sync::Arc;

use axum::{Json, extract::State, http::StatusCode};
use efferian_authz::{
    AuthContext, EnrollmentRequest, MAX_ORCHESTRATOR_ENROLLMENT_TTL_MS, OrchestratorLimits,
    authorize_admin, authorize_node_enrollment,
};
use efferian_protocol::{
    EnrollmentId, ExchangeEnrollment, HistoryId, HubId, NodeId, PrincipalId, ProblemDetails,
    SecretString, error_codes, validate_node_tag, validate_resource_name,
};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::http::{
    Admin, ApiError, ApiJson, ApiPath, ApiResult, AppState, EnrollmentCaller, NodeOperatorCaller,
    require_live,
};
use crate::node_bridge::{BridgeCloseReason, NodeDispatcher};
use crate::storage::{PrincipalLiveness, WriteTx, WriteTxError, principal_liveness};
use crate::vault::{
    IssuedCredential,
    auth::{CredentialError, EnrollmentRecord, recheck_enrollment, refresh_api},
};

use super::{NodeWriteResult, stored_node};

const DEFAULT_TTL_MS: i64 = MAX_ORCHESTRATOR_ENROLLMENT_TTL_MS;
const MAX_ENROLLMENT_TAGS: usize = 64;

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct MintEnrollment {
    target_node_name: String,
    #[serde(default)]
    #[schema(max_items = 64)]
    tags: Vec<String>,
    /// Time to live in milliseconds. Defaults to 900,000 for administrators. For orchestrators the
    /// default is the smaller of 900,000 and the configured `orchestrator_enrollment_ttl_ms` limit.
    #[schema(minimum = 1)]
    ttl_ms: Option<i64>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct MintReenrollment {
    #[schema(minimum = 1, default = 900000)]
    ttl_ms: Option<i64>,
}

#[derive(Serialize, ToSchema)]
pub(super) struct EnrollmentIssued {
    enrollment_id: EnrollmentId,
    hub_id: HubId,
    history_id: HistoryId,
    #[schema(value_type = String, format = Password)]
    enrollment_token: SecretString,
    expires_at_ms: i64,
}

#[derive(Serialize, ToSchema)]
pub(super) struct EnrollmentExchanged {
    hub_id: HubId,
    history_id: HistoryId,
    node_id: NodeId,
    #[schema(value_type = String, format = Password)]
    node_token: SecretString,
}

#[utoipa::path(
    post, path = "/v1/enrollment/tokens", tag = "Nodes",
    request_body = MintEnrollment,
    security(("api_bearer" = [])),
    responses(
        (status = 201, description = "One-time node enrollment ticket issued", body = EnrollmentIssued),
        (status = 409, description = "Node name is already active or pending ticket quota exceeded", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub(super) async fn mint_enrollment(
    State(state): State<AppState>,
    NodeOperatorCaller(credential): NodeOperatorCaller,
    ApiJson(input): ApiJson<MintEnrollment>,
) -> ApiResult<(StatusCode, Json<EnrollmentIssued>)> {
    validate_resource_name(&input.target_node_name).map_err(|_| ApiError::bad_input())?;
    if input.tags.len() > MAX_ENROLLMENT_TAGS {
        return Err(ApiError::bad_input());
    }
    let tags: BTreeSet<_> = input.tags.into_iter().collect();
    for tag in &tags {
        validate_node_tag(tag).map_err(|_| ApiError::bad_input())?;
    }
    let tags_json = serde_json::to_string(&tags).map_err(|_| ApiError::internal())?;
    let bytes = input.target_node_name.len()
        + tags_json.len()
        + tags.iter().map(String::len).sum::<usize>();
    let enrollment_id = EnrollmentId::new();
    let IssuedCredential {
        key_id,
        verifier,
        secret,
    } = state.vault.issue_enrollment(enrollment_id)?;
    let expires_at_ms = state
        .storage
        .execute_work(bytes, move |tx| -> NodeWriteResult<i64> {
            require_live(tx)?;
            let conn = tx.conn();
            let now = tx.now_ms();
            let ctx = refresh_api(conn, &credential, now)?;
            let policy = OrchestratorLimits {
                enrollment_ttl_ms: state.config.orchestrator_enrollment_ttl_ms,
                ..OrchestratorLimits::default()
            };
            let (manager, default_ttl) = if ctx.caller.is_orchestrator {
                (
                    Some(ctx.caller.principal_id),
                    DEFAULT_TTL_MS.min(policy.enrollment_ttl_ms),
                )
            } else {
                (None, DEFAULT_TTL_MS)
            };
            let ttl_ms = input.ttl_ms.unwrap_or(default_ttl);
            let expires_at_ms = expiry(now, ttl_ms)?;
            authorize_node_enrollment(
                &ctx,
                &EnrollmentRequest {
                    is_reenroll: false,
                    requested_tags: tags,
                    managed_by_principal_id: manager,
                    ttl_ms,
                },
                &policy,
            )?;
            require_available_name(conn, &input.target_node_name, None)?;
            insert_enrollment(
                tx,
                PendingEnrollment {
                    id: enrollment_id,
                    key_id,
                    verifier: verifier.as_str(),
                    target: EnrollmentTarget::Name {
                        name: input.target_node_name,
                        tags_json,
                        manager,
                    },
                    issuer: ctx.caller.principal_id,
                    created_at_ms: now,
                    expires_at_ms,
                },
                state.config.max_pending_enrollments_per_issuer,
            )?;
            Ok(expires_at_ms)
        })
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(EnrollmentIssued {
            enrollment_id,
            hub_id: *state.storage.hub_id(),
            history_id: *state.storage.history_id(),
            enrollment_token: secret,
            expires_at_ms,
        }),
    ))
}

#[utoipa::path(
    post, path = "/v1/nodes/{id}/reenroll-tokens", tag = "Nodes",
    params(("id" = NodeId, Path, description = "Node ID")),
    request_body = MintReenrollment,
    security(("api_bearer" = [])),
    responses(
        (status = 201, description = "One-time node re-enrollment ticket issued", body = EnrollmentIssued),
        (status = 404, description = "Node does not exist", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Node name is already active or pending ticket quota exceeded", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub(super) async fn mint_reenrollment(
    State(state): State<AppState>,
    Admin(credential): Admin,
    ApiPath(node_id): ApiPath<NodeId>,
    ApiJson(input): ApiJson<MintReenrollment>,
) -> ApiResult<(StatusCode, Json<EnrollmentIssued>)> {
    let enrollment_id = EnrollmentId::new();
    let IssuedCredential {
        key_id,
        verifier,
        secret,
    } = state.vault.issue_enrollment(enrollment_id)?;
    let expires_at_ms = state
        .storage
        .execute_work(0, move |tx| -> NodeWriteResult<i64> {
            require_live(tx)?;
            let conn = tx.conn();
            let now = tx.now_ms();
            let ctx = refresh_api(conn, &credential, now)?;
            let expires_at_ms = prepare_reenrollment(&ctx, input.ttl_ms)?;
            let node = stored_node(conn, node_id)?
                .ok_or_else(|| WriteTxError::Domain(ApiError::not_found()))?;
            node.require_history(tx.history_id)
                .map_err(WriteTxError::Domain)?;
            if let Some(manager) = node.target.managed_by_principal_id
                && principal_liveness(conn, manager)? != PrincipalLiveness::Enabled
            {
                return Err(WriteTxError::Domain(ApiError::new(
                    StatusCode::FORBIDDEN,
                    error_codes::MANAGED_BY_DISABLED,
                )));
            }
            require_available_name(conn, &node.name, Some(node_id))?;
            let created_at_ms = match node.revoked_at_ms {
                Some(revoked_at_ms) => revoked_at_ms
                    .checked_add(1)
                    .ok_or(WriteTxError::InvalidDatabase(
                        "node revocation timestamp overflow",
                    ))?
                    .max(now),
                None => now,
            };
            insert_enrollment(
                tx,
                PendingEnrollment {
                    id: enrollment_id,
                    key_id,
                    verifier: verifier.as_str(),
                    target: EnrollmentTarget::Id(node_id),
                    issuer: ctx.caller.principal_id,
                    created_at_ms,
                    expires_at_ms,
                },
                state.config.max_pending_enrollments_per_issuer,
            )?;
            Ok(expires_at_ms)
        })
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(EnrollmentIssued {
            enrollment_id,
            hub_id: *state.storage.hub_id(),
            history_id: *state.storage.history_id(),
            enrollment_token: secret,
            expires_at_ms,
        }),
    ))
}

fn prepare_reenrollment(ctx: &AuthContext, ttl_ms: Option<i64>) -> NodeWriteResult<i64> {
    authorize_admin(ctx)?;
    expiry(ctx.now_ms, ttl_ms.unwrap_or(DEFAULT_TTL_MS))
}

fn expiry(now_ms: i64, ttl_ms: i64) -> NodeWriteResult<i64> {
    now_ms
        .checked_add(ttl_ms)
        .filter(|expires_at_ms| *expires_at_ms > now_ms)
        .ok_or_else(|| WriteTxError::Domain(ApiError::bad_input()))
}

enum EnrollmentTarget {
    Name {
        name: String,
        tags_json: String,
        manager: Option<PrincipalId>,
    },
    Id(NodeId),
}

struct PendingEnrollment<'a> {
    id: EnrollmentId,
    key_id: u16,
    verifier: &'a str,
    target: EnrollmentTarget,
    issuer: PrincipalId,
    created_at_ms: i64,
    expires_at_ms: i64,
}

fn insert_enrollment(
    tx: &mut WriteTx<'_>,
    ticket: PendingEnrollment<'_>,
    limit: usize,
) -> NodeWriteResult<()> {
    let conn = tx.conn();
    let issuer = ticket.issuer.to_string();
    let count: usize = conn
        .prepare_cached(
            "SELECT count(*) FROM node_enrollments
             WHERE created_by = ?1 AND revoked_at_ms IS NULL AND consumed_at_ms IS NULL
               AND expires_at_ms > ?2",
        )?
        .query_row(params![issuer, tx.now_ms()], |row| row.get(0))?;
    if count >= limit {
        return Err(WriteTxError::Domain(ApiError::conflict(
            error_codes::QUOTA_EXCEEDED,
        )));
    }
    tx.check_hard_storage_pressure()?;
    let (name, node_id, tags, manager) = match ticket.target {
        EnrollmentTarget::Name {
            name,
            tags_json,
            manager,
        } => (
            Some(name),
            None,
            tags_json,
            manager.map(|id| id.to_string()),
        ),
        EnrollmentTarget::Id(id) => (None, Some(id.to_string()), "[]".to_owned(), None),
    };
    tx.conn().prepare_cached(
        "INSERT INTO node_enrollments
            (enrollment_id, key_id, verifier_hmac, target_node_name, target_node_id,
             tags_json, managed_by_principal_id, created_by, expires_at_ms, created_at_ms, history_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )?
    .execute(params![
        ticket.id.to_string(),
        ticket.key_id,
        ticket.verifier,
        name,
        node_id,
        tags,
        manager,
        issuer,
        ticket.expires_at_ms,
        ticket.created_at_ms,
        tx.history_id.to_string(),
    ])?;
    Ok(())
}

fn require_available_name(
    conn: &Connection,
    name: &str,
    except: Option<NodeId>,
) -> NodeWriteResult<()> {
    let taken: bool = conn
        .prepare_cached(
            "SELECT EXISTS(
                SELECT 1 FROM nodes WHERE name = ?1 AND revoked_at_ms IS NULL AND node_id IS NOT ?2
            )",
        )?
        .query_row(params![name, except.map(|id| id.to_string())], |row| {
            row.get(0)
        })?;
    if taken {
        return Err(WriteTxError::Domain(ApiError::conflict(
            error_codes::NODE_NAME_IN_USE,
        )));
    }
    Ok(())
}

#[utoipa::path(
    post, path = "/v1/enrollment/exchange", tag = "Nodes",
    request_body = ExchangeEnrollment,
    security(("enrollment_bearer" = [])),
    responses(
        (status = 200, description = "Node credential issued", body = EnrollmentExchanged),
        (status = 409, description = "Enrollment purpose or node ID differs (enrollment_target_mismatch), node name is active or node quota exceeded", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "While local shutdown pauses exchanges, the Hub returns overloaded with retryable=true before consuming the ticket.", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub(super) async fn exchange(
    State(state): State<AppState>,
    EnrollmentCaller(caller): EnrollmentCaller,
    ApiJson(intent): ApiJson<ExchangeEnrollment>,
) -> ApiResult<Json<EnrollmentExchanged>> {
    let (node_id, bytes) = match &caller.record {
        EnrollmentRecord::New { name, tags, .. } => {
            let bytes = name.len() + tags.iter().map(String::len).sum::<usize>();
            (NodeId::new(), bytes)
        }
        EnrollmentRecord::Reenroll { node_id } => (*node_id, 0),
    };
    let IssuedCredential {
        key_id,
        verifier,
        secret,
    } = state.vault.issue_node(node_id)?;
    state
        .storage
        .execute_exchange(bytes, move |tx| -> NodeWriteResult<()> {
            require_live(tx)?;
            let now = tx.now_ms();
            let record = recheck_enrollment(tx.conn(), &caller.credential, now)?;
            let target = match &record {
                EnrollmentRecord::New { .. } => ExchangeEnrollment::New,
                EnrollmentRecord::Reenroll { node_id } => ExchangeEnrollment::Rotate {
                    expected_node_id: *node_id,
                },
            };
            // Both the prepared credential and the caller's intent must still
            // point to this ticket's target before we spend the ticket.
            if record != caller.record || intent != target {
                return Err(WriteTxError::Domain(ApiError::conflict(
                    error_codes::ENROLLMENT_TARGET_MISMATCH,
                )));
            }
            tx.check_hard_storage_pressure()?;
            let consumed = tx
                .conn()
                .prepare_cached(
                    "UPDATE node_enrollments SET consumed_at_ms = ?1
                     WHERE enrollment_id = ?2 AND key_id = ?3 AND verifier_hmac = ?4
                       AND consumed_at_ms IS NULL AND revoked_at_ms IS NULL AND expires_at_ms > ?1",
                )?
                .execute(params![
                    now,
                    caller.credential.id().to_string(),
                    caller.credential.key_id(),
                    caller.credential.verifier()
                ])?;
            if consumed != 1 {
                return Err(CredentialError::Unauthenticated.into());
            }
            let limit = state.config.max_active_nodes_per_orchestrator;
            match record {
                EnrollmentRecord::New {
                    name,
                    tags,
                    managed_by,
                } => {
                    check_active_node_quota(tx.conn(), managed_by, limit)?;
                    let tags = serde_json::to_string(&tags)
                        .map_err(|_| WriteTxError::Domain(ApiError::internal()))?;
                    tx.conn()
                        .prepare_cached(
                            "INSERT INTO nodes
                            (node_id, name, key_id, credential_hmac, session_epoch, tags_json,
                             managed_by_principal_id, created_at_ms, updated_at_ms, history_id)
                         VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6, ?7, ?7, ?8)",
                        )?
                        .execute(params![
                            node_id.to_string(),
                            name,
                            key_id,
                            verifier.as_str(),
                            tags,
                            managed_by.map(|id| id.to_string()),
                            now,
                            tx.history_id.to_string()
                        ])
                        .map_err(classify_node_write)?;
                    tx.bump_access_revision()?;
                }
                EnrollmentRecord::Reenroll { node_id } => {
                    rotate(tx, state.bridge, node_id, key_id, verifier.as_str(), limit)?;
                }
            }
            Ok(())
        })
        .await?;
    Ok(Json(EnrollmentExchanged {
        hub_id: *state.storage.hub_id(),
        history_id: *state.storage.history_id(),
        node_id,
        node_token: secret,
    }))
}

fn rotate(
    tx: &mut WriteTx<'_>,
    bridge: Arc<dyn NodeDispatcher>,
    node_id: NodeId,
    key_id: u16,
    verifier: &str,
    limit: usize,
) -> NodeWriteResult<()> {
    let conn = tx.conn();
    let node = stored_node(conn, node_id)?.ok_or(CredentialError::Unauthenticated)?;
    node.require_history(tx.history_id)
        .map_err(WriteTxError::Domain)?;
    if node.revoked_at_ms.is_some() {
        check_active_node_quota(conn, node.target.managed_by_principal_id, limit)?;
    }
    let through_epoch = u64::try_from(node.session_epoch)
        .map_err(|_| WriteTxError::InvalidDatabase("invalid node session epoch"))?;
    let next_epoch = node
        .session_epoch
        .checked_add(1)
        .ok_or(WriteTxError::InvalidDatabase("node session epoch overflow"))?;
    conn.prepare_cached(
        "UPDATE nodes SET credential_hmac = ?1, key_id = ?2, revoked_at_ms = NULL,
                          session_epoch = ?3, updated_at_ms = ?4 WHERE node_id = ?5",
    )?
    .execute(params![
        verifier,
        key_id,
        next_epoch,
        tx.now_ms(),
        node_id.to_string()
    ])
    .map_err(classify_node_write)?;
    if node.revoked_at_ms.is_some() {
        tx.bump_access_revision()?;
    }
    tx.on_commit(move || {
        bridge.close_session(node_id, through_epoch, BridgeCloseReason::Superseded)
    });
    Ok(())
}

fn check_active_node_quota(
    conn: &Connection,
    manager: Option<PrincipalId>,
    limit: usize,
) -> NodeWriteResult<()> {
    if let Some(manager) = manager {
        let count: usize = conn
            .prepare_cached(
                "SELECT count(*) FROM nodes
                 WHERE managed_by_principal_id = ?1 AND revoked_at_ms IS NULL",
            )?
            .query_row([manager.to_string()], |row| row.get(0))?;
        if count >= limit {
            return Err(WriteTxError::Domain(ApiError::conflict(
                error_codes::QUOTA_EXCEEDED,
            )));
        }
    }
    Ok(())
}

fn classify_node_write(error: rusqlite::Error) -> WriteTxError<ApiError> {
    if let rusqlite::Error::SqliteFailure(code, Some(message)) = &error
        && code.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE
        && message == "UNIQUE constraint failed: nodes.name"
    {
        return WriteTxError::Domain(ApiError::conflict(error_codes::NODE_NAME_IN_USE));
    }
    error.into()
}
