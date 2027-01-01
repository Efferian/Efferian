//! Node inventory and credential lifecycle.

mod enrollment;
mod references;

use std::sync::Arc;

use axum::{Json, extract::State, http::StatusCode};
use efferian_authz::{
    NodeAuthTarget, NodeReadScope, authorize_node_list, authorize_node_read,
    authorize_node_revoke_or_delete,
};
use efferian_protocol::{
    ActorId, HistoryId, NodeId, PlatformOs, PrincipalId, ProblemDetails, error_codes,
};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::Serialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::http::{
    ApiCaller, ApiError, ApiPath, ApiQuery, ApiResult, AppState, EmptyBody, NodeOperatorCaller,
    OperatorScope, Page, PageQuery, PageScope, RouteGroups, point_missing, require_live,
    require_unrestricted_operator,
};
use crate::node_bridge::{BridgeCloseReason, NodeLiveStatus};
use crate::storage::{PriorityKind, WriteTxError, id, json, opt_id, optional_scalar};
use crate::vault::auth::refresh_api;

type NodeWriteResult<T> = Result<T, WriteTxError<ApiError>>;

const MAX_DELETE_RECHECKS: usize = 2;

pub(crate) fn routes() -> RouteGroups {
    RouteGroups {
        application: OpenApiRouter::new()
            .routes(routes!(list_nodes))
            .routes(routes!(get_node, delete_node)),
        control: OpenApiRouter::new().routes(routes!(revoke_node)),
        small_application: OpenApiRouter::new()
            .routes(routes!(enrollment::mint_enrollment))
            .routes(routes!(enrollment::mint_reenrollment)),
        enrollment_exchange: OpenApiRouter::new().routes(routes!(enrollment::exchange)),
        ..RouteGroups::default()
    }
}

#[derive(Serialize, ToSchema)]
struct NodeSummary {
    node_id: NodeId,
    name: String,
    tags: Vec<String>,
    managed_by_principal_id: Option<PrincipalId>,
    revoked_at_ms: Option<i64>,
    platform_os: Option<PlatformOs>,
    platform_arch: Option<String>,
    allowed_cwd_roots: Vec<String>,
    max_concurrent_executions: Option<u32>,
    last_connected_at_ms: Option<i64>,
    last_disconnected_at_ms: Option<i64>,
    created_at_ms: i64,
    updated_at_ms: i64,
    live_status: NodeLiveStatus,
}

macro_rules! select_node_summary {
    ($clause:literal) => {
        concat!(
            "SELECT n.node_id, n.name, n.tags_json, n.managed_by_principal_id, ",
            "n.revoked_at_ms, n.platform_os, n.platform_arch, n.allowed_cwd_roots_json, ",
            "n.max_concurrent_executions, n.last_connected_at_ms, n.last_disconnected_at_ms, ",
            "n.created_at_ms, n.updated_at_ms FROM nodes n ",
            $clause
        )
    };
}

impl NodeSummary {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            node_id: id(row, 0)?,
            name: row.get(1)?,
            tags: json(row, 2)?,
            managed_by_principal_id: opt_id(row, 3)?,
            revoked_at_ms: row.get(4)?,
            platform_os: optional_scalar(row, 5)?,
            platform_arch: row.get(6)?,
            allowed_cwd_roots: json(row, 7)?,
            max_concurrent_executions: row.get(8)?,
            last_connected_at_ms: row.get(9)?,
            last_disconnected_at_ms: row.get(10)?,
            created_at_ms: row.get(11)?,
            updated_at_ms: row.get(12)?,
            live_status: NodeLiveStatus::Offline,
        })
    }

    fn auth_target(&self) -> NodeAuthTarget {
        NodeAuthTarget {
            node_id: self.node_id,
            managed_by_principal_id: self.managed_by_principal_id,
        }
    }

    fn resolve_status(&mut self, state: &AppState) {
        if self.revoked_at_ms.is_none() {
            self.live_status = state.bridge.live_status(self.node_id);
        }
    }
}

struct StoredNode {
    target: NodeAuthTarget,
    name: String,
    revoked_at_ms: Option<i64>,
    session_epoch: i64,
    history_id: HistoryId,
}

impl StoredNode {
    fn require_history(&self, current: HistoryId) -> ApiResult<()> {
        if self.history_id != current {
            return Err(ApiError::conflict(error_codes::HISTORY_CHANGED));
        }
        Ok(())
    }
}

fn stored_node(conn: &Connection, node_id: NodeId) -> rusqlite::Result<Option<StoredNode>> {
    conn.prepare_cached(
        "SELECT name, managed_by_principal_id, revoked_at_ms, session_epoch, history_id FROM nodes
         WHERE node_id = ?1",
    )?
    .query_row([node_id.to_string()], |row| {
        Ok(StoredNode {
            target: NodeAuthTarget {
                node_id,
                managed_by_principal_id: opt_id(row, 1)?,
            },
            name: row.get(0)?,
            revoked_at_ms: row.get(2)?,
            session_epoch: row.get(3)?,
            history_id: id(row, 4)?,
        })
    })
    .optional()
}

#[utoipa::path(
    get, path = "/v1/nodes", tag = "Nodes",
    params(
        ("limit" = Option<u16>, Query, minimum = 1, maximum = 200, description = "Items per page, defaults to 50"),
        ("cursor" = Option<String>, Query, description = "Opaque continuation from this node list"),
    ),
    security(("api_bearer" = [])),
    responses((status = 200, description = "Visible nodes page", body = Page<NodeSummary>))
)]
async fn list_nodes(
    State(state): State<AppState>,
    ApiCaller(caller): ApiCaller,
    ApiQuery(query): ApiQuery<PageQuery>,
) -> ApiResult<Json<Page<NodeSummary>>> {
    let limit = query.checked_limit()?;
    let scope = PageScope::nodes(&state.storage);
    let clock = Arc::clone(&state.clock);
    let mut page = state
        .storage
        .read_snapshot(move |conn| -> ApiResult<_> {
            let ctx = refresh_api(conn, &caller.credential, clock.wall_now_ms())?;
            let visibility = authorize_node_list(&ctx)?;
            let page = scope.validate(&ctx, query.cursor.as_deref())?;
            let cursor = page.after_id();
            let rows = match visibility {
                NodeReadScope::All => conn
                    .prepare_cached(select_node_summary!(
                        "WHERE n.node_id > ?1 ORDER BY n.node_id LIMIT ?2"
                    ))?
                    .query_map(params![cursor, limit + 1], NodeSummary::from_row)?
                    .collect::<rusqlite::Result<Vec<_>>>()?,
                NodeReadScope::ManagedBy(manager) => conn
                    .prepare_cached(select_node_summary!(
                        "WHERE n.managed_by_principal_id = ?1 AND n.node_id > ?2 \
                         ORDER BY n.node_id LIMIT ?3"
                    ))?
                    .query_map(
                        params![manager.to_string(), cursor, limit + 1],
                        NodeSummary::from_row,
                    )?
                    .collect::<rusqlite::Result<Vec<_>>>()?,
                NodeReadScope::None => Vec::new(),
            };
            page.finish(rows, limit, |node| node.node_id)
        })
        .await?;
    for node in &mut page.items {
        node.resolve_status(&state);
    }
    Ok(Json(page))
}

#[utoipa::path(
    get, path = "/v1/nodes/{id}", tag = "Nodes",
    params(("id" = NodeId, Path, description = "Node ID")),
    security(("api_bearer" = [])),
    responses(
        (status = 200, description = "Node metadata and live status", body = NodeSummary),
        (status = 404, description = "Node does not exist", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn get_node(
    State(state): State<AppState>,
    ApiCaller(caller): ApiCaller,
    ApiPath(node_id): ApiPath<NodeId>,
) -> ApiResult<Json<NodeSummary>> {
    let clock = Arc::clone(&state.clock);
    let mut node = state
        .storage
        .read_snapshot(move |conn| -> ApiResult<_> {
            let ctx = refresh_api(conn, &caller.credential, clock.wall_now_ms())?;
            let node = conn
                .prepare_cached(select_node_summary!("WHERE n.node_id = ?1"))?
                .query_row([node_id.to_string()], NodeSummary::from_row)
                .optional()?
                .ok_or_else(|| point_missing(&ctx, false))?;
            authorize_node_read(&ctx, &node.auth_target())?;
            Ok(node)
        })
        .await?;
    node.resolve_status(&state);
    Ok(Json(node))
}

#[utoipa::path(
    post, path = "/v1/nodes/{id}/revoke", tag = "Nodes",
    params(("id" = NodeId, Path, description = "Node ID")),
    security(("api_bearer" = [])),
    responses(
        (status = 204, description = "Node revoked"),
        (status = 404, description = "Node does not exist", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn revoke_node(
    State(state): State<AppState>,
    NodeOperatorCaller(credential): NodeOperatorCaller,
    ApiPath(node_id): ApiPath<NodeId>,
    _body: EmptyBody,
) -> ApiResult<StatusCode> {
    state
        .storage
        .execute_priority(PriorityKind::RevokeNode, move |tx| -> NodeWriteResult<()> {
            require_live(tx)?;
            let ctx = refresh_api(tx.conn(), &credential, tx.now_ms())?;
            require_unrestricted_operator(&ctx, OperatorScope::NodeOperator)
                .map_err(WriteTxError::Domain)?;
            let stored = stored_node(tx.conn(), node_id)?
                .ok_or_else(|| WriteTxError::Domain(point_missing(&ctx, true)))?;
            authorize_node_revoke_or_delete(&ctx, &stored.target)?;
            stored
                .require_history(tx.history_id)
                .map_err(WriteTxError::Domain)?;
            let actor = ActorId::Principal(ctx.caller.principal_id);
            if let Some((node_id, epoch)) = tx.revoke_node(actor, node_id)? {
                tx.on_commit(move || {
                    state
                        .bridge
                        .close_session(node_id, epoch, BridgeCloseReason::NodeRevoked)
                });
            }
            Ok(())
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    delete, path = "/v1/nodes/{id}", tag = "Nodes",
    params(("id" = NodeId, Path, description = "Node ID")),
    security(("api_bearer" = [])),
    responses(
        (status = 204, description = "Node deleted"),
        (status = 404, description = "Node does not exist", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Node is active or still referenced", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn delete_node(
    State(state): State<AppState>,
    NodeOperatorCaller(caller_credential): NodeOperatorCaller,
    ApiPath(node_id): ApiPath<NodeId>,
    _body: EmptyBody,
) -> ApiResult<StatusCode> {
    enum NextPage {
        Page(
            crate::http::Held<Vec<references::RevisionPageRow>>,
            Option<i64>,
        ),
        Drifted,
    }

    let history_id = *state.storage.history_id();
    for _ in 0..=MAX_DELETE_RECHECKS {
        let permit = state.acquire_permit(&state.catalog_reads).await?;
        let credential = caller_credential.clone();
        let clock = Arc::clone(&state.clock);
        let bridge = Arc::clone(&state.bridge);
        let (proof, mut held_page, mut next_rowid) = state
            .storage
            .read_snapshot(move |conn| -> ApiResult<_> {
                let ctx = refresh_api(conn, &credential, clock.wall_now_ms())?;
                let proof = references::Revocation::check(
                    conn,
                    &ctx,
                    bridge.as_ref(),
                    node_id,
                    history_id,
                )?;
                let (page, next) = references::Revocation::read_revision_page(conn, 0)?;
                Ok((proof, crate::http::Held::new(page, permit), next))
            })
            .await?;

        let drifted = loop {
            let permit = if !held_page.value.is_empty() {
                state
                    .run_cpu(move || {
                        let (permit, page) = held_page.into_parts();
                        references::Revocation::check_revision_page(node_id, page)?;
                        Ok::<_, ApiError>(permit)
                    })
                    .await??
            } else {
                held_page.permit
            };
            let Some(after) = next_rowid else {
                drop(permit);
                break false;
            };
            if !state.is_accepting() {
                return Err(ApiError::overloaded());
            }
            let credential = caller_credential.clone();
            let clock = Arc::clone(&state.clock);
            let bridge = Arc::clone(&state.bridge);
            let step = state
                .storage
                .read_snapshot(move |conn| -> ApiResult<NextPage> {
                    let ctx = refresh_api(conn, &credential, clock.wall_now_ms())?;
                    let current = references::Revocation::check(
                        conn,
                        &ctx,
                        bridge.as_ref(),
                        node_id,
                        history_id,
                    )?;
                    if current != proof {
                        return Ok(NextPage::Drifted);
                    }
                    let (next_page, next) =
                        references::Revocation::read_revision_page(conn, after)?;
                    Ok(NextPage::Page(
                        crate::http::Held::new(next_page, permit),
                        next,
                    ))
                })
                .await?;
            match step {
                NextPage::Page(next_held, next) => {
                    held_page = next_held;
                    next_rowid = next;
                }
                NextPage::Drifted => break true,
            }
        };
        if drifted {
            continue;
        }
        let credential = caller_credential.clone();

        // Stage cannot add a reference to a continuously revoked registration.
        // Re-enrollment changes the epoch even if both revocations share a timestamp.
        let bridge = Arc::clone(&state.bridge);
        let bytes = size_of_val(&proof) + credential.verifier().len();
        let deleted = state
            .storage
            .execute_work(bytes, move |tx| -> NodeWriteResult<bool> {
                require_live(tx)?;
                let conn = tx.conn();
                let ctx = refresh_api(conn, &credential, tx.now_ms())?;
                let current = references::Revocation::check(
                    conn,
                    &ctx,
                    bridge.as_ref(),
                    node_id,
                    tx.history_id,
                )?;
                if current != proof {
                    return Ok(false);
                }
                conn.prepare_cached("DELETE FROM nodes WHERE node_id = ?1")?
                    .execute([node_id.to_string()])?;
                tx.bump_access_revision()?;
                Ok(true)
            })
            .await?;
        if deleted {
            return Ok(StatusCode::NO_CONTENT);
        }
    }
    Err(ApiError::overloaded())
}

#[cfg(test)]
mod tests;
