use efferian_authz::{AuthContext, authorize_node_revoke_or_delete};
use efferian_protocol::{HistoryId, NodeId, TargetSelector, error_codes};
use rusqlite::Connection;

use crate::http::{
    ApiError, ApiResult, OperatorScope, point_missing, require_unrestricted_operator,
};
use crate::node_bridge::{NodeDispatcher, NodeLiveStatus};
use crate::storage::access_revision;

use super::stored_node;

fn in_use() -> ApiError {
    ApiError::conflict(error_codes::RESOURCE_IN_USE)
}

#[derive(PartialEq, Eq)]
pub(super) struct Revocation {
    node_id: NodeId,
    history_id: HistoryId,
    session_epoch: i64,
    revoked_at_ms: i64,
    access_revision: u64,
}

impl Revocation {
    /// All checks here are indexed and are repeated by the writer.
    pub(super) fn check(
        conn: &Connection,
        ctx: &AuthContext,
        bridge: &dyn NodeDispatcher,
        node_id: NodeId,
        history_id: HistoryId,
    ) -> ApiResult<Self> {
        require_unrestricted_operator(ctx, OperatorScope::NodeOperator)?;
        let stored = stored_node(conn, node_id)?.ok_or_else(|| point_missing(ctx, true))?;
        authorize_node_revoke_or_delete(ctx, &stored.target)?;
        stored.require_history(history_id)?;
        let revoked_at_ms = stored.revoked_at_ms.ok_or_else(in_use)?;
        if bridge.live_status(node_id) != NodeLiveStatus::Offline {
            return Err(in_use());
        }
        let referenced: bool = conn
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM grants WHERE node_id = ?1)
                     OR EXISTS(SELECT 1 FROM executions WHERE node_id = ?1)",
            )?
            .query_row([node_id.to_string()], |row| row.get(0))?;
        if referenced {
            return Err(in_use());
        }
        Ok(Self {
            node_id,
            history_id,
            session_epoch: stored.session_epoch,
            revoked_at_ms,
            access_revision: access_revision(conn)?,
        })
    }

    /// Scan only on the read pool. Disabled tools still own their targets.
    pub(super) fn check_revisions(&self, conn: &Connection) -> ApiResult<()> {
        let mut revisions = conn.prepare_cached(
            "SELECT is_upstream,
                    valid_json,
                    CASE WHEN valid_json THEN definition_json -> '$.spec.kind' END,
                    CASE WHEN valid_json THEN definition_json -> '$.spec.target_selector' END
             FROM (
                 SELECT upstream_id IS NOT NULL AS is_upstream,
                        json_valid(definition_json) AS valid_json,
                        definition_json
                 FROM tool_revisions
             )",
        )?;
        let mut rows = revisions.query([])?;
        while let Some(row) = rows.next()? {
            let is_upstream: bool = row.get(0)?;
            let valid_json: bool = row.get(1)?;
            if !valid_json {
                return Err(in_use());
            }
            let kind_json: Option<String> = row.get(2)?;
            let selector_json: Option<String> = row.get(3)?;
            if is_upstream
                && kind_json.as_deref() == Some("\"upstream_ref\"")
                && selector_json.is_none()
            {
                continue;
            }
            let Some(raw_selector) = selector_json else {
                return Err(in_use());
            };
            let selector: TargetSelector =
                serde_json::from_str(&raw_selector).map_err(|_| in_use())?;
            let TargetSelector::Fixed { node_ids } = &selector else {
                return Err(in_use());
            };
            if selector.validate().is_err() || node_ids.contains(&self.node_id) {
                return Err(in_use());
            }
        }
        Ok(())
    }
}
