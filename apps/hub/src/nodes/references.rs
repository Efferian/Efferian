use efferian_authz::{AuthContext, authorize_node_revoke_or_delete};
use efferian_protocol::{
    HistoryId, MAX_TOOL_DEFINITION_BYTES, NodeId, TargetSelector, ToolKind, error_codes,
};
use rusqlite::{Connection, params, types::ValueRef};
use serde::{Deserialize, Deserializer};

use crate::http::{
    ApiError, ApiResult, OperatorScope, point_missing, require_unrestricted_operator,
};
use crate::node_bridge::{NodeDispatcher, NodeLiveStatus};
use crate::storage::{WriteTxError, access_revision};

use super::stored_node;

fn in_use() -> ApiError {
    ApiError::conflict(error_codes::RESOURCE_IN_USE)
}

fn deserialize_present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// Narrow strict projection of a stored `tool_revisions.definition_json` row.
/// Rejects JSON arrays, explicit `null` `target_selector`, and duplicate
/// `spec`/`kind`/`target_selector` keys while ignoring unrelated fields.
#[derive(Deserialize)]
struct RevisionSpecProjection {
    kind: ToolKind,
    #[serde(default, deserialize_with = "deserialize_present")]
    target_selector: Option<TargetSelector>,
}

#[derive(Deserialize)]
struct RevisionDefinitionProjection {
    #[serde(deserialize_with = "efferian_protocol::deserialize_object")]
    spec: RevisionSpecProjection,
}

fn parse_revision_spec(raw: &[u8]) -> Result<RevisionSpecProjection, ()> {
    let text = std::str::from_utf8(raw).map_err(|_| ())?;
    let mut decoder = serde_json::Deserializer::from_str(text);
    let projected: RevisionDefinitionProjection =
        efferian_protocol::deserialize_object(&mut decoder).map_err(|_| ())?;
    decoder.end().map_err(|_| ())?;
    Ok(projected.spec)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Revocation {
    node_id: NodeId,
    history_id: HistoryId,
    session_epoch: i64,
    revoked_at_ms: i64,
    access_revision: u64,
}

pub(super) struct RevisionPageRow {
    is_upstream: bool,
    raw: Option<Vec<u8>>,
}

impl Revocation {
    /// All checks here are indexed and are repeated by the writer.
    pub(super) fn check(
        conn: &Connection,
        ctx: &AuthContext,
        bridge: &dyn NodeDispatcher,
        node_id: NodeId,
        history_id: HistoryId,
    ) -> Result<Self, WriteTxError<ApiError>> {
        require_unrestricted_operator(ctx, OperatorScope::NodeOperator)
            .map_err(WriteTxError::Domain)?;
        let stored = stored_node(conn, node_id)?
            .ok_or_else(|| WriteTxError::Domain(point_missing(ctx, true)))?;
        authorize_node_revoke_or_delete(ctx, &stored.target)?;
        stored
            .require_history(history_id)
            .map_err(WriteTxError::Domain)?;
        let revoked_at_ms = stored
            .revoked_at_ms
            .ok_or_else(|| WriteTxError::Domain(in_use()))?;
        if bridge.live_status(node_id) != NodeLiveStatus::Offline {
            return Err(WriteTxError::Domain(in_use()));
        }
        let referenced: bool = conn
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM grants WHERE node_id = ?1)
                     OR EXISTS(SELECT 1 FROM executions WHERE node_id = ?1)",
            )?
            .query_row([node_id.to_string()], |row| row.get(0))?;
        if referenced {
            return Err(WriteTxError::Domain(in_use()));
        }
        Ok(Self {
            node_id,
            history_id,
            session_epoch: stored.session_epoch,
            revoked_at_ms,
            access_revision: access_revision(conn)?,
        })
    }

    /// Read at most one bounded page (`<= 512 KiB`, `<= 64` rows) of raw
    /// `tool_revisions.definition_json` rows on `ReadPool` with zero JSON
    /// parsing. Returns `(rows, next_after_rowid)`.
    pub(super) fn read_revision_page(
        conn: &Connection,
        after_rowid: i64,
    ) -> ApiResult<(Vec<RevisionPageRow>, Option<i64>)> {
        const PAGE_ROWS: i64 = 64;
        const PAGE_BYTES: usize = 512 * 1024;

        let mut stmt = conn.prepare_cached(
            "SELECT rowid, upstream_id IS NOT NULL,
                    CASE WHEN octet_length(definition_json) <= ?2 THEN definition_json END
             FROM tool_revisions
             WHERE rowid > ?1
             ORDER BY rowid
             LIMIT ?3",
        )?;
        let mut rows = stmt.query(params![after_rowid, MAX_TOOL_DEFINITION_BYTES, PAGE_ROWS])?;
        let mut page = Vec::new();
        let mut page_bytes = 0usize;
        let mut last_rowid = None;
        let mut reached_limit = false;
        while let Some(row) = rows.next()? {
            let rowid: i64 = row.get(0)?;
            let is_upstream: bool = row.get(1)?;
            let raw_slice = match row.get_ref(2)? {
                ValueRef::Text(bytes) => Some(bytes),
                _ => None,
            };
            let len = raw_slice.map_or(0, <[u8]>::len);
            if !page.is_empty() && page_bytes.saturating_add(len) > PAGE_BYTES {
                reached_limit = true;
                break;
            }
            page_bytes = page_bytes.saturating_add(len);
            last_rowid = Some(rowid);
            page.push(RevisionPageRow {
                is_upstream,
                raw: raw_slice.map(<[u8]>::to_vec),
            });
        }
        let next = if reached_limit || page.len() == PAGE_ROWS as usize {
            last_rowid
        } else {
            None
        };
        Ok((page, next))
    }

    /// Parse and check one page of revisions off `ReadPool` (on `cpu_offload`).
    /// Disabled tools still own their targets.
    pub(super) fn check_revision_page(
        node_id: NodeId,
        page: Vec<RevisionPageRow>,
    ) -> ApiResult<()> {
        for RevisionPageRow { is_upstream, raw } in page {
            let raw = raw.ok_or_else(in_use)?;
            let spec = parse_revision_spec(&raw).map_err(|()| in_use())?;
            if is_upstream {
                if spec.kind != ToolKind::UpstreamRef || spec.target_selector.is_some() {
                    return Err(in_use());
                }
                continue;
            }
            if spec.kind == ToolKind::UpstreamRef {
                return Err(in_use());
            }
            let Some(selector) = spec.target_selector else {
                return Err(in_use());
            };
            let TargetSelector::Fixed { node_ids } = &selector else {
                return Err(in_use());
            };
            if selector.validate().is_err() || node_ids.contains(&node_id) {
                return Err(in_use());
            }
        }
        Ok(())
    }
}
