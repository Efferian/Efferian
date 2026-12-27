use efferian_protocol::{TargetSelector, ToolDefinition};
use rusqlite::Connection;

use crate::node_bridge::{NodeDispatcher, NodeLiveStatus};
use crate::storage::{StorageError, json};

use super::StoredNode;

pub(super) fn node_in_use(
    conn: &Connection,
    bridge: &dyn NodeDispatcher,
    node: &StoredNode,
) -> Result<bool, StorageError> {
    let id = node.target.node_id;
    if node.revoked_at_ms.is_none() || bridge.live_status(id) != NodeLiveStatus::Offline {
        return Ok(true);
    }
    let referenced: bool = conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM grants WHERE node_id = ?1)
                 OR EXISTS(SELECT 1 FROM executions WHERE node_id = ?1)",
        )?
        .query_row([id.to_string()], |row| row.get(0))?;
    if referenced {
        return Ok(true);
    }

    // Every retained revision owns its exact targets, even when the tool is
    // disabled. An unresolved selector or unreadable definition blocks deletion.
    let mut revisions = conn.prepare_cached("SELECT definition_json FROM tool_revisions")?;
    let mut rows = revisions.query([])?;
    while let Some(row) = rows.next()? {
        let Ok(definition) = json::<ToolDefinition>(row, 0) else {
            return Ok(true);
        };
        if let Some(selector) = definition.spec.target_selector() {
            let TargetSelector::Fixed { node_ids } = selector else {
                return Ok(true);
            };
            if selector.validate().is_err() || node_ids.contains(&id) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
