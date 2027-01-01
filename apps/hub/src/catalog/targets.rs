use efferian_protocol::{MAX_FIXED_TARGET_NODES, NodeId, TargetSelector, ValidationError};
use rusqlite::{Connection, params};

use super::{conflict, invalid_input};
use crate::{
    http::{ApiError, ApiResult},
    storage::{WriteTxError, access_revision, id},
};

/// A tag without an explicit pin depends on all registrations, including
/// nodes missing from the result. Prove completeness with the access revision.
#[derive(Clone)]
pub(super) enum Selection {
    Explicit { tag: Option<String> },
    Expanded { tag: String, revision: u64 },
}

pub(super) fn validate_pinned_node_ids(pinned: &[NodeId]) -> ApiResult<Vec<NodeId>> {
    if !(1..=MAX_FIXED_TARGET_NODES).contains(&pinned.len()) {
        return Err(invalid_input("/candidate/pinned_node_ids")
            .with_validation_error(ValidationError::InvalidField("pinned_node_ids")));
    }
    let mut ids = pinned.to_vec();
    ids.sort_unstable();
    if ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(invalid_input("/candidate/pinned_node_ids")
            .with_validation_error(ValidationError::InvalidField("pinned_node_ids")));
    }
    Ok(ids)
}

impl Selection {
    pub(super) fn heap_bytes(&self) -> usize {
        match self {
            Self::Explicit { tag } => tag.as_ref().map_or(0, String::capacity),
            Self::Expanded { tag, .. } => tag.capacity(),
        }
    }

    /// Resolve target nodes against the snapshot. `pinned` must already have
    /// passed [`validate_pinned_node_ids`]. Preserves SQLite failures as
    /// `WriteTxError::Sqlite` (`500`) distinct from live conflicts (`Domain`).
    pub(super) fn resolve(
        conn: &Connection,
        selector: &TargetSelector,
        pinned: Option<Vec<NodeId>>,
    ) -> Result<(Vec<NodeId>, Self), WriteTxError<ApiError>> {
        let ids = match (selector, pinned) {
            (TargetSelector::Tag { tag }, None) => {
                let ids = expand(conn, tag)?;
                return Ok((
                    ids,
                    Self::Expanded {
                        tag: tag.clone(),
                        revision: access_revision(conn)?,
                    },
                ));
            }
            (TargetSelector::Fixed { node_ids }, None) => {
                let mut ids = node_ids.clone();
                ids.sort_unstable();
                ids
            }
            (_, Some(ids)) => {
                if let TargetSelector::Fixed { node_ids } = selector
                    && !ids.iter().all(|id| node_ids.contains(id))
                {
                    return Err(WriteTxError::Domain(conflict()));
                }
                ids
            }
        };
        let tag = match selector {
            TargetSelector::Tag { tag } => Some(tag.clone()),
            TargetSelector::Fixed { .. } => None,
        };
        check_nodes(conn, &ids, tag.as_deref())?;
        Ok((ids, Self::Explicit { tag }))
    }

    /// The writer only checks indexed members and the snapshot version.
    pub(super) fn current(
        &self,
        conn: &Connection,
        ids: &[NodeId],
    ) -> Result<bool, WriteTxError<ApiError>> {
        let tag = match self {
            Self::Explicit { tag } => tag.as_deref(),
            Self::Expanded { tag, revision } => {
                if access_revision(conn)? != *revision {
                    return Ok(false);
                }
                Some(tag.as_str())
            }
        };
        check_nodes(conn, ids, tag)?;
        Ok(true)
    }

    pub(super) fn refresh(self, conn: &Connection, ids: &[NodeId]) -> ApiResult<Self> {
        let Self::Expanded { tag, .. } = self else {
            return Err(ApiError::internal());
        };
        if expand(conn, &tag)? != ids {
            return Err(conflict());
        }
        Ok(Self::Expanded {
            tag,
            revision: access_revision(conn)?,
        })
    }
}

/// Read at most one row beyond the limit. Sort only after bounding the result.
fn expand(conn: &Connection, tag: &str) -> Result<Vec<NodeId>, WriteTxError<ApiError>> {
    let mut ids = conn
        .prepare_cached(
            "SELECT n.node_id FROM nodes n JOIN hub_meta h ON h.id = 1
         WHERE n.history_id = h.history_id AND n.revoked_at_ms IS NULL AND
               EXISTS (SELECT 1 FROM json_each(n.tags_json) WHERE value = ?1)
         LIMIT ?2",
        )?
        .query_map(params![tag, MAX_FIXED_TARGET_NODES + 1], |row| id(row, 0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if !(1..=MAX_FIXED_TARGET_NODES).contains(&ids.len()) {
        return Err(WriteTxError::Domain(conflict()));
    }
    ids.sort_unstable();
    Ok(ids)
}

pub(super) fn check_nodes(
    conn: &Connection,
    ids: &[NodeId],
    tag: Option<&str>,
) -> Result<(), WriteTxError<ApiError>> {
    let mut query = conn.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM nodes n JOIN hub_meta h ON h.id = 1
                       WHERE n.node_id = ?1 AND n.history_id = h.history_id
                         AND n.revoked_at_ms IS NULL AND (?2 IS NULL OR
                             EXISTS (SELECT 1 FROM json_each(n.tags_json) WHERE value = ?2)))",
    )?;
    let mut missing = false;
    for id in ids {
        let active: bool = query.query_row(params![id.to_string(), tag], |row| row.get(0))?;
        if !active {
            // Without a tag filter SQLite never parses `tags_json`, so an
            // early exit cannot mask a 500 corruption error on a later node.
            if tag.is_none() {
                return Err(WriteTxError::Domain(conflict()));
            }
            missing = true;
        }
    }
    if missing {
        return Err(WriteTxError::Domain(conflict()));
    }
    Ok(())
}
