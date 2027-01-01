use efferian_authz::{AuthContext, authorize_node_revoke_or_delete};
use efferian_protocol::{HistoryId, NodeId, TargetSelector, ToolKind, error_codes};
use rusqlite::{Connection, types::ValueRef};
use serde::{
    Deserialize, Deserializer,
    de::{self, IgnoredAny, MapAccess, Visitor},
};

use crate::http::{
    ApiError, ApiResult, OperatorScope, point_missing, require_unrestricted_operator,
};
use crate::node_bridge::{NodeDispatcher, NodeLiveStatus};
use crate::storage::{WriteTxError, access_revision};

use super::stored_node;

fn in_use() -> ApiError {
    ApiError::conflict(error_codes::RESOURCE_IN_USE)
}

/// Narrow strict projection of a stored `tool_revisions.definition_json` row.
/// Rejects duplicate `spec`, `kind`, and `target_selector` members while
/// skipping unrelated fields (`input_schema`, `args`, etc.) via `IgnoredAny`.
struct RevisionSpecProjection {
    kind: ToolKind,
    target_selector: Option<TargetSelector>,
}

impl<'de> Deserialize<'de> for RevisionSpecProjection {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SpecVisitor;

        impl<'de> Visitor<'de> for SpecVisitor {
            type Value = RevisionSpecProjection;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a tool spec object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut kind: Option<ToolKind> = None;
                let mut target_selector: Option<TargetSelector> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "kind" => {
                            if kind.is_some() {
                                return Err(de::Error::duplicate_field("kind"));
                            }
                            kind = Some(map.next_value()?);
                        }
                        "target_selector" => {
                            if target_selector.is_some() {
                                return Err(de::Error::duplicate_field("target_selector"));
                            }
                            target_selector = Some(map.next_value()?);
                        }
                        _ => {
                            let _: IgnoredAny = map.next_value()?;
                        }
                    }
                }
                let kind = kind.ok_or_else(|| de::Error::missing_field("kind"))?;
                Ok(RevisionSpecProjection {
                    kind,
                    target_selector,
                })
            }
        }

        deserializer.deserialize_map(SpecVisitor)
    }
}

struct RevisionDefinitionProjection {
    spec: RevisionSpecProjection,
}

impl<'de> Deserialize<'de> for RevisionDefinitionProjection {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RootVisitor;

        impl<'de> Visitor<'de> for RootVisitor {
            type Value = RevisionDefinitionProjection;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a tool definition object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut spec: Option<RevisionSpecProjection> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "spec" => {
                            if spec.is_some() {
                                return Err(de::Error::duplicate_field("spec"));
                            }
                            spec = Some(map.next_value()?);
                        }
                        _ => {
                            let _: IgnoredAny = map.next_value()?;
                        }
                    }
                }
                let spec = spec.ok_or_else(|| de::Error::missing_field("spec"))?;
                Ok(RevisionDefinitionProjection { spec })
            }
        }

        deserializer.deserialize_map(RootVisitor)
    }
}

fn parse_revision_spec(raw: &[u8]) -> Result<RevisionSpecProjection, ()> {
    let text = std::str::from_utf8(raw).map_err(|_| ())?;
    let mut decoder = serde_json::Deserializer::from_str(text);
    let projected = RevisionDefinitionProjection::deserialize(&mut decoder).map_err(|_| ())?;
    decoder.end().map_err(|_| ())?;
    Ok(projected.spec)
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
        match Self::check_tx(conn, ctx, bridge, node_id, history_id) {
            Ok(revocation) => Ok(revocation),
            Err(WriteTxError::Domain(error)) => Err(error),
            Err(WriteTxError::Sqlite(error)) => Err(error.into()),
            Err(_) => Err(ApiError::internal()),
        }
    }

    pub(super) fn check_tx(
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

    /// Scan only on the read pool. Disabled tools still own their targets.
    pub(super) fn check_revisions(&self, conn: &Connection) -> ApiResult<()> {
        let mut revisions = conn.prepare_cached(
            "SELECT upstream_id IS NOT NULL, definition_json FROM tool_revisions",
        )?;
        let mut rows = revisions.query([])?;
        while let Some(row) = rows.next()? {
            let is_upstream: bool = row.get(0)?;
            let raw = match row.get_ref(1)? {
                ValueRef::Text(bytes) | ValueRef::Blob(bytes) => bytes,
                _ => return Err(in_use()),
            };
            let spec = parse_revision_spec(raw).map_err(|()| in_use())?;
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
            if selector.validate().is_err() || node_ids.contains(&self.node_id) {
                return Err(in_use());
            }
        }
        Ok(())
    }
}
