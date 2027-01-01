use std::collections::BTreeSet;

use efferian_authz::PrincipalView;
use efferian_protocol::{ActorId, Event, ExecutionId, GrantId, NodeId, PrincipalId, TokenId};
use rusqlite::{Connection, OptionalExtension, params};

use super::StorageError;
use super::actor::WriteTx;
use super::catalog::grant_bytes;
use super::events::{RevocationReason, RevocationSignal, id, json, opt_id, scalar};
use super::next_revision;

const LIVE_PRINCIPAL: &str = "SELECT p.disabled_at_ms FROM principals p
    JOIN hub_meta h ON h.id = 1
    WHERE p.principal_id = ?1 AND p.principal_id IS NOT h.gc_purging_principal_id";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrincipalLiveness {
    Missing,
    Disabled,
    Enabled,
}

/// A principal claimed by GC is logically absent, even while its rows are being removed.
pub fn principal_liveness(
    conn: &Connection,
    principal_id: PrincipalId,
) -> rusqlite::Result<PrincipalLiveness> {
    let mut stmt = conn.prepare_cached(LIVE_PRINCIPAL)?;
    match stmt
        .query_row([principal_id.to_string()], |row| {
            row.get::<_, Option<i64>>(0)
        })
        .optional()?
    {
        None => Ok(PrincipalLiveness::Missing),
        Some(Some(_)) => Ok(PrincipalLiveness::Disabled),
        Some(None) => Ok(PrincipalLiveness::Enabled),
    }
}

/// Decode the database projection used by authorization. Invalid persisted
/// tags, duplicates, IDs, or flags fail closed and never fall back to a default scope.
pub fn read_principal(
    conn: &Connection,
    principal_id: PrincipalId,
) -> Result<Option<PrincipalView>, StorageError> {
    let mut stmt = conn.prepare_cached(
        "SELECT p.principal_id, p.kind, p.owner_principal_id, p.managed_by_principal_id,
                p.inherit_owner_bindings, p.is_orchestrator, p.allowed_node_tags_json,
                p.observe_executions, p.disabled_at_ms
         FROM principals p JOIN hub_meta h ON h.id = 1
         WHERE p.principal_id = ?1 AND p.principal_id IS NOT h.gc_purging_principal_id",
    )?;
    let decoded = stmt
        .query_row([principal_id.to_string()], |row| {
            let raw_tags: Vec<String> = json(row, 6)?;
            Ok((
                PrincipalView {
                    principal_id: id(row, 0)?,
                    kind: scalar(row, 1)?,
                    owner_principal_id: opt_id(row, 2)?,
                    managed_by_principal_id: opt_id(row, 3)?,
                    inherit_owner_bindings: row.get(4)?,
                    is_orchestrator: row.get(5)?,
                    allowed_node_tags: BTreeSet::new(),
                    observe_executions: row.get(7)?,
                    disabled_at_ms: row.get(8)?,
                },
                raw_tags,
            ))
        })
        .optional()?;
    let Some((mut view, raw_tags)) = decoded else {
        return Ok(None);
    };
    let count = raw_tags.len();
    view.allowed_node_tags = raw_tags.into_iter().collect();
    if view.allowed_node_tags.len() != count {
        return Err(StorageError::InvalidDatabase(
            "duplicate principal node tags",
        ));
    }
    view.validate()
        .map_err(|_| StorageError::InvalidDatabase("invalid principal projection"))?;
    Ok(Some(view))
}

#[cfg(test)]
impl super::StorageHandle {
    pub(crate) async fn revoke_token(
        &self,
        actor: ActorId,
        token: TokenId,
    ) -> Result<bool, super::WriteError<std::convert::Infallible>> {
        self.execute_priority(super::actor::PriorityKind::RevokeToken, move |tx| {
            Ok(tx.revoke_token(actor, token)?)
        })
        .await
    }

    pub(crate) async fn disable_principal(
        &self,
        actor: ActorId,
        principal: PrincipalId,
    ) -> Result<Option<Vec<(NodeId, u64)>>, super::WriteError<std::convert::Infallible>> {
        self.execute_priority(super::actor::PriorityKind::DisablePrincipal, move |tx| {
            Ok(tx.disable_principal(actor, principal)?)
        })
        .await
    }

    pub(crate) async fn revoke_grant(
        &self,
        grant: GrantId,
    ) -> Result<bool, super::WriteError<std::convert::Infallible>> {
        self.execute_priority(super::actor::PriorityKind::RevokeGrant, move |tx| {
            Ok(tx.revoke_grant(grant)?)
        })
        .await
    }

    pub(crate) async fn revoke_node(
        &self,
        actor: ActorId,
        node: NodeId,
    ) -> Result<Option<(NodeId, u64)>, super::WriteError<std::convert::Infallible>> {
        self.execute_priority(super::actor::PriorityKind::RevokeNode, move |tx| {
            Ok(tx.revoke_node(actor, node)?)
        })
        .await
    }

    pub(crate) async fn cancel_execution(
        &self,
        execution: ExecutionId,
    ) -> Result<bool, super::WriteError<std::convert::Infallible>> {
        self.execute_priority(super::actor::PriorityKind::CancelExecution, move |tx| {
            Ok(tx.cancel_execution(execution)?)
        })
        .await
    }
}

/// Read from the same snapshot as the registration or grant being checked.
pub(crate) fn access_revision(conn: &Connection) -> rusqlite::Result<u64> {
    conn.prepare_cached("SELECT access_revision FROM hub_meta WHERE id = 1")?
        .query_row([], |row| row.get(0))
}

/// Shared by the writer and GC within the transaction that changes access.
pub(crate) fn bump_access_revision(conn: &Connection, now: i64) -> rusqlite::Result<i64> {
    let revision = i64::try_from(access_revision(conn)?)
        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(0, i64::MAX))?;
    let next = next_revision(revision)?;
    conn.prepare_cached(
        "UPDATE hub_meta SET access_revision = ?1, updated_at_ms = ?2 WHERE id = 1",
    )?
    .execute(params![next, now])?;
    Ok(next)
}

impl WriteTx<'_> {
    pub(crate) fn bump_access_revision(&self) -> Result<i64, StorageError> {
        Ok(bump_access_revision(self.conn(), self.now_ms())?)
    }

    pub(crate) fn revoke_token(
        &mut self,
        actor: ActorId,
        token: TokenId,
    ) -> Result<bool, StorageError> {
        let owner = {
            let mut stmt = self.conn().prepare_cached(
                "UPDATE auth_tokens SET revoked_at_ms = ?1
                 WHERE token_id = ?2 AND revoked_at_ms IS NULL
                   AND principal_id IS NOT (SELECT gc_purging_principal_id FROM hub_meta WHERE id = 1)
                 RETURNING principal_id",
            )?;
            stmt.query_row(params![self.now_ms(), token.to_string()], |row| id(row, 0))
                .optional()?
        };
        if let Some(owner) = owner {
            self.append_event(actor, Event::TokenRevoked(token))?;
            self.stage_revocation(RevocationSignal {
                reason: RevocationReason::TokenRevoked(token),
                affected_principals: vec![owner],
                affected_nodes: Vec::new(),
            });
            return Ok(true);
        }
        Ok(false)
    }

    /// Disable a principal and return the revoked session fences. Count the
    /// entire cascade as one change, even if it revokes multiple nodes.
    pub(crate) fn disable_principal(
        &mut self,
        actor: ActorId,
        principal: PrincipalId,
    ) -> Result<Option<Vec<(NodeId, u64)>>, StorageError> {
        let principal_id = principal.to_string();
        let kind: Option<String> = {
            let mut stmt = self.conn().prepare_cached(
                "UPDATE principals SET disabled_at_ms = ?1, updated_at_ms = ?1
                 WHERE principal_id = ?2 AND disabled_at_ms IS NULL
                   AND principal_id IS NOT (SELECT gc_purging_principal_id FROM hub_meta WHERE id = 1)
                 RETURNING kind",
            )?;
            stmt.query_row(params![self.now_ms(), &principal_id], |row| row.get(0))
                .optional()?
        };
        let Some(kind) = kind else {
            return Ok(None);
        };
        if kind == "admin" {
            require_global_admin(self.conn())?;
        }
        self.bump_access_revision()?;
        self.append_event(actor, Event::PrincipalRevoked(principal))?;

        {
            let mut stmt = self.conn().prepare_cached(
                "UPDATE node_enrollments SET revoked_at_ms = ?1
                 WHERE (created_by = ?2 OR managed_by_principal_id = ?2
                   OR target_node_id IN (SELECT node_id FROM nodes WHERE managed_by_principal_id = ?2))
                   AND history_id = ?3 AND consumed_at_ms IS NULL AND revoked_at_ms IS NULL",
            )?;
            stmt.execute(params![
                self.now_ms(),
                principal_id,
                self.history_id.to_string()
            ])?;
        }
        let mut revoked_nodes = {
            let mut stmt = self.conn().prepare_cached(
                "UPDATE nodes SET revoked_at_ms = ?1, updated_at_ms = ?1
                 WHERE managed_by_principal_id = ?2 AND history_id = ?3 AND revoked_at_ms IS NULL
                 RETURNING node_id, session_epoch",
            )?;
            stmt.query_map(
                params![self.now_ms(), principal_id, self.history_id.to_string()],
                |row| Ok((id::<NodeId>(row, 0)?, row.get::<_, u64>(1)?)),
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?
        };
        // SQLite does not guarantee a RETURNING order. Publish in node ID order.
        revoked_nodes.sort_unstable();
        for &(node, _) in &revoked_nodes {
            self.record_node_revocation(actor, node)?;
        }
        stage_cascade(
            self,
            principal,
            RevocationReason::PrincipalDisabled(principal),
            revoked_nodes.iter().map(|&(node, _)| node).collect(),
        )?;
        Ok(Some(revoked_nodes))
    }

    #[allow(dead_code, reason = "Grant management is not exposed yet")]
    pub(crate) fn revoke_grant(&mut self, grant: GrantId) -> Result<bool, StorageError> {
        let removed: Option<(PrincipalId, String, u64)> = {
            let mut stmt = self.conn().prepare_cached(concat!(
                "DELETE FROM grants WHERE grant_id = ?1
                   AND principal_id IS NOT (SELECT gc_purging_principal_id FROM hub_meta WHERE id = 1)
                 RETURNING principal_id, capability, ", grant_bytes!()
            ))?;
            stmt.query_row([grant.to_string()], |row| {
                Ok((id(row, 0)?, row.get(1)?, row.get(2)?))
            })
            .optional()?
        };
        if let Some((principal, capability, bytes)) = removed {
            if capability == "admin" {
                require_global_admin(self.conn())?;
            }
            self.catalog.release(bytes)?;
            self.bump_access_revision()?;
            let nodes = managed_nodes(self, principal)?;
            stage_cascade(
                self,
                principal,
                RevocationReason::GrantRevoked(grant),
                nodes,
            )?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Revoke the node and return its current epoch, including on repeat calls
    /// that only invalidate outstanding re-enrollment invitations.
    pub(crate) fn revoke_node(
        &mut self,
        actor: ActorId,
        node: NodeId,
    ) -> Result<Option<(NodeId, u64)>, StorageError> {
        let node_id = node.to_string();
        let now = self.now_ms();
        let history = self.history_id.to_string();
        let found = self.conn().prepare_cached(
            "SELECT revoked_at_ms, session_epoch FROM nodes WHERE node_id = ?1 AND history_id = ?2",
        )?.query_row(params![node_id, history], |row| {
            Ok((row.get::<_, Option<i64>>(0)?, row.get::<_, u64>(1)?))
        }).optional()?;
        let Some((revoked_at, epoch)) = found else {
            return Ok(None);
        };
        self.conn().prepare_cached(
            "UPDATE node_enrollments SET revoked_at_ms = ?1
             WHERE target_node_id = ?2 AND history_id = ?3 AND consumed_at_ms IS NULL AND revoked_at_ms IS NULL",
        )?.execute(params![now, node_id, history])?;
        if revoked_at.is_none() {
            self.conn()
                .prepare_cached(
                    "UPDATE nodes SET revoked_at_ms = ?1, updated_at_ms = ?1 WHERE node_id = ?2",
                )?
                .execute(params![now, node_id])?;
            self.bump_access_revision()?;
            self.record_node_revocation(actor, node)?;
        }
        Ok(Some((node, epoch)))
    }

    fn record_node_revocation(&mut self, actor: ActorId, node: NodeId) -> Result<(), StorageError> {
        self.append_event(actor, Event::NodeRevoked(node))?;
        self.finish_revoked_node_executions(actor, node)
    }

    #[allow(dead_code, reason = "Execution control is not exposed yet")]
    pub(crate) fn cancel_execution(&self, execution: ExecutionId) -> Result<bool, StorageError> {
        let id = execution.to_string();
        let current = self
            .conn()
            .prepare_cached(
                "SELECT revision FROM executions WHERE execution_id = ?1 AND origin_history_id = ?2
             AND state IN ('accepted', 'running') AND cancel_requested_at_ms IS NULL",
            )?
            .query_row(params![id, self.history_id.to_string()], |row| row.get(0))
            .optional()?;
        let Some(revision) = current else {
            return Ok(false);
        };
        let mut stmt = self.conn().prepare_cached(
            "UPDATE executions SET cancel_requested_at_ms = ?1, revision = ?2 WHERE execution_id = ?3",
        )?;
        Ok(stmt.execute(params![self.now_ms(), next_revision(revision)?, id])? == 1)
    }

    /// Use in the same transaction that reduces a principal's permissions.
    pub(crate) fn principal_permissions_reduced(
        &mut self,
        principal: PrincipalId,
    ) -> Result<(), StorageError> {
        stage_cascade(
            self,
            principal,
            RevocationReason::PrincipalPermissionsReduced(principal),
            Vec::new(),
        )
    }
}

fn require_global_admin(conn: &Connection) -> Result<(), StorageError> {
    let mut stmt = conn.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM principals p JOIN grants g ON g.principal_id = p.principal_id
           JOIN hub_meta h ON h.id = 1
         WHERE p.kind = 'admin' AND p.disabled_at_ms IS NULL
           AND p.principal_id IS NOT h.gc_purging_principal_id
           AND g.capability = 'admin')",
    )?;
    if stmt.query_row([], |row| row.get(0))? {
        Ok(())
    } else {
        Err(StorageError::LastAdmin)
    }
}

fn managed_nodes(tx: &WriteTx<'_>, principal: PrincipalId) -> rusqlite::Result<Vec<NodeId>> {
    let mut nodes = tx.conn().prepare_cached(
        "SELECT node_id FROM nodes
         WHERE managed_by_principal_id = ?1 AND revoked_at_ms IS NULL AND history_id = ?2
         ORDER BY node_id",
    )?;
    nodes
        .query_map(
            params![principal.to_string(), tx.history_id.to_string()],
            |row| id(row, 0),
        )?
        .collect()
}

fn stage_cascade(
    tx: &mut WriteTx<'_>,
    principal: PrincipalId,
    reason: RevocationReason,
    affected_nodes: Vec<NodeId>,
) -> Result<(), StorageError> {
    let mut affected_principals = vec![principal];
    affected_principals.extend(related_agents(tx.conn(), principal)?);
    tx.stage_revocation(RevocationSignal {
        reason,
        affected_principals,
        affected_nodes,
    });
    Ok(())
}

fn related_agents(conn: &Connection, principal: PrincipalId) -> rusqlite::Result<Vec<PrincipalId>> {
    let mut agents = conn.prepare_cached(
        "SELECT p.principal_id FROM principals p JOIN hub_meta h ON h.id = 1
         WHERE p.kind = 'agent' AND p.principal_id != ?1 AND p.principal_id IS NOT h.gc_purging_principal_id
         AND (p.owner_principal_id = ?1 OR p.managed_by_principal_id = ?1) ORDER BY p.principal_id",
    )?;
    agents
        .query_map([principal.to_string()], |row| id(row, 0))?
        .collect()
}
