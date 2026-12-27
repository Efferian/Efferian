//! A prepared execution can only be sent by the writer, after its batch commits.

use std::sync::Arc;

use efferian_authz::authorize_admin;
use efferian_protocol::{
    BridgeCodecError, BridgeEnvelope, BridgeMessage, ExecuteReqPayload, ExecutionId,
    ExecutionState, HubId, NodeId, RequestKey, TokenId, encode_bridge_frame, error_codes as code,
};
use rusqlite::{Connection, params};
use zeroize::Zeroizing;

use super::NodeSendError;
use crate::{
    http::AppState,
    storage::{WriteTx, scalar},
    vault::auth::{CredentialError, VerifiedCredential, refresh_api},
};

/// Own both the exact encoded bytes and their routing facts. Construct outside
/// the writer so serialization errors precede admission and cannot look like
/// session backpressure. Sending consumes the only copy.
pub(crate) struct ExecuteFrame {
    pub(super) node_id: NodeId,
    pub(super) epoch: u64,
    pub(super) key: RequestKey,
    execution_id: ExecutionId,
    pub(super) bytes: Zeroizing<Vec<u8>>,
}

impl ExecuteFrame {
    pub(crate) fn new(
        node_id: NodeId,
        epoch: u64,
        request: ExecuteReqPayload,
    ) -> Result<Self, BridgeCodecError> {
        Ok(Self {
            node_id,
            epoch,
            key: request.request_key,
            execution_id: request.execution_id,
            bytes: encode_bridge_frame(&BridgeEnvelope {
                epoch,
                message: BridgeMessage::ExecuteReq(request),
            })?,
        })
    }

    pub(crate) fn len(&self) -> usize {
        self.bytes.len()
    }

    #[cfg(test)]
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) fn stage(
        self,
        tx: &mut WriteTx<'_>,
        state: &AppState,
        credential: VerifiedCredential<TokenId>,
    ) {
        let hub = tx.hub_id;
        let bridge = Arc::clone(&state.bridge);
        let shutdown = state.shutdown_receiver();
        tx.stage_dispatch(self.execution_id, move |conn, now| {
            let facts = self.committed(conn, hub, credential.id())?;
            if facts.state != ExecutionState::Accepted {
                return Ok(None);
            }
            if !facts.live {
                return Ok(Some(code::HUB_SHUTTING_DOWN));
            }
            if facts.cancelled {
                return Ok(Some(code::CANCELLED));
            }
            if facts.deadline <= now {
                return Ok(Some(code::DEADLINE_EXCEEDED));
            }
            match refresh_api(conn, &credential, now) {
                Ok(ctx)
                    if ctx.caller.principal_id == self.key.caller_principal_id
                        && authorize_admin(&ctx).is_ok() => {}
                Err(CredentialError::Storage(error)) => return Err(error),
                _ => return Ok(Some(code::FORBIDDEN)),
            }
            if !facts.tool_active {
                return Ok(Some(code::TOOL_DISABLED));
            }
            if !facts.account_current {
                return Ok(Some(code::REVISION_CONFLICT));
            }
            if !facts.node_active {
                return Ok(Some(code::NODE_REVOKED));
            }
            if !facts.same_session {
                return Ok(Some(code::NODE_DISCONNECTED_BEFORE_DISPATCH));
            }

            // Hold the read guard across the nonblocking send. AppState::stop
            // and the registry lock in begin_shutdown each fence the enqueue.
            let stopping = shutdown.borrow();
            if *stopping {
                return Ok(Some(code::HUB_SHUTTING_DOWN));
            }
            Ok(match bridge.try_send_execute(self) {
                Ok(()) => None,
                Err(NodeSendError::Closed) => Some(code::NODE_DISCONNECTED_BEFORE_DISPATCH),
                Err(NodeSendError::Full) => Some(code::NODE_WS_BACKPRESSURE),
                Err(NodeSendError::ShuttingDown) => Some(code::HUB_SHUTTING_DOWN),
            })
        });
    }

    fn committed(
        &self,
        conn: &Connection,
        hub: HubId,
        token: TokenId,
    ) -> rusqlite::Result<Committed> {
        // Only point reads. The immutable revision and frame were validated at
        // insertion. Check the mutable dependencies against that exact row.
        conn.prepare_cached(
            "SELECT e.state, h.mode='live' AND h.history_id=e.origin_history_id AND h.hub_id=?8,
                    e.cancel_requested_at_ms IS NOT NULL, e.deadline_at_ms,
                    t.disabled_at_ms IS NULL AND t.deleted_at_ms IS NULL
                      AND t.kind != 'upstream_ref' AND t.slug=e.public_name,
                    r.account_id IS e.account_id AND (e.account_id IS NULL OR
                      (a.visibility='shared' AND a.disabled_at_ms IS NULL AND a.upstream_id IS NULL
                       AND a.secret_version=e.credential_version
                       AND a.kind=CASE t.kind WHEN 'http' THEN 'http_auth'
                                   WHEN 'ssh' THEN 'ssh_key' ELSE 'secret_kv' END)),
                    n.revoked_at_ms IS NULL AND (n.managed_by_principal_id IS NULL OR EXISTS(
                      SELECT 1 FROM principals p WHERE p.principal_id=n.managed_by_principal_id
                        AND p.disabled_at_ms IS NULL AND p.principal_id IS NOT h.gc_purging_principal_id)),
                    n.history_id=e.origin_history_id AND n.session_epoch=e.node_session_epoch
             FROM executions e JOIN hub_meta h ON h.id=1
             JOIN tools t ON t.tool_id=e.tool_id
             JOIN tool_revisions r ON r.tool_id=e.tool_id AND r.version=e.tool_version
             JOIN nodes n ON n.node_id=e.node_id
             LEFT JOIN accounts a ON a.account_id=e.account_id
             WHERE e.execution_id=?1 AND e.invoke_kind='tool_test' AND e.origin_history_id=?2
               AND e.caller_principal_id=?3 AND e.request_id=?4 AND e.caller_token_id=?5
               AND e.node_id=?6 AND e.node_session_epoch=?7",
        )?.query_row(
            params![
                self.execution_id.to_string(),
                self.key.origin_history_id.to_string(),
                self.key.caller_principal_id.to_string(),
                self.key.request_id.canonical_str(),
                token.to_string(),
                self.node_id.to_string(),
                self.epoch,
                hub.to_string(),
            ],
            |row| Ok(Committed {
                state: scalar(row, 0)?,
                live: row.get(1)?,
                cancelled: row.get(2)?,
                deadline: row.get(3)?,
                tool_active: row.get(4)?,
                account_current: row.get(5)?,
                node_active: row.get(6)?,
                same_session: row.get(7)?,
            }),
        )
    }
}

struct Committed {
    state: ExecutionState,
    live: bool,
    cancelled: bool,
    deadline: i64,
    tool_active: bool,
    account_current: bool,
    node_active: bool,
    same_session: bool,
}
