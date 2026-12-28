use std::{collections::HashSet, convert::Infallible};

use efferian_protocol::{
    ActorId, EditionId, Event, ExecuteAckPayload, ExecutionEventPayload, ExecutionId,
    ExecutionState, ExecutionSummary, HistoryId, HubMode, NodeId, ProfileId, RequestKey,
    ResultLossReason, ResultStatus, RosterSyncPayload, TerminalExecutionState, ToolId,
    error_codes as code,
};
use rusqlite::{Connection, OptionalExtension, Row, params};

use super::super::actor::{ExecutionSnapshot, WriteTx, WriteTxError};
use super::super::events::{id, insert_event, json_write_error, opt_id, scalar, scalar_text};
use super::super::maintenance::storage_pressure_with_reserve;
use super::super::{StorageError, StoragePressure, WriteError, next_revision};
use super::{InvalidReceipt, PreparedReceipt, ReceiptOutcome};

pub(crate) struct ReceiptTarget {
    id: ExecutionId,
    history: HistoryId,
    node: NodeId,
    profile: Option<ProfileId>,
    edition: Option<EditionId>,
    pub(crate) tool_id: ToolId,
    pub(crate) tool_version: i64,
    public_name: String,
    pub(crate) state: ExecutionState,
    revision: i64,
    started_or_created_at_ms: i64,
    late_receipt_seen: bool,
    dispatch_epoch: u64,
}

const NODE_FIELDS: &str = "execution_id, origin_history_id, node_id, profile_id, edition_id,
    tool_id, tool_version, public_name, state, revision, COALESCE(started_at_ms, created_at_ms),
    late_receipt_at_ms IS NOT NULL, node_session_epoch";

impl ReceiptTarget {
    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: id(row, 0)?,
            history: id(row, 1)?,
            node: id(row, 2)?,
            profile: opt_id(row, 3)?,
            edition: opt_id(row, 4)?,
            tool_id: id(row, 5)?,
            tool_version: row.get(6)?,
            public_name: row.get(7)?,
            state: scalar(row, 8)?,
            revision: row.get(9)?,
            started_or_created_at_ms: row.get(10)?,
            late_receipt_seen: row.get(11)?,
            dispatch_epoch: row.get(12)?,
        })
    }

    fn event(&self, state: ExecutionState, summary: &ExecutionSummary) -> ExecutionEventPayload {
        ExecutionEventPayload {
            execution_id: self.id,
            origin_history_id: self.history,
            state,
            profile_id: self.profile,
            edition_id: self.edition,
            tool_id: self.tool_id,
            public_name: self.public_name.clone(),
            node_id: Some(self.node),
            upstream_id: None,
            exit_code: summary.exit_code,
            error_code: summary.error_code.clone(),
            duration_ms: summary.duration_ms,
        }
    }

    fn duration_ms(&self, now_ms: i64) -> u64 {
        now_ms.saturating_sub(self.started_or_created_at_ms).max(0) as u64
    }
}

fn live_epoch(
    conn: &Connection,
    node: NodeId,
    history: HistoryId,
) -> Result<Option<u64>, StorageError> {
    Ok(conn.prepare_cached(
        "SELECT n.session_epoch FROM nodes n JOIN hub_meta h ON h.id = 1
         WHERE n.node_id = ?1 AND n.history_id = ?2 AND h.history_id = n.history_id
           AND h.mode = 'live' AND n.revoked_at_ms IS NULL AND n.session_epoch > 0
           AND (n.managed_by_principal_id IS NULL OR EXISTS(
               SELECT 1 FROM principals p WHERE p.principal_id = n.managed_by_principal_id
                 AND p.disabled_at_ms IS NULL AND p.principal_id IS NOT h.gc_purging_principal_id))",
    )?.query_row(params![node.to_string(), history.to_string()], |row| row.get(0)).optional()?)
}

/// Both the reader preparing the result and the writer committing it must prove
/// ownership in their own snapshot. A reconnect changes the delivery epoch, not
/// the execution's original dispatch epoch.
pub(crate) fn read_receipt_target(
    conn: &Connection,
    node_id: NodeId,
    frame_epoch: u64,
    execution_id: ExecutionId,
    key: RequestKey,
) -> Result<Option<ReceiptTarget>, StorageError> {
    if live_epoch(conn, node_id, key.origin_history_id)? != Some(frame_epoch) {
        return Ok(None);
    }
    let sql = format!(
        "SELECT {NODE_FIELDS} FROM executions
         WHERE execution_id = ?1 AND node_id = ?2 AND origin_history_id = ?3
           AND caller_principal_id = ?4 AND request_id = ?5"
    );
    Ok(conn
        .prepare_cached(&sql)?
        .query_row(
            params![
                execution_id.to_string(),
                node_id.to_string(),
                key.origin_history_id.to_string(),
                key.caller_principal_id.to_string(),
                key.request_id.canonical_str()
            ],
            ReceiptTarget::read,
        )
        .optional()?)
}

impl super::super::StorageHandle {
    pub(crate) async fn apply_execute_ack(
        &self,
        node_id: NodeId,
        frame_epoch: u64,
        ack: ExecuteAckPayload,
    ) -> Result<bool, WriteError<Infallible>> {
        self.execute_work(0, move |tx| {
            Ok(tx.apply_execute_ack(node_id, frame_epoch, ack.execution_id)?)
        })
        .await
    }
}

impl WriteTx<'_> {
    pub(super) fn active_node_epoch(&self, node_id: NodeId) -> Result<Option<u64>, StorageError> {
        if self.hub_mode != HubMode::Live {
            return Ok(None);
        }
        live_epoch(self.conn(), node_id, self.history_id)
    }

    fn apply_execute_ack(
        &mut self,
        node_id: NodeId,
        frame_epoch: u64,
        execution_id: ExecutionId,
    ) -> Result<bool, StorageError> {
        if self.dispatch_pending(execution_id)
            || self.active_node_epoch(node_id)? != Some(frame_epoch)
        {
            return Ok(false);
        }
        let sql = format!(
            "SELECT {NODE_FIELDS} FROM executions WHERE execution_id = ?1 AND node_id = ?2
             AND origin_history_id = ?3 AND state = 'accepted'"
        );
        let row = self
            .conn()
            .prepare_cached(&sql)?
            .query_row(
                params![
                    execution_id.to_string(),
                    node_id.to_string(),
                    self.history_id.to_string()
                ],
                ReceiptTarget::read,
            )
            .optional()?;
        let Some(row) = row else { return Ok(false) };
        self.start_accepted(&row)?;
        Ok(true)
    }

    fn start_accepted(&mut self, row: &ReceiptTarget) -> Result<(), StorageError> {
        self.conn()
            .prepare_cached(
                "UPDATE executions SET state = 'running', started_at_ms = ?1, revision = ?2
             WHERE execution_id = ?3",
            )?
            .execute(params![
                self.now_ms(),
                next_revision(row.revision)?,
                row.id.to_string()
            ])?;
        self.append_event(
            ActorId::Node(row.node),
            Event::ExecutionStarted(
                row.event(ExecutionState::Running, &ExecutionSummary::default()),
            ),
        )?;
        self.stage_waiter_update(
            row.id,
            ExecutionSnapshot {
                state: ExecutionState::Running,
                finished_at_ms: None,
            },
        );
        Ok(())
    }

    fn active_executions(&self, node: NodeId) -> Result<Vec<ReceiptTarget>, StorageError> {
        let sql = format!(
            "SELECT {NODE_FIELDS} FROM executions
             WHERE node_id = ?1 AND origin_history_id = ?2 AND state IN ('accepted', 'running')"
        );
        Ok(self
            .conn()
            .prepare_cached(&sql)?
            .query_map(
                params![node.to_string(), self.history_id.to_string()],
                ReceiptTarget::read,
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub(crate) fn reconcile_node(
        &mut self,
        node_id: NodeId,
        epoch: u64,
        effective_cap: usize,
        roster: RosterSyncPayload,
    ) -> Result<Option<Vec<ExecutionId>>, StorageError> {
        if self.active_node_epoch(node_id)? != Some(epoch) {
            return Ok(None);
        }
        self.conn()
            .prepare_cached(
                "UPDATE nodes SET platform_os=?1, platform_arch=?2, allowed_cwd_roots_json=?3,
                 max_concurrent_executions=?4, updated_at_ms=?5 WHERE node_id=?6",
            )?
            .execute(params![
                scalar_text(roster.platform_os)?,
                roster.platform_arch,
                serde_json::to_string(&roster.allowed_cwd_roots).map_err(json_write_error)?,
                effective_cap,
                self.now_ms(),
                node_id.to_string()
            ])?;
        let active: HashSet<_> = roster.active_execution_ids.into_iter().collect();
        for row in self.active_executions(node_id)? {
            if self.dispatch_pending(row.id) {
                if row.dispatch_epoch != epoch {
                    self.finish_unsent(&row, code::NODE_DISCONNECTED_BEFORE_DISPATCH)?;
                }
            } else if active.contains(&row.id) {
                if row.state == ExecutionState::Accepted {
                    self.start_accepted(&row)?;
                }
            } else if row.dispatch_epoch < epoch {
                self.finish_unknown(&row, ActorId::Node(node_id), code::NODE_EXECUTION_LOST)?;
            }
        }
        let cancels = self
            .conn()
            .prepare_cached(
                "SELECT execution_id FROM executions WHERE node_id=?1 AND origin_history_id=?2
                AND state IN ('accepted','running') AND cancel_requested_at_ms IS NOT NULL",
            )?
            .query_map(
                params![node_id.to_string(), self.history_id.to_string()],
                |row| id(row, 0),
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Some(cancels))
    }

    pub(crate) fn apply_receipt(
        &mut self,
        prepared: PreparedReceipt,
    ) -> Result<ReceiptOutcome, WriteTxError<InvalidReceipt>> {
        let receipt = prepared.receipt;
        if self.hub_mode != HubMode::Live
            || receipt.request_key.origin_history_id != self.history_id
        {
            return Ok(ReceiptOutcome::HistoryChanged);
        }
        if self.dispatch_pending(receipt.execution_id) {
            return Ok(ReceiptOutcome::NotOwnedOrNotFound);
        }
        let Some(row) = read_receipt_target(
            self.conn(),
            receipt.node_id,
            receipt.frame_epoch,
            receipt.execution_id,
            receipt.request_key,
        )?
        else {
            return Ok(ReceiptOutcome::NotOwnedOrNotFound);
        };

        let actor = ActorId::Node(receipt.node_id);
        if row.state == ExecutionState::Unknown && !row.late_receipt_seen {
            self.conn().prepare_cached(
                "UPDATE executions SET late_receipt_at_ms = ?1, revision = ?2 WHERE execution_id = ?3",
            )?.execute(params![self.now_ms(), next_revision(row.revision)?, row.id.to_string()])?;
            let mut summary = receipt.summary;
            summary.duration_ms = Some(row.duration_ms(self.now_ms()));
            self.append_event(
                actor,
                Event::ExecutionLateReceipt(row.event(receipt.state.into(), &summary)),
            )?;
            return Ok(ReceiptOutcome::LateReceiptRecorded);
        }
        if row.state.is_terminal() {
            return Ok(ReceiptOutcome::AlreadyTerminalOwned);
        }
        self.finish_active(
            &row,
            actor,
            receipt.state,
            receipt.summary,
            receipt.sealed_result_blob.as_deref(),
            true,
        )?;
        Ok(ReceiptOutcome::AppliedTerminal)
    }

    pub(crate) fn finish_revoked_node_executions(
        &mut self,
        actor: ActorId,
        node: NodeId,
    ) -> Result<(), StorageError> {
        for row in self.active_executions(node)? {
            if self.dispatch_pending(row.id) {
                self.finish_unsent(&row, code::NODE_REVOKED)?;
            } else {
                self.finish_unknown(&row, actor, code::NODE_REVOKED)?;
            }
        }
        Ok(())
    }

    /// Only the writer holding an unsent frame can prove a negative outcome.
    /// An earlier command may already have finished this execution.
    pub(crate) fn finish_undispatched(
        &mut self,
        execution_id: ExecutionId,
        reason: &'static str,
    ) -> Result<(), StorageError> {
        let sql = format!(
            "SELECT {NODE_FIELDS} FROM executions WHERE execution_id = ?1
             AND origin_history_id = ?2 AND state IN ('accepted','running')"
        );
        let row = self
            .conn()
            .prepare_cached(&sql)?
            .query_row(
                params![execution_id.to_string(), self.history_id.to_string()],
                ReceiptTarget::read,
            )
            .optional()?;
        if let Some(row) = row {
            self.finish_unsent(&row, reason)?;
        }
        Ok(())
    }

    fn finish_unsent(
        &mut self,
        row: &ReceiptTarget,
        reason: &'static str,
    ) -> Result<(), StorageError> {
        self.finish_active(
            row,
            ActorId::Hub(self.hub_id),
            TerminalExecutionState::Failed,
            ExecutionSummary {
                error_code: Some(reason.to_owned()),
                effect_may_have_occurred: Some(false),
                ..ExecutionSummary::default()
            },
            None,
            false,
        )
    }

    /// Bound both the writer turn and the number of events published together.
    pub(crate) fn expire_deadlines(&mut self, limit: usize) -> Result<usize, StorageError> {
        let sql = format!(
            "SELECT {NODE_FIELDS} FROM executions INDEXED BY idx_executions_active_deadline
             WHERE state IN ('accepted','running') AND deadline_at_ms <= ?1
               AND origin_history_id = ?2 AND executor_kind = 'node'
             ORDER BY deadline_at_ms LIMIT ?3"
        );
        let rows = self
            .conn()
            .prepare_cached(&sql)?
            .query_map(
                params![self.now_ms(), self.history_id.to_string(), limit],
                ReceiptTarget::read,
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for row in &rows {
            if self.dispatch_pending(row.id) {
                self.finish_unsent(row, code::DEADLINE_EXCEEDED)?;
            } else {
                self.finish_unknown(row, ActorId::Hub(self.hub_id), code::DEADLINE_EXCEEDED)?;
            }
        }
        Ok(rows.len())
    }

    fn finish_unknown(
        &mut self,
        row: &ReceiptTarget,
        actor: ActorId,
        code: &'static str,
    ) -> Result<(), StorageError> {
        self.finish_active(
            row,
            actor,
            TerminalExecutionState::Unknown,
            ExecutionSummary {
                error_code: Some(code.to_owned()),
                effect_may_have_occurred: Some(true),
                ..ExecutionSummary::default()
            },
            None,
            false,
        )
    }

    fn finish_active(
        &mut self,
        row: &ReceiptTarget,
        actor: ActorId,
        state: TerminalExecutionState,
        mut summary: ExecutionSummary,
        blob: Option<&[u8]>,
        receipt_seen: bool,
    ) -> Result<(), StorageError> {
        // Fast path: drop the result blob inline whenever current or projected
        // usage would already enter the 85% hard reserve.
        let mut blob = match blob {
            Some(bytes) if self.would_hit_hard_pressure(bytes.len())? => {
                self.note_catalog_pressure();
                summary.truncated = true;
                summary.loss_reason = Some(ResultLossReason::StoragePressure);
                None
            }
            other => other,
        };
        let now = self.now_ms();
        summary.duration_ms = Some(row.duration_ms(now));
        let state = ExecutionState::from(state);
        // A Node's own unknown outcome has already consumed its receipt. A
        // repeated delivery must not look like the first late receipt.
        let late_at = (receipt_seen && state == ExecutionState::Unknown).then_some(now);
        let next_rev = next_revision(row.revision)?;
        let exec_id = row.id.to_string();
        let hub_id = self.hub_id;
        let history_id = self.history_id;
        let event_ttl_ms = self.config.event_ttl_ms;
        let build_event = |summary: &ExecutionSummary| {
            let payload = row.event(state, summary);
            if state == ExecutionState::Cancelled {
                Event::ExecutionCancelled(payload)
            } else {
                Event::ExecutionFinished(payload)
            }
        };
        let stored_event = if let Some(bytes) = blob {
            let cap = self.config.max_page_count;
            let remaining_reserve = self.remaining_active_reserve_pages();
            let sp = self.savepoint()?;
            write_finished_execution(
                &sp,
                &exec_id,
                state,
                &summary,
                Some(bytes),
                now,
                next_rev,
                late_at,
            )?;
            let stored = insert_event(
                &sp,
                hub_id,
                history_id,
                now,
                event_ttl_ms,
                actor,
                build_event(&summary),
            )?;
            let (actual, projected) = storage_pressure_with_reserve(&sp, cap, remaining_reserve)?;
            if projected == StoragePressure::Hard {
                // B-tree leaf, ptrmap, or events splits pushed actual or
                // reserved usage into the 85% hard reserve; roll back both
                // writes and finalize without the blob so earlier fresh results
                // and in-flight execution settlements remain protected.
                sp.finish()?;
                self.note_catalog_pressure();
                summary.truncated = true;
                summary.loss_reason = Some(ResultLossReason::StoragePressure);
                blob = None;
                write_finished_execution(
                    self.conn(),
                    &exec_id,
                    state,
                    &summary,
                    None,
                    now,
                    next_rev,
                    late_at,
                )?;
                let stored = insert_event(
                    self.conn(),
                    hub_id,
                    history_id,
                    now,
                    event_ttl_ms,
                    actor,
                    build_event(&summary),
                )?;
                let _ = self.observe_storage_pressure()?;
                stored
            } else {
                sp.commit()?;
                self.note_pressure_observation(actual);
                stored
            }
        } else {
            write_finished_execution(
                self.conn(),
                &exec_id,
                state,
                &summary,
                None,
                now,
                next_rev,
                late_at,
            )?;
            insert_event(
                self.conn(),
                hub_id,
                history_id,
                now,
                event_ttl_ms,
                actor,
                build_event(&summary),
            )?
        };
        if blob.is_some() {
            self.note_result_blob_written();
        }
        self.stage_event(stored_event);
        self.stage_waiter_finish(
            row.id,
            ExecutionSnapshot {
                state,
                finished_at_ms: Some(now),
            },
        );
        Ok(())
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "single UPDATE statement binding for finish_active"
)]
fn write_finished_execution(
    conn: &Connection,
    exec_id: &str,
    state: ExecutionState,
    summary: &ExecutionSummary,
    blob: Option<&[u8]>,
    now: i64,
    next_rev: i64,
    late_at: Option<i64>,
) -> Result<(), StorageError> {
    let summary_json = serde_json::to_string(summary).map_err(json_write_error)?;
    let result_status = if summary.loss_reason.is_some() {
        ResultStatus::Lost
    } else if blob.is_some() {
        ResultStatus::Available
    } else {
        ResultStatus::None
    };
    conn.prepare_cached(
        "UPDATE executions SET state = ?1, summary_json = ?2, sealed_result_blob = ?3,
         result_bytes = ?4, result_status = ?5, finished_at_ms = ?6,
         revision = ?7, late_receipt_at_ms = ?8 WHERE execution_id = ?9",
    )?
    .execute(params![
        scalar_text(state)?,
        summary_json,
        blob,
        blob.map_or(0, <[u8]>::len),
        scalar_text(result_status)?,
        now,
        next_rev,
        late_at,
        exec_id,
    ])?;
    Ok(())
}
