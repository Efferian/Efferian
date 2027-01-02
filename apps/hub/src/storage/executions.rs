use std::num::NonZeroU64;

use efferian_protocol::{
    AccountId, ActorId, Event, ExecutionEventPayload, ExecutionId, ExecutionState,
    ExecutionSummary, InvokeKind, InvokeRequest, NodeId, PreparedArgumentsDigest, PrincipalId,
    PublicationBinding, RequestDigestMetadata, RequestKey, ResultLossReason, Target,
    TerminalExecutionState, TokenId, ToolId, validate_publication_bindings,
    validate_terminal_summary,
};
use rusqlite::{Connection, OptionalExtension, params};
use tokio::sync::watch;

use super::actor::{ExecutionSnapshot, WriteTx, WriteTxError};
use super::cutover::SubmissionValidationError;
use super::events::{id, json, scalar, scalar_text};
use super::maintenance::ACTIVE_EXECUTION_RESERVE_PAGES;
use super::{StorageError, WriteError, read_principal};

mod transitions;
pub(crate) use transitions::read_receipt_target;

#[cfg(test)]
mod fixture;
#[cfg(test)]
pub(crate) use fixture::{InvokeResource, InvokeWrite};

/// A profile submission carries its own pinned coordinates. Tool tests pin the
/// exact tool version directly and never synthesize a profile or edition.
#[derive(Clone, Copy)]
pub(crate) enum Invocation<'a> {
    #[cfg_attr(not(test), expect(dead_code, reason = "profile admission is closed"))]
    Profile(&'a InvokeRequest),
    ToolTest {
        key: RequestKey,
        tool_id: ToolId,
        tool_version: NonZeroU64,
        public_name: &'a str,
        target: Target,
        binding_ref: Option<&'a str>,
    },
}

pub(crate) struct NewExecutionWrite<'a> {
    pub execution_id: ExecutionId,
    pub invocation: Invocation<'a>,
    pub token: TokenId,
    pub arguments: &'a PreparedArgumentsDigest,
    pub node_epoch: Option<u64>,
    pub credential: Option<(AccountId, NonZeroU64)>,
    pub deadline_at_ms: i64,
}

#[derive(Debug)]
pub(crate) struct RecordedInvocation {
    pub execution_id: ExecutionId,
    pub request_digest: String,
    pub definition_digest: String,
    pub tool_id: ToolId,
    pub tool_version: NonZeroU64,
    pub snapshot: ExecutionSnapshot,
}

#[derive(Debug)]
pub(crate) struct InvokeOutcome {
    pub execution_id: ExecutionId,
    pub snapshot: ExecutionSnapshot,
    pub replayed: bool,
    pub waiter: Option<watch::Receiver<ExecutionSnapshot>>,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum InvokeWriteError {
    #[error(transparent)]
    Submission(#[from] SubmissionValidationError),
    #[error("request ID was already used for a different invocation")]
    RequestIdConflict,
    #[error("invocation profile binding is unavailable")]
    BindingUnavailable,
    #[error("invocation principal is unavailable")]
    PrincipalUnavailable,
    #[error("invocation target is unavailable or its session has changed")]
    TargetUnavailable,
    #[error("invocation numeric field exceeds SQLite signed integer range")]
    IntegerOutOfRange,
    #[error(transparent)]
    Digest(#[from] efferian_protocol::DigestError),
}

pub(crate) struct ReceiptWrite {
    pub execution_id: ExecutionId,
    pub request_key: RequestKey,
    pub node_id: NodeId,
    pub state: TerminalExecutionState,
    pub frame_epoch: u64,
    pub summary: ExecutionSummary,
    pub sealed_result_blob: Option<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReceiptOutcome {
    AppliedTerminal,
    LateReceiptRecorded,
    AlreadyTerminalOwned,
    NotOwnedOrNotFound,
    HistoryChanged,
}

#[derive(Debug, thiserror::Error)]
#[error("invalid terminal receipt metadata")]
pub(crate) struct InvalidReceipt;

pub(crate) struct PreparedReceipt {
    receipt: ReceiptWrite,
    payload_bytes: usize,
}

impl PreparedReceipt {
    pub(crate) fn payload_bytes(&self) -> usize {
        self.payload_bytes
    }
}

impl ReceiptWrite {
    pub(crate) fn prepare(self) -> Result<PreparedReceipt, WriteError<InvalidReceipt>> {
        let has_blob = match &self.sealed_result_blob {
            Some(blob) if blob.is_empty() => return Err(WriteError::Domain(InvalidReceipt)),
            Some(_) => true,
            None => false,
        };
        if self.summary.loss_reason == Some(ResultLossReason::StoragePressure)
            || validate_terminal_summary(self.state, &self.summary, has_blob).is_err()
        {
            return Err(WriteError::Domain(InvalidReceipt));
        }
        // Charge the serialized summary using the longest possible Hub-computed duration.
        let mut summary = self.summary.clone();
        summary.duration_ms = Some(u64::MAX);
        let payload_bytes = serde_json::to_string(&summary)
            .map_err(super::events::json_write_error)
            .map_err(StorageError::from)?
            .len()
            .saturating_add(self.sealed_result_blob.as_ref().map_or(0, Vec::len));
        Ok(PreparedReceipt {
            receipt: self,
            payload_bytes,
        })
    }
}

impl super::StorageHandle {
    pub(crate) async fn apply_receipt(
        &self,
        receipt: ReceiptWrite,
    ) -> Result<ReceiptOutcome, WriteError<InvalidReceipt>> {
        let receipt = receipt.prepare()?;
        self.execute_work(receipt.payload_bytes(), move |tx| tx.apply_receipt(receipt))
            .await
    }
}

type AdmissionResult<T> = Result<T, WriteTxError<InvokeWriteError>>;

/// Read through the caller's authorized snapshot, including earlier
/// successful savepoints when invoked on the writer connection.
pub(crate) fn lookup_invocation_replay(
    conn: &Connection,
    key: RequestKey,
) -> rusqlite::Result<Option<RecordedInvocation>> {
    conn.prepare_cached(
        "SELECT e.execution_id, e.request_digest, e.tool_id, e.tool_version,
                e.state, e.finished_at_ms, r.definition_digest
         FROM executions e JOIN tool_revisions r
           ON r.tool_id = e.tool_id AND r.version = e.tool_version
         WHERE e.origin_history_id = ?1 AND e.caller_principal_id = ?2 AND e.request_id = ?3",
    )?
    .query_row(
        params![
            key.origin_history_id.to_string(),
            key.caller_principal_id.to_string(),
            key.request_id.canonical_str()
        ],
        |row| {
            Ok(RecordedInvocation {
                execution_id: id(row, 0)?,
                request_digest: row.get(1)?,
                tool_id: id(row, 2)?,
                tool_version: NonZeroU64::new(row.get(3)?)
                    .ok_or(rusqlite::Error::IntegralValueOutOfRange(3, 0))?,
                snapshot: ExecutionSnapshot {
                    state: scalar(row, 4)?,
                    finished_at_ms: row.get(5)?,
                },
                definition_digest: row.get(6)?,
            })
        },
    )
    .optional()
}

impl WriteTx<'_> {
    /// Earlier successful savepoints in this batch are visible to the lookup.
    pub(crate) fn lookup_invocation_replay(
        &self,
        caller: PrincipalId,
        key: RequestKey,
    ) -> AdmissionResult<Option<RecordedInvocation>> {
        self.validate_request_key(caller, key)
            .map_err(|e| WriteTxError::Domain(e.into()))?;
        Ok(lookup_invocation_replay(self.conn(), key)?)
    }

    /// The caller supplies authorized inputs and a digest prepared off the writer.
    /// The same pinned metadata drives both the final digest and every stored ID.
    pub(crate) fn insert_execution(
        &mut self,
        permit: &mut super::InsertPermit,
        caller: PrincipalId,
        request: NewExecutionWrite<'_>,
    ) -> AdmissionResult<InvokeOutcome> {
        let key = match request.invocation {
            Invocation::Profile(invoke) => self
                .validate_submission(caller, invoke)
                .map_err(|e| WriteTxError::Domain(e.into()))?,
            Invocation::ToolTest { key, .. } => key,
        };
        let recorded = self.lookup_invocation_replay(caller, key)?;
        let principal = read_principal(self.conn(), caller)?
            .filter(|principal| principal.disabled_at_ms.is_none())
            .ok_or(WriteTxError::Domain(InvokeWriteError::PrincipalUnavailable))?;
        if recorded.is_none() {
            self.check_hard_storage_pressure_with(ACTIVE_EXECUTION_RESERVE_PAGES)?;
        }
        let action = self.resolve_action(request.invocation, recorded.as_ref())?;
        let digest = request
            .arguments
            .finish(&action)
            .map_err(|e| WriteTxError::Domain(e.into()))?;
        if let Some(recorded) = recorded {
            return self.replay(recorded, &digest);
        }

        let now = self.now_ms();
        let unavailable = || WriteTxError::Domain(InvokeWriteError::TargetUnavailable);
        let (kind, node, epoch, upstream, state, started_at) = match (
            action.target,
            request.node_epoch,
        ) {
            (Target::Node { node_id }, Some(epoch)) => {
                let sql_epoch = signed(epoch)?;
                if self.active_node_epoch(node_id)? != Some(epoch) {
                    return Err(unavailable());
                }
                (
                    "node",
                    Some(node_id),
                    Some(sql_epoch),
                    None,
                    ExecutionState::Accepted,
                    None,
                )
            }
            (Target::Upstream { upstream_id }, None) => {
                let active: bool = self.conn().prepare_cached(
                    "SELECT EXISTS(SELECT 1 FROM upstreams WHERE upstream_id = ?1 AND disabled_at_ms IS NULL)",
                )?.query_row([upstream_id.to_string()], |row| row.get(0))?;
                if !active {
                    return Err(unavailable());
                }
                (
                    "upstream",
                    None,
                    None,
                    Some(upstream_id),
                    ExecutionState::Running,
                    Some(now),
                )
            }
            _ => return Err(unavailable()),
        };
        let matches_revision: bool = self
            .conn()
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM tool_revisions
                 WHERE tool_id = ?1 AND version = ?2 AND upstream_id IS ?3)",
            )?
            .query_row(
                params![
                    action.tool_id.to_string(),
                    signed(action.tool_version.get())?,
                    upstream.map(|id| id.to_string()),
                ],
                |row| row.get(0),
            )?;
        if !matches_revision {
            return Err(unavailable());
        }
        let (account, credential_version) = match request.credential {
            Some((account, version)) => (Some(account.to_string()), Some(signed(version.get())?)),
            None => (None, None),
        };
        let execution_id = request.execution_id;
        if !permit.consume() {
            return Err(WriteTxError::Domain(InvokeWriteError::Submission(
                SubmissionValidationError::AdmissionClosed,
            )));
        }
        self.conn().prepare_cached(
            "INSERT INTO executions(execution_id, invoke_kind, origin_history_id, request_id, request_digest,
                 caller_principal_id, owner_at_accept, caller_token_id, profile_id, edition_id, tool_id,
                 tool_version, public_name, executor_kind, node_id, node_session_epoch, upstream_id,
                 account_id, credential_version, revision, result_status, state, deadline_at_ms,
                 started_at_ms, created_at_ms, result_expires_at_ms, expires_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                 ?17, ?18, ?19, 1, 'none', ?20, ?21, ?22, ?23, ?24, ?25)",
        )?.execute(params![
            execution_id.to_string(),
            scalar_text(action.invoke_kind)?,
            key.origin_history_id.to_string(),
            key.request_id.canonical_str(),
            digest,
            key.caller_principal_id.to_string(),
            principal.owner_principal_id.map(|id| id.to_string()),
            request.token.to_string(),
            action.profile_id.map(|id| id.to_string()),
            action.edition_id.map(|id| id.to_string()),
            action.tool_id.to_string(),
            signed(action.tool_version.get())?,
            action.public_name,
            kind,
            node.map(|id| id.to_string()),
            epoch,
            upstream.map(|id| id.to_string()),
            account,
            credential_version,
            scalar_text(state)?,
            request.deadline_at_ms,
            started_at,
            now,
            now.saturating_add(self.config.result_ttl_ms),
            self.config.execution_expiry(now, request.deadline_at_ms, key.request_id),
        ])?;
        if state == ExecutionState::Running {
            self.append_event(
                ActorId::Principal(caller),
                Event::ExecutionStarted(ExecutionEventPayload {
                    execution_id,
                    origin_history_id: key.origin_history_id,
                    state,
                    profile_id: action.profile_id,
                    edition_id: action.edition_id,
                    tool_id: action.tool_id,
                    public_name: action.public_name.to_owned(),
                    node_id: node,
                    upstream_id: upstream,
                    exit_code: None,
                    error_code: None,
                    duration_ms: None,
                }),
            )?;
        }
        let snapshot = ExecutionSnapshot {
            state,
            finished_at_ms: None,
        };
        let waiter = self.stage_waiter_register(execution_id, snapshot);
        self.check_hard_storage_pressure()?;
        Ok(InvokeOutcome {
            execution_id,
            snapshot,
            replayed: false,
            waiter: Some(waiter),
        })
    }

    /// A replay uses the accepted tool revision even if the current edition
    /// changed or was disabled after admission.
    fn resolve_action<'a>(
        &self,
        invocation: Invocation<'a>,
        recorded: Option<&RecordedInvocation>,
    ) -> AdmissionResult<RequestDigestMetadata<'a>> {
        Ok(match invocation {
            Invocation::Profile(invoke) => {
                let (tool_id, tool_version) = match recorded {
                    Some(original) => (original.tool_id, original.tool_version),
                    None => self.active_binding(invoke)?,
                };
                RequestDigestMetadata {
                    invoke_kind: InvokeKind::Profile,
                    profile_id: Some(invoke.profile_id),
                    edition_id: Some(invoke.edition_id),
                    public_name: &invoke.public_name,
                    tool_id,
                    tool_version,
                    target: invoke.target,
                    binding_ref: invoke.binding_ref.as_deref(),
                }
            }
            Invocation::ToolTest {
                tool_id,
                tool_version,
                public_name,
                target,
                binding_ref,
                ..
            } => RequestDigestMetadata {
                invoke_kind: InvokeKind::ToolTest,
                profile_id: None,
                edition_id: None,
                public_name,
                tool_id,
                tool_version,
                target,
                binding_ref,
            },
        })
    }

    fn replay(&self, recorded: RecordedInvocation, digest: &str) -> AdmissionResult<InvokeOutcome> {
        if recorded.request_digest != digest {
            return Err(WriteTxError::Domain(InvokeWriteError::RequestIdConflict));
        }
        let waiter = if recorded.snapshot.state.is_terminal() {
            None
        } else {
            Some(
                self.waiter(recorded.execution_id)
                    .ok_or(WriteTxError::InvalidDatabase(
                        "missing active execution waiter",
                    ))?,
            )
        };
        Ok(InvokeOutcome {
            execution_id: recorded.execution_id,
            snapshot: recorded.snapshot,
            replayed: true,
            waiter,
        })
    }

    fn active_binding(&self, invoke: &InvokeRequest) -> AdmissionResult<(ToolId, NonZeroU64)> {
        let bindings: Vec<PublicationBinding> = self
            .conn()
            .prepare_cached(
                "SELECT e.bindings_json FROM profile_editions e JOIN profiles p
                ON p.profile_id = e.profile_id AND p.active_edition_id = e.edition_id
             WHERE e.profile_id = ?1 AND e.edition_id = ?2 AND e.history_id = ?3
               AND p.disabled_at_ms IS NULL AND p.deleted_at_ms IS NULL",
            )?
            .query_row(
                params![
                    invoke.profile_id.to_string(),
                    invoke.edition_id.to_string(),
                    self.history_id.to_string()
                ],
                |row| json(row, 0),
            )
            .optional()?
            .ok_or(WriteTxError::Domain(InvokeWriteError::BindingUnavailable))?;
        validate_publication_bindings(&bindings)
            .map_err(|_| WriteTxError::InvalidDatabase("invalid profile edition bindings"))?;
        bindings
            .into_iter()
            .find(|binding| binding.public_name == invoke.public_name)
            .map(|binding| (binding.tool_id, binding.tool_version))
            .ok_or(WriteTxError::Domain(InvokeWriteError::BindingUnavailable))
    }
}

fn signed(value: u64) -> AdmissionResult<i64> {
    i64::try_from(value).map_err(|_| WriteTxError::Domain(InvokeWriteError::IntegerOutOfRange))
}

#[cfg(test)]
mod tests;
