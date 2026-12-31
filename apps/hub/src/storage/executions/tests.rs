use std::convert::Infallible;

use efferian_protocol::{
    ExecuteAckPayload, HistoryId, PlatformOs, RequestDigestInput, RequestId, ResultLossReason,
    ResultStatus, RosterSyncPayload, UpstreamId, compute_request_digest, error_codes,
};
use rusqlite::Connection;

use super::*;
use crate::storage::{
    OpenMode, ShutdownReport, StorageConfig, StorageHandle,
    tests::{Fixture, TestResult, command, seed_revision, seed_token},
};

fn second_node(conn: &Connection) -> rusqlite::Result<NodeId> {
    let second = NodeId::new();
    conn.execute(
        "INSERT INTO nodes(node_id, history_id, session_epoch, name, credential_hmac, allowed_cwd_roots_json, created_at_ms, updated_at_ms)
         SELECT ?1, history_id, 1, 'other', 'other-verifier', json_array('/work'), 0, 0 FROM hub_meta",
        [second.to_string()],
    )?;
    Ok(second)
}

#[tokio::test]
async fn invocation_key_is_history_local_and_the_recorded_action_determines_the_digest()
-> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let upstream = UpstreamId::new();
    let agent = PrincipalId::new_agent();
    let token = TokenId::new_user_or_agent();
    let account = AccountId::new();
    let other_node = f.open(OpenMode::Offline)?.run_offline_tx(|conn| -> TestResult<_> {
        conn.execute(
            "INSERT INTO upstreams(upstream_id, slug, url, registration_mode, created_at_ms, updated_at_ms)
             VALUES (?1, 'provider', 'https://example.test', 'explicit', 0, 0)",
            [upstream.to_string()],
        )?;
        conn.execute(
            "INSERT INTO principals(principal_id, kind, name, owner_principal_id, created_at_ms, updated_at_ms)
             VALUES (?1, 'agent', 'test-agent', ?2, 0, 0)",
            params![agent.to_string(), f.principal.to_string()],
        )?;
        seed_token(conn, token, agent, f.principal)?;
        conn.execute(
            "INSERT INTO accounts(account_id, slug, owner_principal_id, visibility, kind,
                 secret_version, created_at_ms, updated_at_ms, sealed_secret_blob)
             VALUES (?1, 'shared', ?2, 'shared', 'secret_kv', 7, 0, 0, X'01')",
            params![account.to_string(), f.principal.to_string()],
        )?;
        let other = second_node(conn)?;
        conn.execute("UPDATE tools SET last_version = 2 WHERE tool_id = ?1", [f.tool.to_string()])?;
        seed_revision(conn, f.tool, 2, command(vec![f.node, other], Some(account)))?;
        Ok(other)
    })?.value;
    let (handle, runtime) = f.start()?;
    let request = RequestId::new();
    let tool_version = NonZeroU64::new(2).ok_or("invalid tool version")?;
    let credential_version = NonZeroU64::new(7).ok_or("invalid credential version")?;
    let action = || {
        let mut write = f.request(request);
        write.key.caller_principal_id = agent;
        write.token = token;
        write.resource = InvokeResource::ToolTest {
            tool_id: f.tool,
            tool_version,
        };
        write.credential = Some((account, credential_version));
        write
    };
    let expected = compute_request_digest(&RequestDigestInput {
        invoke_kind: InvokeKind::ToolTest,
        profile_id: None,
        edition_id: None,
        public_name: "example",
        tool_id: f.tool,
        tool_version,
        target: Target::Node { node_id: f.node },
        binding_ref: None,
        arguments: &Default::default(),
    })?;
    for (target, epoch) in [
        (Target::Node { node_id: f.node }, None),
        (Target::Node { node_id: f.node }, Some(0)),
        (Target::Node { node_id: f.node }, Some(2)),
        (
            Target::Upstream {
                upstream_id: upstream,
            },
            Some(1),
        ),
        // Command revision has upstream_id = NULL, so targeting an active upstream fails.
        (
            Target::Upstream {
                upstream_id: upstream,
            },
            None,
        ),
    ] {
        let invalid = InvokeWrite {
            target,
            node_epoch: epoch,
            ..action()
        };
        assert!(matches!(
            handle.invoke(invalid).await,
            Err(WriteError::Domain(InvokeWriteError::TargetUnavailable))
        ));
    }
    // Upstream tool revision pinned to `upstream` must reject a different upstream or a node.
    let other_upstream = UpstreamId::new();
    let upstream_tool = ToolId::new();
    handle
        .execute_work(0, move |tx| -> Result<(), WriteTxError<Infallible>> {
            tx.conn().execute(
                "INSERT INTO upstreams(upstream_id, slug, url, registration_mode, created_at_ms, updated_at_ms)
                 VALUES (?1, 'provider-two', 'https://other.example.test', 'explicit', 0, 0)",
                [other_upstream.to_string()],
            )?;
            tx.conn().execute(
                "INSERT INTO tools(tool_id, slug, kind, created_by, last_version, created_at_ms, updated_at_ms)
                 VALUES (?1, 'remote-tool', 'upstream_ref', ?2, 1, 0, 0)",
                params![upstream_tool.to_string(), f.principal.to_string()],
            )?;
            tx.conn().execute(
                "INSERT INTO tool_revisions(tool_id, version, definition_digest, input_schema_sha256,
                     upstream_id, contract_digest, created_at_ms, stage_expires_at_ms, definition_json)
                 VALUES (?1, 1, ?2, ?2, ?3, ?2, 0, 9999999999, '{}')",
                params![
                    upstream_tool.to_string(),
                    "0".repeat(64),
                    upstream.to_string(),
                ],
            )?;
            Ok(())
        })
        .await?;
    for (target, epoch) in [
        (
            Target::Upstream {
                upstream_id: other_upstream,
            },
            None,
        ),
        (Target::Node { node_id: f.node }, Some(1)),
    ] {
        let mut mismatched = action();
        mismatched.key.request_id = RequestId::new();
        mismatched.resource = InvokeResource::ToolTest {
            tool_id: upstream_tool,
            tool_version: NonZeroU64::MIN,
        };
        mismatched.target = target;
        mismatched.node_epoch = epoch;
        assert!(matches!(
            handle.invoke(mismatched).await,
            Err(WriteError::Domain(InvokeWriteError::TargetUnavailable))
        ));
    }
    assert_eq!(handle.status_snapshot().await?.events_head_seq, 0);
    assert_eq!(handle.status_snapshot().await?.active_waiters_count, 0);
    let original = handle.invoke(action()).await?;
    assert!(!original.replayed);
    let mut changed_node = action();
    changed_node.target = Target::Node {
        node_id: other_node,
    };
    let mut changed_kind = action();
    changed_kind.target = Target::Upstream {
        upstream_id: upstream,
    };
    changed_kind.node_epoch = None;
    let mut changed_version = action();
    changed_version.resource = InvokeResource::ToolTest {
        tool_id: f.tool,
        tool_version: NonZeroU64::MIN,
    };
    for changed in [changed_node, changed_kind, changed_version] {
        assert!(matches!(
            handle.invoke(changed).await,
            Err(WriteError::Domain(InvokeWriteError::RequestIdConflict))
        ));
    }
    let previous_history = HistoryId::new();
    let mut stale = action();
    stale.key.origin_history_id = previous_history;
    let owner = f.principal;
    let node = f.node;
    let tool = f.tool;
    handle
        .execute_work(0, move |tx| {
            let count = tx.conn().query_row(
                "SELECT count(*) FROM executions WHERE execution_id = ?1 AND request_digest = ?2
                AND origin_history_id = ?3 AND caller_principal_id = ?4 AND request_id = ?5
                AND owner_at_accept = ?6 AND account_id = ?7 AND credential_version = 7
                AND profile_id IS NULL AND edition_id IS NULL AND public_name = 'example'
                AND executor_kind = 'node' AND node_id = ?8 AND node_session_epoch = 1 AND upstream_id IS NULL
                AND EXISTS (SELECT 1 FROM tool_revisions r
                    JOIN json_each(r.definition_json, '$.spec.target_selector.node_ids') n
                    WHERE r.tool_id = executions.tool_id AND r.version = executions.tool_version
                      AND n.value = executions.node_id
                      AND r.account_id = executions.account_id AND r.upstream_id IS NULL
                      AND json_extract(r.definition_json, '$.spec.kind') = 'command')
                AND tool_id = ?9 AND tool_version = 2 AND revision = 1 AND result_status = 'none'",
                params![
                    original.execution_id.to_string(),
                    expected,
                    tx.history_id.to_string(),
                    agent.to_string(),
                    request.canonical_str(),
                    owner.to_string(),
                    account.to_string(),
                    node.to_string(),
                    tool.to_string()
                ],
                |row| row.get::<_, usize>(0),
            )?;
            assert_eq!(count, 1);
            tx.conn().execute(
                "UPDATE executions SET origin_history_id = ?1",
                [previous_history.to_string()],
            )?;
            Ok::<_, WriteTxError<Infallible>>(())
        })
        .await?;
    assert_eq!(handle.status_snapshot().await?.active_waiters_count, 1);
    assert_eq!(handle.status_snapshot().await?.events_head_seq, 0);
    assert!(matches!(
        handle.invoke(stale).await,
        Err(WriteError::Domain(InvokeWriteError::Submission(
            SubmissionValidationError::HistoryChanged
        )))
    ));
    let fresh = handle.invoke(action()).await?;
    assert!(!fresh.replayed);
    assert_ne!(fresh.execution_id, original.execution_id);
    assert_eq!(
        handle.invoke(action()).await?.execution_id,
        fresh.execution_id
    );
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
struct Observation {
    state: ExecutionState,
    revision: i64,
    status: ResultStatus,
    summary: ExecutionSummary,
    blob: Option<Vec<u8>>,
    late_at: Option<i64>,
    head: i64,
}

async fn observe(handle: &StorageHandle, execution: ExecutionId) -> TestResult<Observation> {
    Ok(handle
        .read_snapshot(move |conn| {
            conn.query_row(
                "SELECT state, revision, result_status, summary_json, sealed_result_blob,
                 late_receipt_at_ms, events_head_seq
             FROM executions JOIN hub_meta ON hub_meta.id = 1 WHERE execution_id = ?1",
                [execution.to_string()],
                |row| {
                    Ok(Observation {
                        state: scalar(row, 0)?,
                        revision: row.get(1)?,
                        status: scalar(row, 2)?,
                        summary: json(row, 3)?,
                        blob: row.get(4)?,
                        late_at: row.get(5)?,
                        head: row.get(6)?,
                    })
                },
            )
            .map_err(StorageError::from)
        })
        .await?)
}

#[tokio::test]
async fn owned_ack_and_fencing() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let other = f
        .open(OpenMode::Offline)?
        .run_offline_tx(|conn| second_node(conn))?
        .value;
    let (handle, runtime) = f.start()?;
    let request = RequestId::new();
    let execution = handle.invoke(f.request(request)).await?.execution_id;
    let node = f.node;
    let receipt = || f.receipt(execution, request, TerminalExecutionState::Failed);
    let key = receipt().request_key;
    assert!(
        handle
            .read_snapshot(move |conn| read_receipt_target(conn, node, 1, execution, key))
            .await?
            .is_some()
    );
    // Change the epoch after preparation. Every direct writer attempt must
    // perform its own checks, including on an otherwise acknowledgeable replay.
    let old = receipt().prepare()?;
    handle
        .execute_work(0, move |tx| {
            tx.conn().execute(
                "UPDATE nodes SET session_epoch = 2 WHERE node_id = ?1",
                [node.to_string()],
            )?;
            Ok::<_, WriteTxError<Infallible>>(())
        })
        .await?;
    assert_eq!(
        handle
            .execute_work(old.payload_bytes(), move |tx| tx.apply_receipt(old))
            .await?,
        ReceiptOutcome::NotOwnedOrNotFound
    );
    let current = || ReceiptWrite {
        frame_epoch: 2,
        ..receipt()
    };
    for terminal in [false, true] {
        let before = observe(&handle, execution).await?;
        assert_eq!(before.state.is_terminal(), terminal);
        let wrong_request = RequestKey {
            request_id: RequestId::new(),
            ..key
        };
        let wrong_caller = RequestKey {
            caller_principal_id: PrincipalId::new_user(),
            ..key
        };
        for foreign in [
            receipt(),
            ReceiptWrite {
                node_id: other,
                ..receipt()
            },
            ReceiptWrite {
                execution_id: ExecutionId::new(),
                ..current()
            },
            ReceiptWrite {
                request_key: wrong_caller,
                ..current()
            },
            ReceiptWrite {
                request_key: wrong_request,
                ..current()
            },
        ] {
            assert_eq!(
                handle.apply_receipt(foreign).await?,
                ReceiptOutcome::NotOwnedOrNotFound
            );
        }
        let stale = RequestKey {
            origin_history_id: HistoryId::new(),
            ..key
        };
        assert_eq!(
            handle
                .apply_receipt(ReceiptWrite {
                    request_key: stale,
                    ..current()
                })
                .await?,
            ReceiptOutcome::HistoryChanged
        );
        assert_eq!(observe(&handle, execution).await?, before);
        if terminal {
            assert_eq!(
                handle.apply_receipt(current()).await?,
                ReceiptOutcome::AlreadyTerminalOwned
            );
            assert_eq!(observe(&handle, execution).await?, before);
        } else {
            assert_eq!(
                handle.apply_receipt(current()).await?,
                ReceiptOutcome::AppliedTerminal
            );
        }
    }
    let result = observe(&handle, execution).await?;
    assert_eq!(
        (result.state, result.revision, result.head),
        (ExecutionState::Failed, 2, 1)
    );
    assert_eq!(result.status, ResultStatus::Available);
    assert_eq!(result.blob, Some(vec![1, 2, 3]));
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

fn roster(active: Vec<ExecutionId>) -> RosterSyncPayload {
    RosterSyncPayload {
        platform_os: PlatformOs::Linux,
        platform_arch: "x86_64".to_owned(),
        allowed_cwd_roots: Vec::new(),
        max_concurrent_executions: 8,
        active_execution_ids: active,
        pending_receipt_count: 0,
    }
}

#[tokio::test]
async fn sync_and_ack_exclude_other_histories_and_advance_revisions_once() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let (handle, runtime) = f.start()?;
    let other_request = RequestId::new();
    let other = handle.invoke(f.request(other_request)).await?.execution_id;
    let acked = handle
        .invoke(f.request(RequestId::new()))
        .await?
        .execution_id;
    let active = handle
        .invoke(f.request(RequestId::new()))
        .await?
        .execution_id;
    let request = RequestId::new();
    let lost = handle.invoke(f.request(request)).await?.execution_id;
    let node = f.node;
    let old_history = HistoryId::new();
    handle.execute_work(0, move |tx| {
        tx.conn().execute(
            "UPDATE executions SET origin_history_id = ?1, cancel_requested_at_ms = 1 WHERE execution_id = ?2",
            params![old_history.to_string(), other.to_string()],
        )?;
        tx.conn().execute("UPDATE nodes SET history_id = ?1", [old_history.to_string()])?;
        Ok::<_, WriteTxError<Infallible>>(())
    }).await?;
    let ack = |execution_id| ExecuteAckPayload {
        execution_id,
        started_at_ms: 10,
    };
    assert!(!handle.apply_execute_ack(node, 1, ack(acked)).await?);
    assert_eq!(
        handle
            .apply_receipt(f.receipt(lost, request, TerminalExecutionState::Failed))
            .await?,
        ReceiptOutcome::NotOwnedOrNotFound
    );
    handle
        .execute_work(0, move |tx| {
            assert!(
                tx.reconcile_node(node, 1, 8, roster(vec![acked]))?
                    .is_none()
            );
            tx.conn().execute(
                "UPDATE nodes SET history_id = ?1",
                [tx.history_id.to_string()],
            )?;
            Ok::<_, WriteTxError<Infallible>>(())
        })
        .await?;
    assert!(!handle.apply_execute_ack(node, 1, ack(other)).await?);
    assert_eq!(
        handle
            .apply_receipt(f.receipt(other, other_request, TerminalExecutionState::Failed))
            .await?,
        ReceiptOutcome::NotOwnedOrNotFound
    );
    assert!(!handle.apply_execute_ack(node, 2, ack(acked)).await?);
    assert!(handle.apply_execute_ack(node, 1, ack(acked)).await?);
    assert!(!handle.apply_execute_ack(node, 1, ack(acked)).await?);
    assert_eq!(observe(&handle, acked).await?.revision, 2);
    assert!(handle.cancel_execution(active).await?);
    assert!(!handle.cancel_execution(active).await?);
    assert_eq!(observe(&handle, active).await?.revision, 2);
    handle
        .execute_work(0, move |tx| {
            tx.conn()
                .execute("UPDATE nodes SET session_epoch = 2", [])?;
            for _ in 0..2 {
                let cancels = tx.reconcile_node(node, 2, 8, roster(vec![other, acked, active]))?;
                assert_eq!(cancels, Some(vec![active]));
            }
            Ok::<_, WriteTxError<Infallible>>(())
        })
        .await?;
    let stale = observe(&handle, other).await?;
    assert_eq!((stale.state, stale.revision), (ExecutionState::Accepted, 1));
    let current = observe(&handle, active).await?;
    assert_eq!(
        (current.state, current.revision),
        (ExecutionState::Running, 3)
    );
    let before = observe(&handle, lost).await?;
    assert_eq!(
        (before.state, before.revision, before.head),
        (ExecutionState::Unknown, 2, 3)
    );
    assert_eq!(
        before.summary.error_code.as_deref(),
        Some(error_codes::NODE_EXECUTION_LOST)
    );
    assert_eq!(before.status, ResultStatus::None);
    let receipt = || ReceiptWrite {
        frame_epoch: 2,
        ..f.receipt(lost, request, TerminalExecutionState::Failed)
    };
    assert_eq!(
        handle.apply_receipt(receipt()).await?,
        ReceiptOutcome::LateReceiptRecorded
    );
    assert_eq!(
        handle.apply_receipt(receipt()).await?,
        ReceiptOutcome::AlreadyTerminalOwned
    );
    let after = observe(&handle, lost).await?;
    assert_eq!(
        after,
        Observation {
            revision: 3,
            late_at: Some(0),
            head: 4,
            ..before
        }
    );
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn output_loss_preserves_the_outcome_and_restarts_do_not_generate_late_events() -> TestResult
{
    let f = Fixture::create(StorageConfig::default())?;
    let (handle, runtime) = f.start()?;
    for (state, reason, code) in [
        (
            TerminalExecutionState::Failed,
            ResultLossReason::RamCap,
            "process_failed",
        ),
        (
            TerminalExecutionState::Unknown,
            ResultLossReason::NodeRestarted,
            error_codes::NODE_RESTARTED,
        ),
    ] {
        let request = RequestId::new();
        let execution = handle.invoke(f.request(request)).await?.execution_id;
        let receipt = || ReceiptWrite {
            sealed_result_blob: None,
            summary: ExecutionSummary {
                truncated: true,
                error_code: Some(code.to_owned()),
                loss_reason: Some(reason),
                effect_may_have_occurred: Some(true),
                ..ExecutionSummary::default()
            },
            ..f.receipt(execution, request, state)
        };
        let mut hub_only = receipt();
        hub_only.summary.loss_reason = Some(ResultLossReason::StoragePressure);
        assert!(matches!(
            handle.apply_receipt(hub_only).await,
            Err(WriteError::Domain(InvalidReceipt))
        ));
        assert_eq!(
            handle.apply_receipt(receipt()).await?,
            ReceiptOutcome::AppliedTerminal
        );
        let first = observe(&handle, execution).await?;
        assert_eq!(first.state, ExecutionState::from(state));
        assert_eq!(first.revision, 2);
        assert_eq!(first.summary.error_code.as_deref(), Some(code));
        assert_eq!(first.summary.loss_reason, Some(reason));
        assert_eq!(first.status, ResultStatus::Lost);
        assert!(first.blob.is_none());
        assert_eq!(
            handle.apply_receipt(receipt()).await?,
            ReceiptOutcome::AlreadyTerminalOwned
        );
        assert_eq!(observe(&handle, execution).await?, first);
    }
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn execution_revision_overflow_rolls_back_without_publishing() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let (handle, runtime) = f.start()?;
    let request = RequestId::new();
    let outcome = handle.invoke(f.request(request)).await?;
    let waiter = outcome.waiter.ok_or("missing waiter")?;
    let execution = outcome.execution_id;
    handle
        .execute_work(0, |tx| {
            tx.conn()
                .execute("UPDATE executions SET revision = ?1", [i64::MAX])?;
            Ok::<_, WriteTxError<Infallible>>(())
        })
        .await?;
    let before = observe(&handle, execution).await?;
    let mut events = handle.subscribe_events()?;
    let ack = ExecuteAckPayload {
        execution_id: execution,
        started_at_ms: 1,
    };
    assert!(matches!(
        handle.apply_execute_ack(f.node, 1, ack).await,
        Err(WriteError::Storage(StorageError::Sqlite(
            rusqlite::Error::IntegralValueOutOfRange(..)
        )))
    ));
    assert!(matches!(
        handle.cancel_execution(execution).await,
        Err(WriteError::Storage(StorageError::Sqlite(
            rusqlite::Error::IntegralValueOutOfRange(..)
        )))
    ));
    let receipt = f.receipt(execution, request, TerminalExecutionState::Failed);
    assert!(matches!(
        handle.apply_receipt(receipt).await,
        Err(WriteError::Storage(StorageError::Sqlite(
            rusqlite::Error::IntegralValueOutOfRange(..)
        )))
    ));
    assert_eq!(observe(&handle, execution).await?, before);
    assert!(!waiter.has_changed()?);
    assert!(matches!(
        events.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

async fn sweep(handle: &StorageHandle, limit: usize) -> TestResult<usize> {
    Ok(handle
        .execute_work(0, move |tx| {
            Ok::<_, WriteTxError<Infallible>>(tx.expire_deadlines(limit)?)
        })
        .await?)
}

#[tokio::test]
async fn deadline_sweep_survives_restart_and_leaves_confirmed_outcomes_alone() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let (handle, runtime) = f.start()?;
    let first_id = handle
        .invoke(f.request(RequestId::new()))
        .await?
        .execution_id;
    let second_key = RequestId::new();
    let second = handle.invoke(f.request(second_key)).await?.execution_id;
    let settled_key = RequestId::new();
    let settled = handle.invoke(f.request(settled_key)).await?.execution_id;
    assert!(
        handle
            .apply_execute_ack(
                f.node,
                1,
                ExecuteAckPayload {
                    execution_id: second,
                    started_at_ms: 0,
                }
            )
            .await?
    );
    assert_eq!(
        handle
            .apply_receipt(f.receipt(settled, settled_key, TerminalExecutionState::Failed))
            .await?,
        ReceiptOutcome::AppliedTerminal,
    );
    f.set_wall_ms(29_999);
    assert_eq!(sweep(&handle, 2).await?, 0);
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));

    let (handle, runtime) = f.start()?;
    let mut pending = handle
        .subscribe_waiter(second)
        .await?
        .ok_or("no restored waiter")?;
    let initial = observe(&handle, settled).await?;
    f.set_wall_ms(30_000);
    assert_eq!(sweep(&handle, 1).await?, 1);
    assert_eq!(handle.status_snapshot().await?.active_waiters_count, 1);
    f.set_wall_ms(30_001);
    assert_eq!(sweep(&handle, 2).await?, 1);
    assert_eq!(sweep(&handle, 2).await?, 0);
    assert_eq!(pending.borrow_and_update().state, ExecutionState::Unknown);
    assert_eq!(handle.status_snapshot().await?.active_waiters_count, 0);
    assert_eq!(
        observe(&handle, settled).await?,
        Observation {
            head: initial.head + 2,
            ..initial
        }
    );
    for id in [first_id, second] {
        let row = observe(&handle, id).await?;
        assert_eq!(row.state, ExecutionState::Unknown);
        assert_eq!(row.summary.effect_may_have_occurred, Some(true));
        assert_eq!(
            row.summary.error_code.as_deref(),
            Some(error_codes::DEADLINE_EXCEEDED)
        );
    }
    let before = observe(&handle, second).await?;
    for outcome in [
        ReceiptOutcome::LateReceiptRecorded,
        ReceiptOutcome::AlreadyTerminalOwned,
    ] {
        assert_eq!(
            handle
                .apply_receipt(f.receipt(second, second_key, TerminalExecutionState::Failed))
                .await?,
            outcome,
        );
    }
    assert_eq!(
        observe(&handle, second).await?,
        Observation {
            head: before.head + 1,
            revision: before.revision + 1,
            late_at: Some(30_001),
            ..before
        }
    );
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}
