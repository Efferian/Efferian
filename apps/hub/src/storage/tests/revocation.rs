use std::collections::BTreeSet;

use efferian_protocol::{
    EnrollmentId, ExecuteAckPayload, GrantId, error_codes, validate_terminal_summary,
};

use super::super::{actor::PriorityKind, lifecycle::open_reader};
use super::*;

pub(super) fn seed_admin_grant(
    conn: &Connection,
    principal: PrincipalId,
) -> rusqlite::Result<GrantId> {
    let grant = GrantId::new();
    conn.execute(
        "INSERT INTO grants(grant_id, principal_id, capability, created_by, created_at_ms)
         VALUES (?1, ?2, 'admin', ?2, 0)",
        params![grant.to_string(), principal.to_string()],
    )?;
    Ok(grant)
}

enum InviteTarget<'a> {
    Name(&'a str),
    Node(NodeId),
}

fn seed_invite(
    conn: &Connection,
    issuer: PrincipalId,
    manager: Option<PrincipalId>,
    target: InviteTarget<'_>,
    consumed: Option<i64>,
) -> rusqlite::Result<EnrollmentId> {
    let enrollment = EnrollmentId::new();
    let (name, node) = match target {
        InviteTarget::Name(name) => (Some(name), None),
        InviteTarget::Node(node) => (None, Some(node.to_string())),
    };
    conn.execute(
        "INSERT INTO node_enrollments(enrollment_id, verifier_hmac, target_node_name, target_node_id,
                                     created_by, managed_by_principal_id, expires_at_ms, consumed_at_ms,
                                     created_at_ms, history_id)
         VALUES (?1, ?1, ?2, ?3, ?4, ?5, 99999, ?6, 0, (SELECT history_id FROM hub_meta))",
        params![
            enrollment.to_string(),
            name,
            node,
            issuer.to_string(),
            manager.map(|manager| manager.to_string()),
            consumed
        ],
    )?;
    Ok(enrollment)
}

fn invite_revoked_at(conn: &Connection, invite: EnrollmentId) -> rusqlite::Result<Option<i64>> {
    conn.query_row(
        "SELECT revoked_at_ms FROM node_enrollments WHERE enrollment_id = ?1",
        [invite.to_string()],
        |row| row.get(0),
    )
}

#[tokio::test]
async fn node_revoke_commits_invites_executions_events_and_waiters_together() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let (handle, runtime) = f.start()?;
    let node = f.node;
    let admin = f.principal;
    let actor = ActorId::Principal(admin);

    f.set_wall_ms(10);
    let request_id = RequestId::new();
    let accepted = handle.invoke(f.request(request_id)).await?;
    let running = handle.invoke(f.request(RequestId::new())).await?;
    let accepted_id = accepted.execution_id;
    let running_id = running.execution_id;
    let mut accepted_waiter = accepted.waiter.ok_or("missing accepted waiter")?;
    let running_waiter = running.waiter.ok_or("missing running waiter")?;
    f.set_wall_ms(111);
    assert!(
        handle
            .apply_execute_ack(
                node,
                1,
                ExecuteAckPayload {
                    execution_id: running_id,
                    started_at_ms: 111,
                }
            )
            .await?
    );
    let (invite, consumed) = handle
        .execute_work(0, move |tx| {
            let invite = seed_invite(tx.conn(), admin, None, InviteTarget::Node(node), None)?;
            let consumed = seed_invite(tx.conn(), admin, None, InviteTarget::Node(node), Some(5))?;
            tx.conn().execute(
                "UPDATE nodes SET session_epoch = 7 WHERE node_id = ?1",
                [node.to_string()],
            )?;
            Ok::<_, WriteTxError<Infallible>>((invite, consumed))
        })
        .await?;

    f.set_wall_ms(100);
    let mut events = handle.subscribe_events()?;
    let (rollback_hook, mut rollback_observed) = oneshot::channel();
    let rolled_back = handle
        .execute_priority(PriorityKind::RevokeNode, move |tx| {
            assert_eq!(tx.revoke_node(actor, node)?, Some((node, 7)));
            tx.on_commit(move || {
                let _ = rollback_hook.send(());
            });
            Err::<(), _>(WriteTxError::Domain("reject after staging"))
        })
        .await;
    assert!(matches!(
        rolled_back,
        Err(WriteError::Domain("reject after staging"))
    ));
    assert!(matches!(
        rollback_observed.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Closed)
    ));
    assert!(matches!(
        events.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));
    assert!(!accepted_waiter.has_changed()?);
    assert_eq!(handle.status_snapshot().await?.access_revision, 0);
    assert_eq!(
        handle
            .read_snapshot(move |conn| { Ok::<_, StorageError>(invite_revoked_at(conn, invite)?) })
            .await?,
        None
    );

    let path = f.path();
    let (committed_hook, committed_observed) = oneshot::channel();
    let revoked = handle
        .execute_priority(PriorityKind::RevokeNode, move |tx| {
            let revoked = tx.revoke_node(actor, node)?;
            tx.on_commit(move || {
                let observed = open_reader(&path).and_then(|conn| {
                    Ok(conn.query_row(
                        "SELECT revoked_at_ms FROM nodes WHERE node_id = ?1",
                        [node.to_string()],
                        |row| row.get::<_, Option<i64>>(0),
                    )?)
                });
                let _ = committed_hook.send(observed);
            });
            Ok::<_, WriteTxError<Infallible>>(revoked)
        })
        .await?;
    assert_eq!(revoked, Some((node, 7)));
    assert_eq!(committed_observed.await??, Some(100));
    assert_eq!(handle.status_snapshot().await?.access_revision, 1);

    tokio::time::timeout(TIMEOUT, accepted_waiter.changed()).await??;
    for waiter in [&accepted_waiter, &running_waiter] {
        let snapshot = *waiter.borrow();
        assert_eq!(snapshot.state, ExecutionState::Unknown);
        assert_eq!(snapshot.finished_at_ms, Some(100));
    }
    assert!(handle.subscribe_waiter(accepted_id).await?.is_none());

    assert!(matches!(
        events.try_recv()?.envelope.event,
        Event::NodeRevoked(revoked_node) if revoked_node == node
    ));
    let mut finished_ids = BTreeSet::new();
    for _ in 0..2 {
        let event = events.try_recv()?;
        assert_eq!(event.envelope.actor_id, actor);
        let Event::ExecutionFinished(payload) = &event.envelope.event else {
            return Err("expected execution.finished".into());
        };
        assert_eq!(payload.state, ExecutionState::Unknown);
        assert_eq!(event.envelope.history_id, f.history_id);
        assert_eq!(payload.origin_history_id, f.history_id);
        assert_eq!(payload.edition_id, None);
        assert_eq!(
            event.envelope.revision,
            Some(if payload.execution_id == accepted_id {
                2
            } else {
                3
            })
        );
        assert_eq!(
            payload.error_code.as_deref(),
            Some(error_codes::NODE_REVOKED)
        );
        assert_eq!(payload.node_id, Some(node));
        assert_eq!(
            payload.duration_ms,
            Some(if payload.execution_id == accepted_id {
                90
            } else {
                0
            })
        );
        finished_ids.insert(payload.execution_id);
    }
    assert_eq!(finished_ids, BTreeSet::from([accepted_id, running_id]));
    handle
        .read_snapshot(move |conn| {
            assert_eq!(invite_revoked_at(conn, invite)?, Some(100));
            assert_eq!(invite_revoked_at(conn, consumed)?, None);
            for (execution, duration, revision) in [(accepted_id, 90, 2), (running_id, 0, 3)] {
                let summary: String = conn.query_row(
                    "SELECT summary_json FROM executions
                     WHERE execution_id = ?1 AND revision = ?2 AND state = 'unknown'
                       AND finished_at_ms = 100 AND late_receipt_at_ms IS NULL
                       AND result_bytes = 0 AND result_status = 'none'",
                    params![execution.to_string(), revision],
                    |row| row.get(0),
                )?;
                let summary: ExecutionSummary = serde_json::from_str(&summary)
                    .map_err(|_| StorageError::InvalidDatabase("invalid test execution summary"))?;
                assert!(
                    validate_terminal_summary(
                        TerminalExecutionState::Unknown,
                        &summary,
                        false,
                        false
                    )
                    .is_ok()
                );
                assert_eq!(
                    summary.error_code.as_deref(),
                    Some(error_codes::NODE_REVOKED)
                );
                assert_eq!(summary.duration_ms, Some(duration));
                assert_eq!(summary.effect_may_have_occurred, Some(true));
            }
            Ok::<_, StorageError>(())
        })
        .await?;

    // A ticket issued after the first revoke must still be cleared by a second
    // revoke in the same millisecond, with only one node-revoked event.
    let post_revoke = handle
        .execute_work(0, move |tx| {
            Ok::<_, WriteTxError<Infallible>>(seed_invite(
                tx.conn(),
                admin,
                None,
                InviteTarget::Node(node),
                None,
            )?)
        })
        .await?;
    assert_eq!(handle.revoke_node(actor, node).await?, Some((node, 7)));
    assert!(matches!(
        events.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));
    assert_eq!(
        handle
            .read_snapshot(move |conn| {
                Ok::<_, StorageError>(invite_revoked_at(conn, post_revoke)?)
            })
            .await?,
        Some(100)
    );
    // Revocation fences receipts even from the last issued epoch.
    assert_eq!(handle.status_snapshot().await?.access_revision, 1);
    let mut receipt = f.receipt(accepted_id, request_id, TerminalExecutionState::Failed);
    receipt.frame_epoch = 7;
    assert_eq!(
        handle.apply_receipt(receipt).await?,
        ReceiptOutcome::NotOwnedOrNotFound
    );
    assert!(matches!(
        events.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn disabling_demoted_manager_revokes_all_enrollment_relations_and_keeps_child_flags()
-> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let (handle, runtime) = f.start()?;
    let node = f.node;
    let admin = f.principal;
    let manager = PrincipalId::new_service();
    let second = NodeId::new();
    let stale = NodeId::new();
    let active_child = PrincipalId::new_agent();
    let individually_disabled_child = PrincipalId::new_agent();
    let invocation = handle.invoke(f.request(RequestId::new())).await?;
    let waiter = invocation.waiter.ok_or("missing waiter")?;
    let (issued, managed, reenroll, unrelated) = handle
        .execute_work(0, move |tx| {
            seed_admin_grant(tx.conn(), admin)?;
            tx.conn().execute(
                "INSERT INTO principals(principal_id, kind, name, created_at_ms, updated_at_ms)
                 VALUES (?1, 'service', 'former-orchestrator', 0, 0)",
                [manager.to_string()],
            )?;
            for (child, disabled_at) in [(active_child, None), (individually_disabled_child, Some(29))] {
                tx.conn().execute(
                    "INSERT INTO principals(principal_id, kind, name, managed_by_principal_id,
                                           disabled_at_ms, created_at_ms, updated_at_ms)
                     VALUES (?1, 'agent', ?1, ?2, ?3, 0, 0)",
                    params![child.to_string(), manager.to_string(), disabled_at],
                )?;
            }
            tx.conn().execute(
                "UPDATE nodes SET managed_by_principal_id = ?1, session_epoch = 5 WHERE node_id = ?2",
                params![manager.to_string(), node.to_string()],
            )?;
            for (id, history) in [(second, tx.history_id), (stale, HistoryId::new())] {
                tx.conn().execute(
                    "INSERT INTO nodes(node_id, history_id, session_epoch, name, credential_hmac,
                                       managed_by_principal_id, created_at_ms, updated_at_ms)
                     VALUES (?1, ?2, 6, ?1, ?1, ?3, 0, 0)",
                    params![id.to_string(), history.to_string(), manager.to_string()],
                )?;
            }
            let issued = seed_invite(tx.conn(), manager, None, InviteTarget::Name("issued"), None)?;
            let managed = seed_invite(tx.conn(), admin, Some(manager), InviteTarget::Name("managed"), None)?;
            let reenroll = seed_invite(tx.conn(), admin, None, InviteTarget::Node(node), None)?;
            let unrelated = seed_invite(tx.conn(), admin, None, InviteTarget::Name("unrelated"), None)?;
            Ok::<_, WriteTxError<Infallible>>((issued, managed, reenroll, unrelated))
        })
        .await?;
    let mut events = handle.subscribe_events()?;
    let mut watch = handle.subscribe_revocations()?;
    f.set_wall_ms(73);
    let close = handle
        .disable_principal(ActorId::Principal(admin), manager)
        .await?;
    let mut sessions = [(node, 5), (second, 6)];
    sessions.sort_unstable();
    assert_eq!(close.as_deref(), Some(sessions.as_slice()));
    assert_eq!(handle.status_snapshot().await?.access_revision, 1);
    assert_eq!(waiter.borrow().state, ExecutionState::Unknown);
    let signal = watch.try_recv()?;
    assert_eq!(signal.reason, RevocationReason::PrincipalDisabled(manager));
    assert_eq!(signal.affected_nodes, sessions.map(|(id, _)| id));
    assert_eq!(
        signal
            .affected_principals
            .iter()
            .copied()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([manager, active_child, individually_disabled_child])
    );
    assert!(matches!(
        events.try_recv()?.envelope.event,
        Event::PrincipalRevoked(id) if id == manager
    ));
    for (revoked, _) in sessions {
        assert!(matches!(
            events.try_recv()?.envelope.event,
            Event::NodeRevoked(id) if id == revoked
        ));
        if revoked == node {
            assert!(matches!(
                &events.try_recv()?.envelope.event,
                Event::ExecutionFinished(payload) if payload.execution_id == invocation.execution_id
            ));
        }
    }
    handle
        .read_snapshot(move |conn| {
            for (id, expected) in [(node, Some(73)), (second, Some(73)), (stale, None)] {
                let revoked_at: Option<i64> = conn.query_row(
                    "SELECT revoked_at_ms FROM nodes WHERE node_id = ?1",
                    [id.to_string()],
                    |row| row.get(0),
                )?;
                assert_eq!(revoked_at, expected);
            }
            for invite in [issued, managed, reenroll] {
                assert_eq!(invite_revoked_at(conn, invite)?, Some(73));
            }
            assert_eq!(invite_revoked_at(conn, unrelated)?, None);
            for (subject, expected) in [
                (manager, Some(73)),
                (active_child, None),
                (individually_disabled_child, Some(29)),
            ] {
                let disabled_at = conn.query_row(
                    "SELECT disabled_at_ms FROM principals WHERE principal_id = ?1",
                    [subject.to_string()],
                    |row| row.get::<_, Option<i64>>(0),
                )?;
                assert_eq!(disabled_at, expected);
            }
            Ok::<_, StorageError>(())
        })
        .await?;
    assert!(
        handle
            .disable_principal(ActorId::Principal(admin), manager)
            .await?
            .is_none()
    );
    assert_eq!(handle.status_snapshot().await?.access_revision, 1);
    assert!(matches!(
        events.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn concurrent_disable_and_grant_revoke_preserve_one_global_admin() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let (handle, runtime) = f.start()?;
    let first = f.principal;
    let second = PrincipalId::new_user();
    let second_grant = handle
        .execute_work(0, move |tx| {
            seed_admin_grant(tx.conn(), first)?;
            tx.conn().execute(
                "INSERT INTO principals(principal_id, kind, name, created_at_ms, updated_at_ms)
             VALUES (?1, 'admin', 'backup', 0, 0)",
                [second.to_string()],
            )?;
            Ok::<_, WriteTxError<Infallible>>(seed_admin_grant(tx.conn(), second)?)
        })
        .await?;
    let mut revocations = handle.subscribe_revocations()?;
    let (disabled, revoked) = tokio::join!(
        handle.disable_principal(ActorId::Principal(first), first),
        handle.revoke_grant(second_grant),
    );
    let signal = revocations.try_recv()?;
    assert!(matches!(
        revocations.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));
    match (disabled, revoked) {
        (Ok(Some(_)), Err(WriteError::Storage(StorageError::LastAdmin))) => {
            assert_eq!(signal.reason, RevocationReason::PrincipalDisabled(first));
            assert!(
                handle
                    .read_snapshot(move |conn| {
                        Ok::<_, StorageError>(conn.query_row(
                            "SELECT EXISTS(SELECT 1 FROM grants WHERE grant_id = ?1)",
                            [second_grant.to_string()],
                            |row| row.get::<_, bool>(0),
                        )?)
                    })
                    .await?
            );
        }
        (Err(WriteError::Storage(StorageError::LastAdmin)), Ok(true)) => {
            assert_eq!(signal.reason, RevocationReason::GrantRevoked(second_grant));
            assert_eq!(
                handle
                    .read_snapshot(move |conn| {
                        Ok::<_, StorageError>(principal_liveness(conn, first)?)
                    })
                    .await?,
                PrincipalLiveness::Enabled
            );
        }
        other => return Err(format!("unexpected concurrent mutation outcome {other:?}").into()),
    }
    let live = handle
        .read_snapshot(|conn| {
            Ok::<_, StorageError>(conn.query_row(
                "SELECT COUNT(*) FROM principals p JOIN grants g USING(principal_id)
             WHERE p.kind = 'admin' AND p.disabled_at_ms IS NULL
               AND g.capability = 'admin'",
                [],
                |row| row.get::<_, usize>(0),
            )?)
        })
        .await?;
    assert_eq!(live, 1);
    assert_eq!(handle.status_snapshot().await?.access_revision, 1);
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn revocation_and_cancellation_isolate_history_and_increment_only_on_change() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let (handle, runtime) = f.start()?;
    let node = f.node;
    let admin = f.principal;
    let actor = ActorId::Principal(admin);
    let stale = handle
        .invoke(f.request(RequestId::new()))
        .await?
        .execution_id;
    let live = handle
        .invoke(f.request(RequestId::new()))
        .await?
        .execution_id;
    let old_history = HistoryId::new();
    let invite = handle
        .execute_work(0, move |tx| {
            let invite = seed_invite(tx.conn(), admin, None, InviteTarget::Node(node), None)?;
            tx.conn().execute(
                "UPDATE executions SET origin_history_id = ?1 WHERE execution_id = ?2",
                params![old_history.to_string(), stale.to_string()],
            )?;
            tx.conn().execute(
                "UPDATE nodes SET history_id = ?1 WHERE node_id = ?2",
                params![old_history.to_string(), node.to_string()],
            )?;
            Ok::<_, WriteTxError<Infallible>>(invite)
        })
        .await?;
    assert_eq!(handle.revoke_node(actor, node).await?, None);
    assert_eq!(handle.status_snapshot().await?.access_revision, 0);
    handle
        .execute_work(0, move |tx| {
            assert_eq!(invite_revoked_at(tx.conn(), invite)?, None);
            tx.conn().execute(
                "UPDATE nodes SET history_id = ?1 WHERE node_id = ?2",
                params![tx.history_id.to_string(), node.to_string()],
            )?;
            Ok::<_, WriteTxError<Infallible>>(())
        })
        .await?;
    assert!(!handle.cancel_execution(stale).await?);
    f.set_wall_ms(11);
    assert!(handle.cancel_execution(live).await?);
    f.set_wall_ms(12);
    assert!(!handle.cancel_execution(live).await?);
    assert_eq!(handle.revoke_node(actor, node).await?, Some((node, 1)));
    handle.read_snapshot(move |conn| {
        assert_eq!(invite_revoked_at(conn, invite)?, Some(12));
        let snapshot = |id: ExecutionId| {
            conn.query_row(
                "SELECT revision, state, cancel_requested_at_ms FROM executions WHERE execution_id = ?1",
                [id.to_string()],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<i64>>(2)?)),
            )
        };
        assert_eq!(snapshot(stale)?, (1, "accepted".to_owned(), None));
        assert_eq!(snapshot(live)?, (3, "unknown".to_owned(), Some(11)));
        Ok::<_, StorageError>(())
    }).await?;
    assert_eq!(handle.status_snapshot().await?.access_revision, 1);
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    let (reopened, runtime) = f.start()?;
    assert_eq!(reopened.status_snapshot().await?.active_waiters_count, 0);
    assert!(reopened.subscribe_waiter(stale).await?.is_none());
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn revision_overflow_rolls_back_revocation_and_staged_events() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let (handle, runtime) = f.start()?;
    let node = f.node;
    let admin = f.principal;
    let actor = ActorId::Principal(admin);
    let execution = handle.invoke(f.request(RequestId::new())).await?;
    let id = execution.execution_id;
    let waiter = execution.waiter.ok_or("missing waiter")?;
    let invite = handle
        .execute_work(0, move |tx| {
            tx.conn().execute(
                "UPDATE executions SET revision = ?1 WHERE execution_id = ?2",
                params![i64::MAX, id.to_string()],
            )?;
            let invite = seed_invite(tx.conn(), admin, None, InviteTarget::Node(node), None)?;
            Ok::<_, WriteTxError<Infallible>>(invite)
        })
        .await?;
    let mut events = handle.subscribe_events()?;
    assert!(matches!(
        handle.cancel_execution(id).await,
        Err(WriteError::Storage(StorageError::Sqlite(
            rusqlite::Error::IntegralValueOutOfRange(..)
        )))
    ));
    assert!(matches!(
        handle.revoke_node(actor, node).await,
        Err(WriteError::Storage(StorageError::Sqlite(
            rusqlite::Error::IntegralValueOutOfRange(..)
        )))
    ));
    assert_eq!(handle.status_snapshot().await?.access_revision, 0);
    assert!(!waiter.has_changed()?);
    assert!(matches!(
        events.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));
    handle
        .read_snapshot(move |conn| {
            assert_eq!(invite_revoked_at(conn, invite)?, None);
            let revision: i64 = conn.query_row(
                "SELECT e.revision FROM executions e JOIN nodes n USING (node_id)
             WHERE e.execution_id = ?1 AND e.state = 'accepted' AND e.cancel_requested_at_ms IS NULL
               AND n.revoked_at_ms IS NULL",
                [id.to_string()],
                |r| r.get(0),
            )?;
            assert_eq!(revision, i64::MAX);
            Ok::<_, StorageError>(())
        })
        .await?;
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn exact_grant_revoke_invalidates_access_once_and_token_revoke_does_not() -> TestResult {
    let f = Fixture::create(StorageConfig::default())?;
    let (handle, runtime) = f.start()?;
    let profile = f.seed_profile(&handle).await?;
    let edition = f.edition_id;
    let node = f.node;
    let owner = f.principal;
    let pinned = GrantId::new();
    let follow = GrantId::new();
    handle
        .execute_work(0, move |tx| {
            for (grant, pin) in [(pinned, Some(edition)), (follow, None)] {
                tx.conn().execute(
                "INSERT INTO grants(grant_id, principal_id, profile_id, edition_id, follow, node_id,
                                    capability, created_by, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'invoke', ?2, 0)",
                params![grant.to_string(), owner.to_string(), profile.to_string(),
                        pin.map(|id| id.to_string()), pin.is_none(), node.to_string()],
            )?;
            }
            Ok::<_, WriteTxError<Infallible>>(())
        })
        .await?;
    let mut watch = handle.subscribe_revocations()?;
    assert!(handle.revoke_grant(pinned).await?);
    assert!(!handle.revoke_grant(pinned).await?);
    assert_eq!(handle.status_snapshot().await?.access_revision, 1);
    let signal = watch.try_recv()?;
    assert_eq!(signal.reason, RevocationReason::GrantRevoked(pinned));
    assert_eq!(signal.affected_principals, [owner]);
    assert!(
        handle
            .revoke_token(ActorId::Principal(owner), f.token)
            .await?
    );
    assert_eq!(
        watch.try_recv()?.reason,
        RevocationReason::TokenRevoked(f.token)
    );
    assert_eq!(handle.status_snapshot().await?.access_revision, 1);
    assert!(handle.revoke_grant(follow).await?);
    assert_eq!(
        watch.try_recv()?.reason,
        RevocationReason::GrantRevoked(follow)
    );
    assert_eq!(handle.status_snapshot().await?.access_revision, 2);
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}
