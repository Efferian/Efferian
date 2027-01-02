use crate::{
    storage::{StorageClock, WriteError, id},
    test_support::send_json,
};
use efferian_protocol::{ActorId, error_codes as code};
use rusqlite::OptionalExtension;
use tokio::sync::oneshot;

use super::*;

impl Fixture {
    // Use real enrollment, catalog, admission, writer and bridge. Intercept the
    // session queue at its consumer to observe non-delivery without a timeout.
    async fn queued(&self, with_account: bool) -> TestResult<(TestTool, mpsc::Receiver<Outgoing>)> {
        let (node, _) = self.enrollment("queue").await?;
        let pin = if with_account {
            let (status, response) = self
                .hub
                .request_admin(
                    Method::PUT,
                    "/v1/accounts/reader?visibility=shared",
                    Some(json!({
                        "expected":{"kind":"absent"},
                        "target":{"kind":"managed"},
                        "secret":{"kind":"secret_kv","entries":{"token":"fixture-value"}}
                    })),
                )
                .await?;
            assert_eq!(status, StatusCode::CREATED, "{response}");
            Some(json!({
                "account_id":response["account"]["account_id"], "kind":"secret_kv", "secret_version":1
            }))
        } else {
            None
        };
        let tool = self.stage_tool(node, pin).await?;
        self.hub
            .write(move |conn| {
                conn.execute(
                "UPDATE nodes SET session_epoch=1, max_concurrent_executions=4 WHERE node_id=?1",
                [node.to_string()],
            )?;
                Ok(())
            })
            .await?;
        let (socket, receiver, _stop) = session_queue();
        self.live.shared.registry().nodes.insert(
            node,
            Session {
                epoch: 1,
                enqueued: 0,
                socket,
                ready: Some(ReadyNode {
                    epoch: 1,
                    max_concurrent_executions: 4,
                }),
            },
        );
        Ok((tool, receiver))
    }

    pub(super) fn post(
        &self,
        tool: &TestTool,
        key: RequestKey,
    ) -> JoinHandle<TestResult<(StatusCode, Value)>> {
        let state = self.hub.state.clone();
        let router = self.hub.router.clone();
        let token = self.hub.admin_token.clone();
        let path = tool.path();
        let body = tool.body(self, key);
        tokio::spawn(async move {
            send_json(&state, &router, Method::POST, &path, &token, Some(body)).await
        })
    }

    pub(super) async fn recorded(&self, key: RequestKey) -> TestResult<Option<Job>> {
        let id = self
            .hub
            .state
            .storage
            .read_snapshot(move |conn| {
                conn.query_row(
                    "SELECT execution_id FROM executions WHERE request_id=?1",
                    [key.request_id.canonical_str()],
                    |row| id(row, 0),
                )
                .optional()
                .map_err(StorageError::from)
            })
            .await?;
        Ok(id.map(|id| Job { id, key }))
    }

    async fn non_delivery(&self, job: Job, reason: &str) -> TestResult {
        let row = self.state(job).await?;
        assert_eq!(row.state, "failed");
        assert_eq!(row.summary["error_code"], reason);
        assert_eq!(row.summary["effect_may_have_occurred"], false);
        assert_eq!((row.revision, row.finished, row.late), (2, 1, 0));
        assert!(
            self.hub
                .state
                .storage
                .subscribe_waiter(job.id)
                .await?
                .is_none()
        );
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
enum Change {
    NewEpoch,
    Reconcile,
    Revoke,
    Rotate,
    DisableAccount,
    Disable,
    RevokeToken,
    RestrictToken,
    ExpireToken,
    ExpireExecution,
    Close,
    Stop,
    StopBridge,
    Abort,
    CommitFailure,
}

#[tokio::test]
async fn admission_and_a_sibling_policy_change_in_both_writer_orders() -> TestResult {
    for (change, reason) in [
        (Change::NewEpoch, code::NODE_DISCONNECTED_BEFORE_DISPATCH),
        (Change::Reconcile, code::NODE_DISCONNECTED_BEFORE_DISPATCH),
        (Change::Revoke, code::NODE_REVOKED),
        (Change::Rotate, code::REVISION_CONFLICT),
        (Change::DisableAccount, code::REVISION_CONFLICT),
        (Change::Disable, code::TOOL_DISABLED),
        (Change::RevokeToken, code::FORBIDDEN),
        (Change::RestrictToken, code::FORBIDDEN),
    ] {
        ordered(change, true, None).await?;
        ordered(change, false, Some(reason)).await?;
    }
    Ok(())
}

#[tokio::test]
async fn dispatch_checks_the_clock_and_session_after_every_commit_hook() -> TestResult {
    for (change, reason) in [
        (Change::ExpireToken, code::FORBIDDEN),
        (Change::ExpireExecution, code::DEADLINE_EXCEEDED),
        (Change::Close, code::NODE_DISCONNECTED_BEFORE_DISPATCH),
        (Change::Stop, code::HUB_SHUTTING_DOWN),
        (Change::StopBridge, code::HUB_SHUTTING_DOWN),
    ] {
        ordered(change, false, Some(reason)).await?;
    }
    Ok(())
}

#[tokio::test]
async fn neither_rollback_nor_an_uncertain_commit_dispatches() -> TestResult {
    for change in [Change::Abort, Change::CommitFailure] {
        ordered(change, false, None).await?;
    }
    Ok(())
}

// Block a previous batch until the HTTP work and its sibling are queued.
// The sibling also proves the same-batch ordering through dispatch_pending.
async fn ordered(change: Change, change_first: bool, failure: Option<&str>) -> TestResult {
    let fixture = Fixture::start().await?;
    let (tool, receiver) = fixture
        .queued(matches!(change, Change::Rotate | Change::DisableAccount))
        .await?;
    let storage = &fixture.hub.state.storage;
    let (release, writer) = pause_writer(storage).await?;
    let key = fixture.key();
    let node = tool.node;
    let state = fixture.hub.state.clone();
    let clock = fixture.hub.clock.clone();
    let mut sibling = std::pin::pin!(storage.execute_work(0, move |tx| {
        let existing = tx
            .conn()
            .query_row("SELECT execution_id FROM executions", [], |row| id(row, 0))
            .optional()?;
        assert_eq!(existing.is_none(), change_first, "{change:?}");
        if let Some(id) = existing {
            assert!(tx.dispatch_pending(id), "{change:?}");
        }
        let conn = tx.conn();
        match change {
            Change::NewEpoch | Change::Reconcile => {
                conn.execute("UPDATE nodes SET session_epoch=2", [])?;
                if matches!(change, Change::Reconcile) {
                    tx.reconcile_node(
                        node,
                        2,
                        4,
                        RosterSyncPayload {
                            platform_os: PlatformOs::Linux,
                            platform_arch: "x86_64".into(),
                            allowed_cwd_roots: vec!["/work".into()],
                            max_concurrent_executions: 4,
                            active_execution_ids: vec![],
                            pending_receipt_count: 0,
                        },
                    )?;
                }
            }
            Change::Revoke => {
                tx.revoke_node(ActorId::Hub(tx.hub_id), node)?;
            }
            Change::Rotate => {
                conn.execute("UPDATE accounts SET secret_version=2", [])?;
            }
            Change::DisableAccount => {
                conn.execute("UPDATE accounts SET disabled_at_ms=1", [])?;
            }
            Change::Disable => {
                conn.execute("UPDATE tools SET disabled_at_ms=1", [])?;
            }
            Change::RevokeToken => {
                conn.execute("UPDATE auth_tokens SET revoked_at_ms=1", [])?;
            }
            Change::RestrictToken => {
                conn.execute("UPDATE auth_tokens SET max_capability='invoke'", [])?;
            }
            Change::ExpireToken => {
                let expiry = clock.wall_now_ms() + 1;
                conn.execute("UPDATE auth_tokens SET expires_at_ms=?1", [expiry])?;
                tx.on_commit(move || clock.set(expiry));
            }
            Change::ExpireExecution => {
                let deadline =
                    conn.query_row("SELECT deadline_at_ms FROM executions", [], |row| {
                        row.get(0)
                    })?;
                tx.on_commit(move || clock.set(deadline));
            }
            Change::Close => tx.on_commit(move || {
                state
                    .bridge
                    .close_session(node, 1, BridgeCloseReason::Superseded);
            }),
            Change::Stop => tx.on_commit(move || state.stop()),
            Change::StopBridge => tx.on_commit(move || state.bridge.begin_shutdown()),
            Change::Abort => conn.execute_batch("INSERT INTO missing_table VALUES(1)")?,
            Change::CommitFailure => conn.execute_batch(
                "PRAGMA defer_foreign_keys=ON;
                 UPDATE nodes SET managed_by_principal_id='missing'",
            )?,
        }
        Ok::<_, WriteTxError<Infallible>>(())
    }));
    if change_first {
        assert!(poll!(sibling.as_mut()).is_pending());
    }
    let post = fixture.post(&tool, key);
    wait_for_queue(storage, 1 + usize::from(change_first)).await?;
    if !change_first {
        assert!(poll!(sibling.as_mut()).is_pending());
    }
    let mut barrier = std::pin::pin!(storage.work_barrier());
    assert!(poll!(barrier.as_mut()).is_pending());
    release.send(()).map_err(|_| "writer stopped")?;
    writer.await?;
    match change {
        Change::Abort => assert!(matches!(sibling.await, Err(WriteError::PreCommitAborted))),
        Change::CommitFailure => assert!(matches!(
            sibling.await,
            Err(WriteError::CommitOutcomeUnknown)
        )),
        _ => sibling.await?,
    }
    barrier.await?;
    assert!(receiver.is_empty(), "{change:?}");
    let recorded = fixture.recorded(key).await?;
    let (status, body) = post.await??;
    match failure {
        Some(reason) => {
            let job = recorded.ok_or("execution was not recorded")?;
            fixture.non_delivery(job, reason).await?;
            if matches!(change, Change::RevokeToken | Change::ExpireToken) {
                assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
            } else if matches!(change, Change::RestrictToken) {
                assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            } else {
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(body["execution_id"], json!(job.id));
                assert_eq!(body["state"], "failed");
            }
        }
        None => {
            assert!(!status.is_success(), "{body}");
            assert!(recorded.is_none(), "{change:?}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn queue_rejection_is_final_but_a_later_revoke_of_sent_work_is_unknown() -> TestResult {
    let fixture = Fixture::start().await?;
    let (tool, mut receiver) = fixture.queued(false).await?;
    let first = fixture.dispatch(&tool, 1).await?;
    let request = fixture.key();
    let (status, response) = fixture.post(&tool, request).await??;
    assert_eq!(status, StatusCode::OK, "{response}");
    let failed = fixture
        .recorded(request)
        .await?
        .ok_or("missing second test")?;
    fixture
        .non_delivery(failed, code::NODE_WS_BACKPRESSURE)
        .await?;
    let frame = receiver.try_recv()?;
    assert_eq!(frame.frame.as_slice(), tool.frame(1, first)?.bytes());
    drop(frame);

    // Releasing the slot cannot turn a replay into a new submission.
    assert_eq!(fixture.post(&tool, request).await??, (status, response));
    assert!(receiver.is_empty());
    let (status, _) = fixture
        .hub
        .request_admin(
            Method::POST,
            &format!("/v1/nodes/{}/revoke", tool.node),
            None,
        )
        .await?;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let unknown = fixture.state(first).await?;
    assert_eq!(unknown.state, "unknown");
    assert_eq!(unknown.summary["effect_may_have_occurred"], true);
    assert_eq!(unknown.finished, 1);
    fixture
        .non_delivery(failed, code::NODE_WS_BACKPRESSURE)
        .await?;
    Ok(())
}

#[tokio::test]
async fn losing_the_http_observer_after_commit_cannot_drop_or_duplicate_the_frame() -> TestResult {
    let fixture = Fixture::start().await?;
    let (tool, mut receiver) = fixture.queued(false).await?;
    let storage = &fixture.hub.state.storage;
    let (release, writer) = pause_writer(storage).await?;
    let key = fixture.key();
    let request = fixture.post(&tool, key);
    wait_for_queue(storage, 1).await?;
    let (ready, committed) = oneshot::channel();
    let (resume, wait) = oneshot::channel();
    let mut hook = std::pin::pin!(storage.execute_work(0, move |tx| {
        tx.on_commit(move || {
            let _ = ready.send(());
            let _ = wait.blocking_recv();
        });
        Ok::<_, WriteTxError<Infallible>>(())
    }));
    assert!(poll!(hook.as_mut()).is_pending());
    let mut barrier = std::pin::pin!(storage.work_barrier());
    assert!(poll!(barrier.as_mut()).is_pending());
    release.send(()).map_err(|_| "writer stopped")?;
    writer.await?;
    tokio::time::timeout(Duration::from_secs(3), committed).await??;
    assert!(poll!(barrier.as_mut()).is_pending());
    assert!(receiver.is_empty());
    let job = fixture
        .recorded(key)
        .await?
        .ok_or("missing committed test")?;
    request.abort();
    assert!(matches!(request.await, Err(error) if error.is_cancelled()));
    resume
        .send(())
        .map_err(|_| "dispatch skipped the commit hook")?;
    barrier.await?;
    let frame = receiver.try_recv()?;
    hook.await?;
    assert_eq!(frame.frame.as_slice(), tool.frame(1, job)?.bytes());
    drop(frame);
    let (status, replay) = fixture.post(&tool, key).await??;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(replay["execution_id"], json!(job.id));
    assert!(receiver.is_empty());
    Ok(())
}

#[tokio::test]
async fn dispatch_rejects_account_bound_to_an_upstream_with_revision_conflict() -> TestResult {
    let fixture = Fixture::start().await?;
    let (node, _) = fixture.enrollment("queue").await?;
    let (status, acc) = fixture
        .hub
        .request_admin(
            Method::PUT,
            "/v1/accounts/http-reader?visibility=shared",
            Some(json!({
                "expected": {"kind": "absent"},
                "target": {"kind": "managed"},
                "secret": {
                    "kind": "http_auth",
                    "auth": {"kind": "bearer", "token": "fixture-value"},
                },
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{acc}");
    let pin = json!({
        "account_id": acc["account"]["account_id"],
        "kind": "http_auth",
        "secret_version": 1,
    });
    let slug = format!("http-{node}");
    let body = json!({
        "expected": {"kind": "absent"},
        "proposed_version": 1,
        "pins": {"kind": "managed", "node_ids": [node], "account": pin},
        "candidate": {
            "example": {},
            "kind": "managed",
            "account": pin,
            "definition": {
                "description": "Managed HTTP tool",
                "input_schema": {"type": "object"},
                "spec": {
                    "kind": "http",
                    "method": "GET",
                    "base_url": "https://api.example/v1",
                    "path_segments": [],
                    "query": {},
                    "headers": {},
                    "account_id": pin["account_id"],
                    "target_selector": {"kind": "fixed", "node_ids": [node]},
                    "runtime_ms": 30_000,
                    "max_output_bytes": 1024,
                },
            },
        },
    });
    let definition = serde_json::from_value(body["candidate"]["definition"].clone())?;
    let (status, staged) = fixture
        .hub
        .request_admin(Method::PUT, &format!("/v1/tools/{slug}"), Some(body))
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{staged}");
    let tool = TestTool {
        node,
        slug,
        id: serde_json::from_value(staged["tool_id"].clone())?,
        digest: serde_json::from_value(staged["definition_digest"].clone())?,
        definition,
        account: Some(pin),
    };
    fixture
        .hub
        .write(move |conn| {
            conn.execute(
                "UPDATE nodes SET session_epoch=1, max_concurrent_executions=4 WHERE node_id=?1",
                [node.to_string()],
            )?;
            Ok(())
        })
        .await?;
    let (socket, receiver, _stop) = session_queue();
    fixture.live.shared.registry().nodes.insert(
        node,
        Session {
            epoch: 1,
            enqueued: 0,
            socket,
            ready: Some(ReadyNode {
                epoch: 1,
                max_concurrent_executions: 4,
            }),
        },
    );

    let storage = &fixture.hub.state.storage;
    let (release, writer) = pause_writer(storage).await?;

    // Queue a sibling mutation binding ONLY `upstream_id` (leaving `kind = 'http_auth'`,
    // `visibility`, `secret_version`, and `disabled_at_ms` unchanged) so this test
    // strictly isolates the `AND a.upstream_id IS NULL` predicate in dispatch.rs.
    let key = fixture.key();
    let post = fixture.post(&tool, key);
    wait_for_queue(storage, 1).await?;
    let upstream_id = efferian_protocol::UpstreamId::new().to_string();
    let mut retarget = std::pin::pin!(storage.execute_work(256, move |tx| {
        tx.conn().execute(
            "INSERT INTO upstreams(upstream_id, slug, url, registration_mode, created_at_ms, updated_at_ms)
             VALUES (?1, 'ci', 'https://ci.example/mcp', 'streamable_http', 0, 0)",
            [&upstream_id],
        )?;
        tx.conn().execute(
            "UPDATE accounts SET upstream_id = ?1 WHERE slug = 'http-reader'",
            [&upstream_id],
        )?;
        Ok::<_, WriteTxError<Infallible>>(())
    }));
    assert!(poll!(retarget.as_mut()).is_pending());
    let mut barrier = std::pin::pin!(storage.work_barrier());
    assert!(poll!(barrier.as_mut()).is_pending());
    release.send(()).map_err(|_| "writer stopped")?;
    writer.await?;
    retarget.await?;
    barrier.await?;
    assert!(receiver.is_empty());
    let job = fixture
        .recorded(key)
        .await?
        .ok_or("execution was not recorded")?;
    fixture.non_delivery(job, code::REVISION_CONFLICT).await?;
    let (status, body) = post.await??;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "failed");
    Ok(())
}
