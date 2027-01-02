use std::{convert::Infallible, sync::atomic::Ordering};

use efferian_protocol::local::LocalId;
use efferian_protocol::{
    BridgeMessage, BridgeReceiver, HistoryId, HubId, PrincipalId, ProcessInput, RequestId,
    ResolvedAction, decode_bridge_frame,
};
use http::Method;
use serde_json::{Map, json};
use tokio::task::JoinHandle;

use super::{fixture::Fixture, *};
use crate::{
    storage::StorageError,
    test_support::{TestResult, pause_writer, send_json, wait_for_queue},
};

impl Fixture {
    fn send(
        &self,
        request: &ToolTestRequest,
    ) -> TestResult<JoinHandle<TestResult<(StatusCode, Value)>>> {
        let state = self.hub.state.clone();
        let router = self.hub.router.clone();
        let token = self.hub.admin_token.clone();
        let body = serde_json::to_value(request)?;
        Ok(tokio::spawn(async move {
            send_json(
                &state,
                &router,
                Method::POST,
                "/v1/tools/example/test",
                &token,
                Some(body),
            )
            .await
        }))
    }

    async fn assert_error(
        &self,
        request: &ToolTestRequest,
        status: StatusCode,
        code: &str,
    ) -> TestResult {
        let (actual, error) = self.post(request).await?;
        assert_eq!(actual, status, "{error}");
        assert_eq!(error["code"], code);
        Ok(())
    }

    async fn count(&self) -> TestResult<usize> {
        Ok(self
            .hub
            .state
            .storage
            .read_snapshot(|conn| {
                conn.query_row("SELECT count(*) FROM executions", [], |row| row.get(0))
                    .map_err(StorageError::from)
            })
            .await?)
    }
}

#[tokio::test]
async fn local_freeze_drains_an_enqueued_test_after_its_http_client_exits() -> TestResult {
    let f = Fixture::start(4, 4).await?;
    let storage = &f.hub.state.storage;
    let (release, blocker) = pause_writer(storage).await?;
    let entered = f.send(&f.request)?;
    wait_for_queue(storage, 1).await?;
    entered.abort();
    assert!(entered.await.is_err_and(|e| e.is_cancelled()));

    let attempt = LocalId::new();
    storage.freeze_admission(attempt)?;
    let mut barrier = Box::pin(storage.verify_quiescent(attempt));
    assert!(futures_util::poll!(barrier.as_mut()).is_pending());
    assert_eq!(storage.queued_work_count(), 2);
    let new = ToolTestRequest {
        request_id: RequestId::new(),
        ..f.request.clone()
    };
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        f.assert_error(
            &new,
            StatusCode::SERVICE_UNAVAILABLE,
            code::ADMISSION_CLOSED,
        ),
    )
    .await??;
    assert_eq!(storage.queued_work_count(), 2);
    assert_eq!(f.count().await?, 0);
    assert!(f.bridge.frames().is_empty());

    release.send(()).map_err(|()| "writer stopped")?;
    blocker.await?;
    assert!(!barrier.await?);
    let (status, record) = f.post(&f.request).await?;
    assert_eq!(status, StatusCode::ACCEPTED, "{record}");
    assert_eq!(record["state"], "accepted");
    let changed = ToolTestRequest {
        node_id: NodeId::new(),
        ..f.request.clone()
    };
    f.assert_error(&changed, StatusCode::CONFLICT, code::REQUEST_ID_CONFLICT)
        .await?;
    let unauthorized = ToolTestRequest {
        caller_principal_id: PrincipalId::new_user(),
        ..f.request.clone()
    };
    f.assert_error(&unauthorized, StatusCode::FORBIDDEN, code::FORBIDDEN)
        .await?;
    f.assert_error(
        &new,
        StatusCode::SERVICE_UNAVAILABLE,
        code::ADMISSION_CLOSED,
    )
    .await?;
    assert_eq!(f.count().await?, 1);
    assert_eq!(f.bridge.frames().len(), 1);

    storage.resume_admission(attempt)?;
    assert_eq!(f.post(&new).await?.0, StatusCode::ACCEPTED);
    assert_eq!(f.count().await?, 2);
    assert_eq!(f.bridge.frames().len(), 2);
    f.hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn local_stale_generation_cannot_enqueue_but_observes_a_concurrent_replay_or_conflict()
-> TestResult {
    for (winner, changed) in [(false, false), (true, false), (true, true)] {
        let f = Fixture::start(4, 4).await?;
        let storage = &f.hub.state.storage;
        let (paused, release) = f.bridge.pause_readiness(false);
        let stale = f.send(&f.request)?;
        tokio::time::timeout(std::time::Duration::from_secs(3), paused).await??;
        let mut winning_record = Value::Null;
        if winner {
            let mut other = f.request.clone();
            if changed {
                other.arguments.insert("sku".into(), json!("A2"));
            }
            let (status, record) = f.post(&other).await?;
            assert_eq!(status, StatusCode::ACCEPTED, "{record}");
            winning_record = record;
        }
        let attempt = LocalId::new();
        storage.freeze_admission(attempt)?;
        assert_eq!(storage.verify_quiescent(attempt).await?, !winner);
        storage.resume_admission(attempt)?;
        release.send(()).map_err(|()| "reader stopped")?;
        let (status, body) = stale.await??;
        if !winner {
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(body["code"], code::ADMISSION_CLOSED);
        } else if changed {
            assert_eq!(status, StatusCode::CONFLICT);
            assert_eq!(body["code"], code::REQUEST_ID_CONFLICT);
        } else {
            assert_eq!(status, StatusCode::ACCEPTED);
            assert_eq!(body, winning_record);
        }
        assert_eq!(f.count().await?, usize::from(winner));
        assert_eq!(f.bridge.frames().len(), usize::from(winner));
        f.hub.shutdown().await;
    }
    Ok(())
}

#[tokio::test]
async fn local_replay_after_freeze_still_needs_current_authority() -> TestResult {
    let f = Fixture::start(4, 4).await?;
    let storage = &f.hub.state.storage;
    let (paused, release) = f.bridge.pause_readiness(false);
    let stale = f.send(&f.request)?;
    tokio::time::timeout(std::time::Duration::from_secs(3), paused).await??;
    assert_eq!(f.post(&f.request).await?.0, StatusCode::ACCEPTED);
    let attempt = LocalId::new();
    storage.freeze_admission(attempt)?;
    let (_, tokens) = f.hub.request_admin(Method::GET, "/v1/tokens", None).await?;
    let admin_token = tokens["items"][0]["token_id"]
        .as_str()
        .ok_or("missing admin token id")?;
    let (status, _) = f
        .hub
        .request_admin(
            Method::POST,
            &format!("/v1/tokens/{admin_token}/revoke"),
            None,
        )
        .await?;
    assert_eq!(status, StatusCode::NO_CONTENT);
    release.send(()).map_err(|()| "reader stopped")?;
    let (status, error) = stale.await??;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{error}");
    assert_eq!(f.count().await?, 1);
    assert_eq!(f.bridge.frames().len(), 1);
    storage.resume_admission(attempt)?;
    f.hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn first_submission_and_concurrent_replays_share_one_execution_and_slot() -> TestResult {
    for (hub_limit, roster_limit) in [(1, 4), (4, 1)] {
        let f = Fixture::start(hub_limit, roster_limit).await?;
        let storage = &f.hub.state.storage;
        let (release, blocker) = pause_writer(storage).await?;
        let first = f.send(&f.request)?;
        wait_for_queue(storage, 1).await?;
        let second = f.send(&f.request)?;
        wait_for_queue(storage, 2).await?;
        let next = ToolTestRequest {
            request_id: RequestId::new(),
            ..f.request.clone()
        };
        let third = f.send(&next)?;
        wait_for_queue(storage, 3).await?;
        release.send(()).map_err(|()| "writer stopped")?;
        blocker.await?;
        let (status, record) = first.await??;
        assert_eq!(status, StatusCode::ACCEPTED, "{record}");
        assert_eq!(second.await??, (status, record.clone()));
        let (busy, error) = third.await??;
        assert_eq!(busy, StatusCode::TOO_MANY_REQUESTS, "{error}");
        assert_eq!(error["code"], code::NODE_BUSY);
        assert_eq!(f.count().await?, 1);
        assert_eq!(record["invoke_kind"], "tool_test");
        assert_eq!(record["credential_version"], 1);
        assert_eq!(record["definition_digest"], f.request.definition_digest);
        assert!(record.get("payload").is_none());
        let envelope = {
            let frames = f.bridge.frames();
            assert_eq!(frames.len(), 1);
            decode_bridge_frame(frames[0].bytes(), BridgeReceiver::Node)?
        };
        assert_eq!(envelope.epoch, 1);
        let BridgeMessage::ExecuteReq(request) = envelope.message else {
            return Err("wrong bridge message".into());
        };
        assert_eq!(record["execution_id"], request.execution_id.to_string());
        assert_eq!(request.request_key, f.request.request_key());
        assert_eq!(
            request.env_secrets["TOKEN"].expose_secret(),
            "private-value"
        );
        let ResolvedAction::Command {
            io: ProcessInput::Json { stdin_json },
            ..
        } = request.action
        else {
            return Err("wrong process mode".into());
        };
        assert_eq!(stdin_json.expose_secret(), r#"{"sku":"A1"}"#);
        let expected = request.execution_id;
        let deadline = storage
            .read_snapshot(move |conn| {
                conn.query_row(
                    "SELECT deadline_at_ms - created_at_ms FROM executions
                 WHERE execution_id = ?1 AND invoke_kind='tool_test' AND profile_id IS NULL
                   AND edition_id IS NULL AND node_session_epoch=1 AND credential_version=1",
                    [expected.to_string()],
                    |row| row.get::<_, i64>(0),
                )
                .map_err(StorageError::from)
            })
            .await?;
        assert_eq!(deadline, 60_000);

        // A replay bypasses slot availability, readiness, rotation, a disabled
        // tool and the freshness limit. Its original metadata must not change.
        f.bridge.ready.store(false, Ordering::SeqCst);
        f.assert_error(&next, StatusCode::SERVICE_UNAVAILABLE, code::NODE_OFFLINE)
            .await?;
        f.hub
            .write(|conn| {
                conn.execute("UPDATE accounts SET secret_version=2", [])?;
                conn.execute("UPDATE tools SET disabled_at_ms=1", [])?;
                Ok(())
            })
            .await?;
        f.hub
            .clock
            .set(f.request.request_id.timestamp_ms() + DEFAULT_REQUEST_ID_MAX_AGE_MS + 1);
        let replay = ToolTestRequest {
            wait_ms: Some(1),
            ..f.request.clone()
        };
        assert_eq!(f.post(&replay).await?, (status, record));
        let mut changed_args = replay.clone();
        changed_args.arguments.insert("sku".into(), json!("A2"));
        let mut changed_secret = replay.account.ok_or("missing account")?;
        changed_secret.secret_version = NonZeroU64::MIN.checked_add(1).ok_or("invalid version")?;
        for different in [
            ToolTestRequest {
                node_id: NodeId::new(),
                ..replay.clone()
            },
            ToolTestRequest {
                definition_digest: "0".repeat(64),
                ..replay.clone()
            },
            ToolTestRequest {
                account: Some(changed_secret),
                ..replay.clone()
            },
            ToolTestRequest {
                account: None,
                ..replay
            },
            changed_args,
        ] {
            f.assert_error(&different, StatusCode::CONFLICT, code::REQUEST_ID_CONFLICT)
                .await?;
        }
        assert_eq!(f.bridge.frames().len(), 1);
        assert_eq!(f.count().await?, 1);
        f.hub.shutdown().await;
    }
    Ok(())
}

#[tokio::test]
async fn freshness_window_is_inclusive_and_checked_again_in_the_writer() -> TestResult {
    let f = Fixture::start(8, 8).await?;
    for (offset, allowed) in [
        (-DEFAULT_REQUEST_ID_MAX_FUTURE_SKEW_MS - 1, false),
        (-DEFAULT_REQUEST_ID_MAX_FUTURE_SKEW_MS, true),
        (DEFAULT_REQUEST_ID_MAX_AGE_MS, true),
        (DEFAULT_REQUEST_ID_MAX_AGE_MS + 1, false),
    ] {
        let request = ToolTestRequest {
            request_id: RequestId::new(),
            ..f.request.clone()
        };
        f.hub.clock.set(request.request_id.timestamp_ms() + offset);
        if allowed {
            let (status, record) = f.post(&request).await?;
            assert_eq!(status, StatusCode::ACCEPTED, "{record}");
        } else {
            f.assert_error(&request, StatusCode::BAD_REQUEST, code::REQUEST_ID_EXPIRED)
                .await?;
        }
    }

    // All three requests pass the first read at the last admissible
    // millisecond. Advance the clock between savepoints in the same commit.
    let storage = f.hub.state.storage.clone();
    let last = f.request.request_id.timestamp_ms() + DEFAULT_REQUEST_ID_MAX_AGE_MS;
    f.hub.clock.set(last);
    let mut another = f.request.request_id.canonical_str();
    let digit = if another.pop() == Some('0') { '1' } else { '0' };
    another.push(digit);
    let distinct = ToolTestRequest {
        request_id: another.parse()?,
        ..f.request.clone()
    };
    let (release, blocker) = pause_writer(&storage).await?;
    let first = f.send(&f.request)?;
    wait_for_queue(&storage, 1).await?;
    let clock = f.hub.clock.clone();
    let advance = storage.execute_work(0, move |_| {
        clock.set(last + 1);
        Ok::<_, WriteTxError<Infallible>>(())
    });
    tokio::pin!(advance);
    assert!(futures_util::poll!(advance.as_mut()).is_pending());
    let replay = f.send(&f.request)?;
    let expired = f.send(&distinct)?;
    wait_for_queue(&storage, 4).await?;
    release.send(()).map_err(|()| "writer stopped")?;
    blocker.await?;
    advance.await?;
    let (status, record) = first.await??;
    assert_eq!(status, StatusCode::ACCEPTED, "{record}");
    assert_eq!(replay.await??, (status, record));
    let (status, error) = expired.await??;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert_eq!(error["code"], code::REQUEST_ID_EXPIRED);
    assert_eq!(f.bridge.frames().len(), 3);
    assert_eq!(f.count().await?, 3);
    f.hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn invalid_input_or_changed_identity_cannot_create_or_replay_a_test() -> TestResult {
    let f = Fixture::start(4, 4).await?;
    let mut wrong = f.request.clone();
    wrong.arguments.insert("sku".into(), json!(true));
    f.assert_error(&wrong, StatusCode::BAD_REQUEST, code::INVALID_ARGUMENTS)
        .await?;
    let oversized = ToolTestRequest {
        wait_ms: Some(MAX_WAIT_MS + 1),
        ..f.request.clone()
    };
    f.assert_error(&oversized, StatusCode::BAD_REQUEST, code::INVALID_INPUT)
        .await?;
    let absent = ToolTestRequest {
        tool_version: NonZeroU64::MIN.checked_add(1).ok_or("invalid version")?,
        ..f.request.clone()
    };
    f.assert_error(&absent, StatusCode::NOT_FOUND, code::NOT_FOUND)
        .await?;
    for request in [
        ToolTestRequest {
            definition_digest: "a".repeat(64),
            ..f.request.clone()
        },
        ToolTestRequest {
            tool_id: ToolId::new(),
            ..f.request.clone()
        },
        ToolTestRequest {
            node_id: NodeId::new(),
            ..f.request.clone()
        },
        ToolTestRequest {
            account: None,
            ..f.request.clone()
        },
    ] {
        f.assert_error(&request, StatusCode::CONFLICT, code::REVISION_CONFLICT)
            .await?;
    }
    assert!(f.bridge.frames().is_empty());
    assert_eq!(f.count().await?, 0);
    let (status, record) = f.post(&f.request).await?;
    assert_eq!(status, StatusCode::ACCEPTED, "{record}");
    f.assert_error(
        &ToolTestRequest {
            hub_id: HubId::new(),
            ..f.request.clone()
        },
        StatusCode::CONFLICT,
        code::HUB_IDENTITY_MISMATCH,
    )
    .await?;
    f.assert_error(
        &ToolTestRequest {
            history_id: HistoryId::new(),
            ..f.request.clone()
        },
        StatusCode::CONFLICT,
        code::HISTORY_CHANGED,
    )
    .await?;
    f.assert_error(
        &ToolTestRequest {
            caller_principal_id: PrincipalId::new_user(),
            ..f.request.clone()
        },
        StatusCode::FORBIDDEN,
        code::FORBIDDEN,
    )
    .await?;
    assert_eq!(f.bridge.frames().len(), 1);
    assert_eq!(f.count().await?, 1);
    f.hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn stale_offline_preflight_recovers_an_intervening_acceptance() -> TestResult {
    let f = Fixture::start(1, 1).await?;
    let (paused, release) = f.bridge.pause_readiness(true);
    let stale = f.send(&f.request)?;
    tokio::time::timeout(std::time::Duration::from_secs(3), paused).await??;
    let (status, record) = f.post(&f.request).await?;
    assert_eq!(status, StatusCode::ACCEPTED, "{record}");
    release.send(()).map_err(|()| "reader stopped")?;
    assert_eq!(stale.await??, (status, record));
    assert_eq!(f.bridge.frames().len(), 1);
    assert_eq!(f.count().await?, 1);
    f.hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn resolved_limit_includes_credentials_and_canonical_input_before_admission() -> TestResult {
    use efferian_protocol::{AccountPutResponse, MAX_API_BODY_BYTES, MAX_RESOLVED_ACTION_BYTES};

    let f = Fixture::start(4, 4).await?;
    let pin = f.request.account.ok_or("missing account")?;
    let secret = "v".repeat(4096);
    let (status, rotated) = f.hub.request_admin(
        Method::PUT, "/v1/accounts/reader?visibility=shared",
        Some(json!({
            "expected":{"kind":"existing","account_id":pin.account_id,"secret_version":pin.secret_version},
            "target":{"kind":"managed"},
            "secret":{"kind":"secret_kv","entries":{"token":secret}}
        })),
    ).await?;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    let account = serde_json::from_value::<AccountPutResponse>(rotated)?
        .account
        .pin();
    f.assert_error(&f.request, StatusCode::CONFLICT, code::REVISION_CONFLICT)
        .await?;
    let overhead =
        "/bin/cat".len() + "/work".len() + "TOKEN".len() + secret.len() + r#"{"sku":""}"#.len();
    let at_limit = MAX_RESOLVED_ACTION_BYTES - overhead;
    for len in [at_limit + 1, at_limit, at_limit - 1] {
        let request = ToolTestRequest {
            account: Some(account),
            request_id: RequestId::new(),
            arguments: Map::from_iter([("sku".into(), Value::String("x".repeat(len)))]),
            ..f.request.clone()
        };
        assert!(serde_json::to_vec(&request)?.len() < MAX_API_BODY_BYTES);
        if len > at_limit {
            f.assert_error(&request, StatusCode::BAD_REQUEST, code::INVALID_ARGUMENTS)
                .await?;
            assert_eq!(f.count().await?, 0);
            assert!(f.bridge.frames().is_empty());
        } else {
            let (status, record) = f.post(&request).await?;
            assert_eq!(status, StatusCode::ACCEPTED, "{record}");
            assert_eq!(record["credential_version"], 2);
        }
    }
    assert_eq!(f.bridge.frames().len(), 2);
    assert_eq!(f.count().await?, 2);
    f.hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn rotation_cannot_silently_change_the_required_account_binding() -> TestResult {
    use efferian_protocol::AccountPutResponse;

    let f = Fixture::start(4, 4).await?;
    let pin = f.request.account.ok_or("missing account")?;
    let (status, rotated) = f.hub.request_admin(
        Method::PUT, "/v1/accounts/reader?visibility=shared",
        Some(json!({
            "expected":{"kind":"existing","account_id":pin.account_id,"secret_version":pin.secret_version},
            "target":{"kind":"managed"},
            "secret":{"kind":"secret_kv","entries":{"unrelated":"replacement"}}
        })),
    ).await?;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    let account = serde_json::from_value::<AccountPutResponse>(rotated)?
        .account
        .pin();
    for request in [
        f.request.clone(),
        ToolTestRequest {
            account: Some(account),
            ..f.request.clone()
        },
    ] {
        f.assert_error(&request, StatusCode::CONFLICT, code::REVISION_CONFLICT)
            .await?;
    }
    assert!(f.bridge.frames().is_empty());
    assert_eq!(f.count().await?, 0);
    f.hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn testing_a_retained_revision_uses_its_own_program_schema_and_account() -> TestResult {
    use efferian_protocol::ToolPutResponse;

    let f = Fixture::start(4, 4).await?;
    let (status, next) = f.hub.request_admin(
        Method::PUT, "/v1/tools/example",
        Some(json!({
            "candidate":{
                "kind":"managed",
                "definition":{
                    "description":"Inspect numeric input",
                    "input_schema":{"type":"object","properties":{"sku":{"type":"integer"}},"required":["sku"]},
                    "spec":{
                        "kind":"command","io":"json","program":"/bin/other","cwd":"/work","args":[],"env":{},
                        "target_selector":{"kind":"fixed","node_ids":[f.request.node_id]},
                        "runtime_ms":2000,"max_output_bytes":4096
                    }
                },
                "example":{"sku":42}
            },
            "expected":{"kind":"existing","tool_id":f.request.tool_id,"last_version":1},
            "proposed_version":2,"pins":{"kind":"managed","node_ids":[f.request.node_id]}
        })),
    ).await?;
    assert_eq!(status, StatusCode::OK, "{next}");
    let next: ToolPutResponse = serde_json::from_value(next)?;
    assert_eq!(next.tool_version.get(), 2);

    let (first_status, first) = f.post(&f.request).await?;
    assert_eq!(first_status, StatusCode::ACCEPTED, "{first}");
    assert_eq!(first["tool_version"], 1);
    let mut latest = ToolTestRequest {
        tool_version: next.tool_version,
        definition_digest: next.definition_digest,
        account: None,
        arguments: Map::from_iter([("sku".into(), json!(42))]),
        ..f.request.clone()
    };
    f.assert_error(&latest, StatusCode::CONFLICT, code::REQUEST_ID_CONFLICT)
        .await?;
    latest.request_id = RequestId::new();
    let (second_status, second) = f.post(&latest).await?;
    assert_eq!(second_status, StatusCode::ACCEPTED, "{second}");
    assert_eq!(second["tool_version"], 2);
    assert_eq!(f.post(&f.request).await?, (first_status, first));
    {
        let frames = f.bridge.frames();
        assert_eq!(frames.len(), 2);
        for (frame, expected, runtime, secrets) in [
            (&frames[0], "/bin/cat", 30_000, 1),
            (&frames[1], "/bin/other", 2_000, 0),
        ] {
            let envelope = decode_bridge_frame(frame.bytes(), BridgeReceiver::Node)?;
            let BridgeMessage::ExecuteReq(request) = envelope.message else {
                return Err("wrong bridge message".into());
            };
            let ResolvedAction::Command { program, .. } = request.action else {
                return Err("wrong command".into());
            };
            assert_eq!(program, expected);
            assert_eq!(request.runtime_ms, runtime);
            assert_eq!(request.env_secrets.len(), secrets);
        }
    }
    f.hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn replay_binds_the_slug_and_account_kind_but_accepts_a_new_admin_token() -> TestResult {
    use efferian_protocol::AccountKind;

    let f = Fixture::start(1, 1).await?;
    let (status, record) = f.post(&f.request).await?;
    assert_eq!(status, StatusCode::ACCEPTED, "{record}");
    let (issued, token) = f
        .hub
        .request_admin(
            Method::POST,
            "/v1/tokens",
            Some(json!({
                "principal_id":f.hub.admin_id, "label":"test-replay"
            })),
        )
        .await?;
    assert_eq!(issued, StatusCode::CREATED);
    let bearer = token["token"].as_str().ok_or("missing token")?;
    let body = serde_json::to_value(&f.request)?;
    let received = f
        .hub
        .request(
            Method::POST,
            "/v1/tools/example/test",
            bearer,
            Some(body.clone()),
        )
        .await?;
    assert_eq!(received, (status, record));
    let (status, error) = f
        .hub
        .request(
            Method::POST,
            "/v1/tools/other/test",
            bearer,
            Some(body.clone()),
        )
        .await?;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert_eq!(error["code"], code::REQUEST_ID_CONFLICT);
    let mut changed = f.request.clone();
    changed.account.as_mut().ok_or("missing account")?.kind = AccountKind::SshKey;
    f.assert_error(&changed, StatusCode::CONFLICT, code::REQUEST_ID_CONFLICT)
        .await?;

    let token_id = token["token_id"].as_str().ok_or("missing token id")?;
    let (revoked, _) = f
        .hub
        .request_admin(Method::POST, &format!("/v1/tokens/{token_id}/revoke"), None)
        .await?;
    assert_eq!(revoked, StatusCode::NO_CONTENT);
    let (status, error) = f
        .hub
        .request(Method::POST, "/v1/tools/example/test", bearer, Some(body))
        .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{error}");
    assert_eq!(f.bridge.frames().len(), 1);
    assert_eq!(f.count().await?, 1);
    f.hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn admission_validates_digest_isolates_history_slots_and_reports_shutdown() -> TestResult {
    let f = Fixture::start(1, 1).await?;

    // 1. Non-hex definition_digest fails input validation before revision lookup.
    let mut bad_digest = f.request.clone();
    bad_digest.definition_digest = "not-hex".into();
    let (status, body) = f.post(&bad_digest).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], code::INVALID_INPUT);
    assert_eq!(body["extensions"]["path"], "/definition_digest");

    // 2. An active execution row from a different origin_history_id must not
    // consume this installation history's Node concurrency slot.
    let foreign_history = efferian_protocol::HistoryId::new();
    let node_id = f.request.node_id;
    let caller = f.hub.admin_id;
    let tool_id = f.request.tool_id;
    f.hub
        .write(move |conn| {
            conn.execute(
                "INSERT INTO executions(
                    execution_id, origin_history_id, caller_principal_id, caller_token_id,
                    request_id, request_digest, invoke_kind, tool_id, tool_version, public_name,
                    executor_kind, node_id, node_session_epoch, state, summary_json,
                    created_at_ms, deadline_at_ms, result_expires_at_ms, expires_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'tool_test', ?7, 1, 'example', 'node', ?8, 1,
                           'running', '{\"truncated\":false,\"stdout_truncated\":false,\"stderr_truncated\":false}',
                           0, 60000, 60000, 120000)",
                rusqlite::params![
                    efferian_protocol::ExecutionId::new().to_string(),
                    foreign_history.to_string(),
                    caller.to_string(),
                    efferian_protocol::TokenId::new_user_or_agent().to_string(),
                    RequestId::new().to_string(),
                    "0".repeat(64),
                    tool_id.to_string(),
                    node_id.to_string(),
                ],
            )?;
            Ok(())
        })
        .await?;
    let (status, accepted) = f.post(&f.request).await?;
    assert_eq!(status, StatusCode::ACCEPTED, "{accepted}");
    assert_eq!(f.bridge.frames().len(), 1);

    // 3. Shutdown during preflight/writer reports non-retryable admission_closed
    // instead of retryable node_offline.
    let (paused, release) = f.bridge.pause_readiness(true);
    let mut shutting = f.request.clone();
    shutting.request_id = RequestId::new();
    let request_fut = f.post(&shutting);
    let stop_fut = async {
        paused.await.map_err(|_| "bridge did not pause")?;
        f.hub.state.stop();
        f.bridge.ready.store(false, Ordering::SeqCst);
        let _ = release.send(());
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    };
    let ((status, error), ()) = tokio::try_join!(request_fut, stop_fut)?;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{error}");
    assert_eq!(error["code"], code::ADMISSION_CLOSED);
    assert_eq!(error["retryable"], false);
    f.hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn warm_schema_cache_fast_path_preserves_node_argument_and_tamper_checks() -> TestResult {
    let f = Fixture::start(4, 4).await?;

    // Cold call populates SchemaCache for (tool_id, version, definition_digest, schema_digest).
    let (status, first) = f.post(&f.request).await?;
    assert_eq!(status, StatusCode::ACCEPTED, "{first}");

    // Warm call with wrong node must fail 409 before 400 invalid_arguments.
    let mut wrong_node = f.request.clone();
    wrong_node.request_id = RequestId::new();
    wrong_node.node_id = NodeId::new();
    wrong_node.arguments = json!({"wrong": 1}).as_object().cloned().unwrap_or_default();
    let (status, err) = f.post(&wrong_node).await?;
    assert_eq!(status, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["code"], code::REVISION_CONFLICT);

    // Warm call with right node and bad arguments must fail 400 invalid_arguments.
    let mut bad_args = f.request.clone();
    bad_args.request_id = RequestId::new();
    bad_args.arguments = json!({"sku": 123}).as_object().cloned().unwrap_or_default();
    let (status, err) = f.post(&bad_args).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
    assert_eq!(err["code"], code::INVALID_ARGUMENTS);

    // Warm call with valid inputs succeeds via fast path.
    let mut warm_ok = f.request.clone();
    warm_ok.request_id = RequestId::new();
    let (status, second) = f.post(&warm_ok).await?;
    assert_eq!(status, StatusCode::ACCEPTED, "{second}");

    // Invalid slug, wait_ms, and definition_digest return 400 with static details.
    let (status, err) = f
        .hub
        .request_admin(
            Method::POST,
            "/v1/tools/BAD_SLUG/test",
            Some(serde_json::to_value(&f.request)?),
        )
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
    assert_eq!(err["code"], code::INVALID_INPUT);
    assert_eq!(err["extensions"]["path"], "/slug");
    assert_eq!(err["detail"], "invalid slug");

    let mut bad_wait = f.request.clone();
    bad_wait.request_id = RequestId::new();
    bad_wait.wait_ms = Some(MAX_WAIT_MS + 1);
    let (status, err) = f.post(&bad_wait).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
    assert_eq!(err["code"], code::INVALID_INPUT);
    assert_eq!(err["extensions"]["path"], "/wait_ms");
    assert_eq!(err["detail"], "invalid wait_ms");

    let mut bad_digest = f.request.clone();
    bad_digest.request_id = RequestId::new();
    bad_digest.definition_digest = "not-hex".into();
    let (status, err) = f.post(&bad_digest).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
    assert_eq!(err["code"], code::INVALID_INPUT);
    assert_eq!(err["extensions"]["path"], "/definition_digest");
    assert_eq!(err["detail"], "invalid definition_digest");

    // Space-padded / non-canonical / oversized definition_json must also fail
    // 409 revision_conflict without parsing or re-canonicalizing a fallback.
    let tool_id = f.request.tool_id;
    let original_json: String = f
        .hub
        .state
        .storage
        .read_snapshot(move |conn| {
            let raw: String = conn.query_row(
                "SELECT definition_json FROM tool_revisions WHERE tool_id = ?1 AND version = 1",
                [tool_id.to_string()],
                |row| row.get(0),
            )?;
            Ok::<_, crate::storage::StorageError>(raw)
        })
        .await?;
    f.hub
        .write(move |conn| {
            conn.execute(
                "UPDATE tool_revisions SET definition_json = definition_json || printf('%.*c', 270000, ' ')
                 WHERE tool_id = ?1 AND version = 1",
                [tool_id.to_string()],
            )?;
            Ok(())
        })
        .await?;
    let mut padded = f.request.clone();
    padded.request_id = RequestId::new();
    let (status, err) = f.post(&padded).await?;
    assert_eq!(status, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["code"], code::REVISION_CONFLICT);

    // Tampering with definition_json in SQLite (at valid byte length) breaks
    // the raw SHA-256 match and must be rejected as 409 revision_conflict
    // rather than hitting the cache.
    let tampered_json = original_json.replace("sku", "alt");
    assert_ne!(tampered_json, original_json);
    f.hub
        .write(move |conn| {
            conn.execute(
                "UPDATE tool_revisions SET definition_json = ?2
                 WHERE tool_id = ?1 AND version = 1",
                rusqlite::params![tool_id.to_string(), tampered_json],
            )?;
            Ok(())
        })
        .await?;
    let mut after_tamper = f.request.clone();
    after_tamper.request_id = RequestId::new();
    let (status, err) = f.post(&after_tamper).await?;
    assert_eq!(status, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["code"], code::REVISION_CONFLICT);

    f.hub.shutdown().await;
    Ok(())
}
