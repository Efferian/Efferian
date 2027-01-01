use efferian_protocol::{
    BridgeMessage, BridgeReceiver, ExecuteResPayload, OutputLossReason, RequestId,
    TerminalExecutionState, ToolTestRequest, decode_bridge_frame, encode_execute_res_frame,
};
use http::{Method, StatusCode};
use serde_json::{Value, json};
use tokio::time::timeout;

use super::*;
use crate::{
    execution::{
        admission::fixture::Fixture,
        results::{NodeReceiptError, apply_node_result},
    },
    storage::StorageError,
    test_support::{TestResult, pause_writer},
};

const SHORT: Duration = Duration::from_secs(3);

impl Fixture {
    async fn accepted_id(&self) -> TestResult<ExecutionId> {
        let (status, record) = self.post(&self.request).await?;
        assert_eq!(status, StatusCode::ACCEPTED, "{record}");
        assert_eq!(record["access"], "none");
        Ok(serde_json::from_value(record["execution_id"].clone())?)
    }

    async fn lookup(&self, id: ExecutionId, query: &str) -> TestResult<Value> {
        let path = format!("/v1/executions/{id}{query}");
        let (status, body) = self.hub.request_admin(Method::GET, &path, None).await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        Ok(body)
    }

    async fn wait_for_observers(&self, count: usize) -> TestResult {
        let state = &self.hub.state;
        timeout(SHORT, async {
            while state.config.max_concurrent_waiters - state.waiters.available_permits() < count {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        Ok(())
    }

    fn result(&self, execution_id: ExecutionId, stdout: &[u8]) -> TestResult<ExecuteResPayload> {
        let receipt = ExecuteResPayload {
            execution_id,
            request_key: self.request.request_key(),
            state: TerminalExecutionState::Succeeded,
            effect_may_have_occurred: true,
            exit_code: Some(0),
            http_status: None,
            error_code: None,
            error_message: Some("private diagnostic".to_owned()),
            stdout_b64: None,
            stderr_b64: None,
            truncated: false,
            stdout_truncated: false,
            stderr_truncated: false,
            body_truncation_reason: None,
            loss_reason: None,
            finished_at_ms: self.request.request_id.timestamp_ms(),
        };
        let bytes = encode_execute_res_frame(1, &receipt, Some(stdout), Some(b"debug text"))?;
        match decode_bridge_frame(&bytes, BridgeReceiver::Hub)?.message {
            BridgeMessage::ExecuteRes(result) => Ok(result),
            _ => Err("expected receipt".into()),
        }
    }

    async fn finish(&self, receipt: ExecuteResPayload) -> Result<(), NodeReceiptError> {
        let state = &self.hub.state;
        apply_node_result(
            &state.storage,
            &state.vault,
            &state.cpu_offload,
            self.request.node_id,
            1,
            receipt,
        )
        .await
    }
}

#[tokio::test]
async fn first_response_replay_and_authorized_read_share_one_verified_payload() -> TestResult {
    let f = Fixture::start(8, 8).await?;
    let request = ToolTestRequest {
        wait_ms: Some(MAX_WAIT_MS),
        ..f.request.clone()
    };
    let respond = async {
        f.wait_for_observers(1).await?;
        let id = f
            .hub
            .state
            .storage
            .read_snapshot(|conn| {
                conn.query_row("SELECT execution_id FROM executions", [], |row| id(row, 0))
                    .map_err(StorageError::from)
            })
            .await?;
        for bytes in [&b"{} []"[..], b"{\"k\":1,\"k\":1}", &[b'x'; 3073]] {
            let malformed = f.result(id, bytes)?;
            assert_eq!(
                f.finish(malformed).await,
                Err(NodeReceiptError::InvalidPayload)
            );
            assert_eq!(f.lookup(id, "").await?["state"], "accepted");
        }
        let receipt = f.result(id, b"null")?;
        f.finish(receipt.clone()).await?;
        f.finish(receipt).await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(id)
    };
    let ((status, body), id) =
        timeout(SHORT, async { tokio::try_join!(f.post(&request), respond) }).await??;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "succeeded");
    assert_eq!(body["access"], "available");
    assert_eq!(body["revision"], 2);
    assert_eq!(
        body["output_budget"],
        json!({"stdout_bytes":3072,"stderr_bytes":1024})
    );
    assert_eq!(
        body["payload"],
        json!({"kind":"json_value_and_stderr","value":null,"stderr":"debug text"})
    );
    assert_eq!(f.post(&f.request).await?, (status, body.clone()));
    assert_eq!(f.lookup(id, "?sensitive=true&wait_ms=25000").await?, body);
    let public = f.lookup(id, "").await?;
    assert_eq!(public["access"], "withheld");
    assert_eq!(public["summary"], body["summary"]);
    assert!(public.get("payload").is_none());
    assert!(!public.to_string().contains("debug text"));
    assert!(!body.to_string().contains("private diagnostic"));
    assert!(!body.to_string().contains("private-value"));
    assert_eq!(body["account_kind"], "secret_kv");
    assert_eq!(body["credential_version"], 1);
    f.hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn metadata_and_expiry_never_open_the_sealed_result() -> TestResult {
    let f = Fixture::start(8, 8).await?;
    let id = f.accepted_id().await?;
    f.finish(f.result(id, b"true")?).await?;
    let deadline = f.request.request_id.timestamp_ms() + 100;
    f.hub
        .write(move |conn| {
            conn.execute(
                "UPDATE executions SET result_expires_at_ms=?1,
             sealed_result_blob=zeroblob(result_bytes) WHERE execution_id=?2",
                params![deadline, id.to_string()],
            )?;
            Ok(())
        })
        .await?;
    f.hub.clock.set(deadline - 1);
    let meta = f.lookup(id, "").await?;
    assert_eq!(meta["access"], "withheld");
    let path = format!("/v1/executions/{id}?sensitive=true");
    let (status, error) = f.hub.request_admin(Method::GET, &path, None).await?;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!error.to_string().contains("Vault"));
    f.hub.clock.set(deadline);
    let expired = f.lookup(id, "?sensitive=true").await?;
    assert_eq!(expired["state"], "succeeded");
    assert_eq!(expired["access"], "expired");
    assert!(expired.get("payload").is_none());
    assert_eq!(f.post(&f.request).await?, (StatusCode::OK, expired));
    f.hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn lost_output_cannot_be_restored_by_a_duplicate_receipt() -> TestResult {
    let f = Fixture::start(8, 8).await?;
    let id = f.accepted_id().await?;
    let mut lost = f.result(id, b"true")?;
    lost.stdout_b64 = None;
    lost.stderr_b64 = None;
    lost.loss_reason = Some(OutputLossReason::RamCap);
    lost.truncated = true;
    f.finish(lost).await?;
    f.finish(f.result(id, b"true")?).await?;
    let body = f.lookup(id, "?sensitive=true").await?;
    assert_eq!(body["access"], "lost");
    assert_eq!(body["summary"]["loss_reason"], "ram_cap");
    assert_eq!(body["state"], "succeeded");
    assert!(body.get("payload").is_none());
    assert_eq!(f.post(&f.request).await?, (StatusCode::OK, body));
    f.hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn saturation_returns_a_snapshot_for_get_replay_and_new_posts_without_cancelling()
-> TestResult {
    for (global, per_principal) in [(1, 2), (2, 1)] {
        let mut config = Config::default();
        config.max_concurrent_waiters = global;
        config.max_concurrent_waiters_per_principal = per_principal;
        let f = Fixture::start_with(config, 8).await?;
        let id = f.accepted_id().await?;
        let replay = ToolTestRequest {
            wait_ms: Some(MAX_WAIT_MS),
            ..f.request.clone()
        };
        let next = ToolTestRequest {
            request_id: RequestId::new(),
            ..replay.clone()
        };
        // Drop the first observer exactly as a disconnect drops an HTTP future.
        timeout(SHORT, async {
            tokio::select! {
                response = f.lookup(id, "?wait_ms=25000") => {
                    Err(format!("observer returned early: {response:?}").into())
                }
                result = async {
                    f.wait_for_observers(1).await?;
                    let actual = f.lookup(id, "?wait_ms=25000").await?;
                    assert_eq!(actual["state"], "accepted");
                    assert_eq!(f.post(&replay).await?, (StatusCode::ACCEPTED, actual));
                    let (status, record) = f.post(&next).await?;
                    assert_eq!(status, StatusCode::ACCEPTED, "{record}");
                    assert_ne!(record["execution_id"], id.to_string());
                    Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
                } => result,
            }
        })
        .await??;
        assert_eq!(f.hub.state.waiters.available_permits(), global);
        assert!(
            f.hub
                .state
                .waiters
                .per_principal
                .reserve(f.hub.admin_id)
                .is_ok()
        );
        let started = Instant::now();
        let pending = timeout(SHORT, f.lookup(id, "?wait_ms=10")).await??;
        assert!(started.elapsed() >= Duration::from_millis(10));
        assert_eq!(pending["state"], "accepted");
        assert_eq!(f.hub.state.waiters.available_permits(), global);
        f.finish(f.result(id, b"false")?).await?;
        assert_eq!(
            f.lookup(id, "?sensitive=true").await?["payload"]["value"],
            false
        );
        f.hub.shutdown().await;
    }
    Ok(())
}

#[tokio::test]
async fn observer_wakes_on_shutdown_even_while_subscribing_to_a_busy_writer() -> TestResult {
    let f = Fixture::start(8, 8).await?;
    let id = f.accepted_id().await?;
    let (release, blocker) = pause_writer(&f.hub.state.storage).await?;
    let stop = async {
        f.wait_for_observers(1).await?;
        f.hub.state.stop();
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    };
    let (record, ()) = timeout(SHORT, async {
        tokio::try_join!(f.lookup(id, "?wait_ms=25000"), stop)
    })
    .await??;
    assert_eq!(record["execution_id"], id.to_string());
    assert_eq!(record["state"], "accepted");
    release.send(()).map_err(|_| "writer stopped")?;
    blocker.await?;
    f.hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn token_revocation_or_expiry_wakes_a_waiter_and_forbids_disclosure() -> TestResult {
    for expire in [false, true] {
        let f = Fixture::start(8, 8).await?;
        let id = f.accepted_id().await?;
        let deadline = f.request.request_id.timestamp_ms() + 100;
        let (status, token) = f
            .hub
            .request_admin(
                Method::POST,
                "/v1/tokens",
                Some(json!({
                    "principal_id": f.hub.admin_id, "label": "observer",
                    "expires_at_ms": expire.then_some(deadline),
                })),
            )
            .await?;
        assert_eq!(status, StatusCode::CREATED);
        let bearer = token["token"].as_str().ok_or("missing token")?;
        let token_id = token["token_id"].as_str().ok_or("missing token ID")?;
        let path = format!("/v1/executions/{id}?wait_ms=25000&sensitive=true");
        let invalidate = async {
            f.wait_for_observers(1).await?;
            if expire {
                f.hub.clock.set(deadline);
            } else {
                let route = format!("/v1/tokens/{token_id}/revoke");
                let (status, _) = f.hub.request_admin(Method::POST, &route, None).await?;
                assert_eq!(status, StatusCode::NO_CONTENT);
            }
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
        };
        let ((status, body), ()) = timeout(SHORT, async {
            tokio::try_join!(f.hub.request(Method::GET, &path, bearer, None), invalidate)
        })
        .await??;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert!(body.get("payload").is_none());
        assert_eq!(
            f.hub.state.waiters.available_permits(),
            f.hub.state.config.max_concurrent_waiters
        );
        f.finish(f.result(id, b"42")?).await?;
        let (status, denied) = f.hub.request(Method::GET, &path, bearer, None).await?;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(denied.get("payload").is_none());
        assert_eq!(
            f.lookup(id, "?sensitive=true").await?["payload"]["value"],
            42
        );
        f.hub.shutdown().await;
    }
    Ok(())
}

#[tokio::test]
async fn closed_or_already_terminal_waiter_triggers_an_immediate_fresh_read() -> TestResult {
    use crate::vault::auth::{ParsedBearer, authenticate_api};
    use efferian_protocol::ExecutionState;
    use http::{HeaderMap, header::AUTHORIZATION};

    let f = Fixture::start(8, 8).await?;
    let execution_id = f.accepted_id().await?;
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        format!("Bearer {}", f.hub.admin_token).parse()?,
    );
    let bearer = ParsedBearer::from_headers(&headers)?;
    let now = f.request.request_id.timestamp_ms();
    let state = &f.hub.state;
    let vault = Arc::clone(&state.vault);
    let auth = state
        .storage
        .read_snapshot(move |conn| authenticate_api(&vault, conn, bearer, now))
        .await?;
    let snapshot = ExecutionSnapshot {
        state: ExecutionState::Accepted,
        finished_at_ms: None,
    };
    for closed in [true, false] {
        let (sender, receiver) = watch::channel(snapshot);
        if closed {
            drop(sender);
        } else {
            // The notification is just a wakeup, never the source of the response.
            sender.send_replace(ExecutionSnapshot {
                state: ExecutionState::Succeeded,
                finished_at_ms: Some(now),
            });
        }
        let outcome = InvokeOutcome {
            execution_id,
            snapshot,
            waiter: Some(receiver),
            replayed: false,
        };
        let observed: ExecutionDetail = serde_json::from_slice(
            timeout(
                SHORT,
                after_admission(state, &auth.credential, outcome, MAX_WAIT_MS),
            )
            .await??
            .body(),
        )?;
        assert_eq!(observed.execution_id, execution_id);
        assert_eq!(observed.state, ExecutionState::Accepted);
        assert_eq!(
            state.waiters.available_permits(),
            state.config.max_concurrent_waiters
        );
    }
    f.hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn live_replay_and_get_wake_on_failure_with_only_json_diagnostics() -> TestResult {
    let f = Fixture::start(8, 8).await?;
    let id = f.accepted_id().await?;
    let replay = ToolTestRequest {
        wait_ms: Some(MAX_WAIT_MS),
        ..f.request.clone()
    };
    let respond = async {
        f.wait_for_observers(2).await?;
        let mut result = f.result(id, b"false")?;
        result.state = TerminalExecutionState::Failed;
        result.error_code = Some(efferian_protocol::error_codes::OUTPUT_TOO_LARGE.to_owned());
        result.stdout_truncated = true;
        result.truncated = true;
        assert_eq!(
            f.finish(result.clone()).await,
            Err(NodeReceiptError::InvalidPayload)
        );
        result.stdout_b64 = None;
        f.finish(result).await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    };
    let ((status, body), detail, ()) = timeout(SHORT, async {
        tokio::try_join!(
            f.post(&replay),
            f.lookup(id, "?wait_ms=25000&sensitive=true"),
            respond
        )
    })
    .await??;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(detail, body);
    assert_eq!(body["state"], "failed");
    assert_eq!(body["error_code"], "output_too_large");
    assert_eq!(body["effect_may_have_occurred"], true);
    assert_eq!(body["summary"]["exit_code"], 0);
    assert_eq!(body["summary"]["stdout_truncated"], true);
    assert_eq!(
        body["payload"],
        json!({"kind":"json_value_and_stderr","stderr":"debug text"})
    );
    assert_eq!(f.lookup(id, "").await?["access"], "withheld");
    f.hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn wait_clamps_far_future_token_expiry_without_overflow() -> TestResult {
    let f = Fixture::start(4, 4).await?;
    let id = f.accepted_id().await?;
    let (status, issued) = f
        .hub
        .request_admin(
            Method::POST,
            "/v1/tokens",
            Some(json!({
                "principal_id": f.hub.admin_id,
                "label": "far-future",
                "expires_at_ms": i64::MAX
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{issued}");
    let bearer = issued["token"].as_str().ok_or("missing token")?;
    let (status, body) = f
        .hub
        .request(
            Method::GET,
            &format!("/v1/executions/{id}?wait_ms=20"),
            bearer,
            None,
        )
        .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["execution_id"], id.to_string());
    f.hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn sensitive_read_uses_cpu_offload_at_threshold() -> TestResult {
    let f = Fixture::start(4, 4).await?;
    let account = f.request.account.ok_or("missing account")?;
    let node_id = f.request.node_id;
    let arguments = json!({"sku": "A1"});
    let (status, tool) = f
        .hub
        .request_admin(
            Method::PUT,
            "/v1/tools/big-out",
            Some(json!({
                "candidate":{
                    "kind":"managed",
                    "definition":{
                        "description":"Large text output",
                        "input_schema":{"type":"object","properties":{"sku":{"type":"string"}},"required":["sku"]},
                        "spec":{
                            "kind":"command","io":"text","program":"/bin/cat","cwd":"/work","args":[],
                            "env":{"TOKEN":{"kind":"secret","key":"token"}},
                            "account_id":account.account_id,
                            "target_selector":{"kind":"fixed","node_ids":[node_id]},
                            "runtime_ms":30000,"max_output_bytes":65536
                        }
                    },
                    "account":account,
                    "example":arguments
                },
                "expected":{"kind":"absent"},
                "proposed_version":1,"pins":{"kind":"managed","node_ids":[node_id],"account":account}
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{tool}");
    let tool: efferian_protocol::ToolPutResponse = serde_json::from_value(tool)?;
    let small_req = ToolTestRequest {
        request_id: RequestId::new(),
        tool_id: tool.tool_id,
        tool_version: tool.tool_version,
        definition_digest: tool.definition_digest.clone(),
        ..f.request.clone()
    };
    let (status, accepted_small) = f
        .hub
        .request_admin(
            Method::POST,
            "/v1/tools/big-out/test",
            Some(serde_json::to_value(&small_req)?),
        )
        .await?;
    assert_eq!(status, StatusCode::ACCEPTED, "{accepted_small}");
    let small_id: ExecutionId = serde_json::from_value(accepted_small["execution_id"].clone())?;
    let small_meta = ExecuteResPayload {
        execution_id: small_id,
        request_key: small_req.request_key(),
        state: TerminalExecutionState::Succeeded,
        effect_may_have_occurred: true,
        exit_code: Some(0),
        http_status: None,
        error_code: None,
        error_message: None,
        stdout_b64: None,
        stderr_b64: None,
        truncated: false,
        stdout_truncated: false,
        stderr_truncated: false,
        body_truncation_reason: None,
        loss_reason: None,
        finished_at_ms: small_req.request_id.timestamp_ms(),
    };
    // Exact sealed-blob straddle of `JSON_OFFLOAD_BYTES` (4096 B):
    // 11-byte result header + 46-byte EFS1 envelope = 57 bytes overhead, so
    // 4038 B stdout seals to 4095 B (inline) and 4039 B seals to 4096 B (offloaded).
    let small_stdout = vec![b's'; crate::http::JSON_OFFLOAD_BYTES - 58];
    let small_frame = encode_execute_res_frame(1, &small_meta, Some(&small_stdout), None)?;
    let BridgeMessage::ExecuteRes(small_receipt) =
        decode_bridge_frame(&small_frame, BridgeReceiver::Hub)?.message
    else {
        return Err("expected ExecuteRes".into());
    };
    f.finish(small_receipt).await?;

    let big_req = ToolTestRequest {
        request_id: RequestId::new(),
        tool_id: tool.tool_id,
        tool_version: tool.tool_version,
        definition_digest: tool.definition_digest.clone(),
        ..f.request.clone()
    };
    let (status, accepted) = f
        .hub
        .request_admin(
            Method::POST,
            "/v1/tools/big-out/test",
            Some(serde_json::to_value(&big_req)?),
        )
        .await?;
    assert_eq!(status, StatusCode::ACCEPTED, "{accepted}");
    let id: ExecutionId = serde_json::from_value(accepted["execution_id"].clone())?;

    let big_stdout = vec![b'z'; crate::http::JSON_OFFLOAD_BYTES - 57];
    let receipt_meta = ExecuteResPayload {
        execution_id: id,
        request_key: big_req.request_key(),
        state: TerminalExecutionState::Succeeded,
        effect_may_have_occurred: true,
        exit_code: Some(0),
        http_status: None,
        error_code: None,
        error_message: None,
        stdout_b64: None,
        stderr_b64: None,
        truncated: false,
        stdout_truncated: false,
        stderr_truncated: false,
        body_truncation_reason: None,
        loss_reason: None,
        finished_at_ms: big_req.request_id.timestamp_ms(),
    };
    let raw_frame = encode_execute_res_frame(1, &receipt_meta, Some(&big_stdout), None)?;
    let BridgeMessage::ExecuteRes(receipt) =
        decode_bridge_frame(&raw_frame, BridgeReceiver::Hub)?.message
    else {
        return Err("expected ExecuteRes".into());
    };
    f.finish(receipt).await?;

    let (small_sealed_len, big_sealed_len): (usize, usize) = f
        .hub
        .state
        .storage
        .read_snapshot(move |conn| {
            let small_len: i64 = conn.query_row(
                "SELECT length(sealed_result_blob) FROM executions WHERE execution_id = ?1",
                [small_id.to_string()],
                |r| r.get(0),
            )?;
            let big_len: i64 = conn.query_row(
                "SELECT length(sealed_result_blob) FROM executions WHERE execution_id = ?1",
                [id.to_string()],
                |r| r.get(0),
            )?;
            Ok::<_, crate::storage::StorageError>((small_len as usize, big_len as usize))
        })
        .await?;
    assert_eq!(small_sealed_len, crate::http::JSON_OFFLOAD_BYTES - 1);
    assert_eq!(big_sealed_len, crate::http::JSON_OFFLOAD_BYTES);

    // Saturate all `MAX_APP_CPU_OFFLOAD` permits: a `< 4 KiB` (4095 B) sensitive
    // read must complete inline without touching `cpu_offload`, while a `>= 4 KiB`
    // (4096 B) sealed blob must enter and wait on `AppState::cpu_offload`.
    let mut progress = f.hub.state.waiters.subscribe_detail_progress();
    let (base_off, base_rec) = *progress.borrow_and_update();
    let held = f
        .hub
        .state
        .cpu_offload
        .acquire_many(crate::http::MAX_APP_CPU_OFFLOAD as u32)
        .await?;
    let small_body = timeout(SHORT, f.lookup(small_id, "?sensitive=true")).await??;
    assert_eq!(small_body["access"], "available");
    assert_eq!(
        small_body["payload"]["stdout"],
        "s".repeat(small_stdout.len())
    );
    assert_eq!(*progress.borrow(), (base_off, base_rec));
    let body = {
        let read_fut = f.lookup(id, "?sensitive=true");
        tokio::pin!(read_fut);
        timeout(SHORT, async {
            tokio::select! {
                biased;
                res = progress.wait_for(|(o, _)| *o > base_off) => res.map(|_| ()).map_err(Into::<Box<dyn std::error::Error + Send + Sync>>::into),
                res = &mut read_fut => Err(format!("4 KiB read bypassed cpu_offload: {res:?}").into()),
            }
        })
        .await??;
        assert!(futures_util::poll!(&mut read_fut).is_pending());
        drop(held);
        timeout(SHORT, read_fut).await??
    };
    assert_eq!(body["access"], "available");
    assert_eq!(body["payload"]["stdout"], "z".repeat(big_stdout.len()));
    assert_eq!(*progress.borrow(), (base_off + 1, base_rec + 1));

    // Invalid wait_ms query parameter returns 400 with static detail.
    let (status, bad_wait) = f
        .hub
        .request_admin(
            Method::GET,
            &format!("/v1/executions/{id}?wait_ms=25001"),
            None,
        )
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_wait}");
    assert_eq!(
        bad_wait["code"],
        efferian_protocol::error_codes::INVALID_INPUT
    );
    assert_eq!(bad_wait["extensions"]["path"], "/wait_ms");
    assert_eq!(bad_wait["detail"], "invalid wait_ms");

    // Post-decrypt recheck on `>= 4 KiB` must still enforce authorization and
    // retention even after a concurrent revision bump triggers a retry offload,
    // and resync mirrored `error_code`/`effect_may_have_occurred` fields.
    let (status, observer_minted) = f
        .hub
        .request_admin(
            Method::POST,
            "/v1/tokens",
            Some(json!({"principal_id": f.hub.admin_id, "label": "detail-recheck"})),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{observer_minted}");
    let observer_id = observer_minted["token_id"]
        .as_str()
        .ok_or("missing token_id")?
        .to_owned();
    let observer_token = observer_minted["token"]
        .as_str()
        .ok_or("missing token")?
        .to_owned();

    // 1. Revision bump while offload #1 waits on `cpu_offload` forces a second
    //    offload, which must still run a fresh post-decrypt recheck and return
    //    the updated revision when the caller remains authorized.
    let (base_off, base_rec) = *progress.borrow_and_update();
    let held = f
        .hub
        .state
        .cpu_offload
        .acquire_many(crate::http::MAX_APP_CPU_OFFLOAD as u32)
        .await?;
    let bumped_body = {
        let path = format!("/v1/executions/{id}?sensitive=true");
        let read_fut = f.hub.request(Method::GET, &path, &observer_token, None);
        tokio::pin!(read_fut);
        timeout(SHORT, async {
            tokio::select! {
                biased;
                res = progress.wait_for(|(o, _)| *o > base_off) => res.map(|_| ()).map_err(Into::<Box<dyn std::error::Error + Send + Sync>>::into),
                res = &mut read_fut => Err(format!("read finished before offload #1: {res:?}").into()),
            }
        })
        .await??;
        assert!(futures_util::poll!(&mut read_fut).is_pending());
        f.hub
            .write(move |conn| {
                conn.execute(
                    "UPDATE executions SET revision = revision + 1 WHERE execution_id = ?1",
                    [id.to_string()],
                )?;
                Ok(())
            })
            .await?;
        drop(held);
        timeout(SHORT, read_fut).await??
    };
    assert_eq!(bumped_body.0, StatusCode::OK, "{}", bumped_body.1);
    assert_eq!(bumped_body.1["access"], "available");
    assert_eq!(bumped_body.1["revision"], 3);
    assert_eq!(
        bumped_body.1["payload"]["stdout"],
        "z".repeat(big_stdout.len())
    );
    assert_eq!(*progress.borrow(), (base_off + 2, base_rec + 2));

    // 1b. Concurrent storage-pressure reclamation during offload must drop the
    //     pre-serialized payload and resync `access` (`lost`) and `summary`
    //     (`loss_reason`, `truncated`) on post-decrypt recheck.
    let reclaimed_req = ToolTestRequest {
        request_id: RequestId::new(),
        tool_id: tool.tool_id,
        tool_version: tool.tool_version,
        definition_digest: tool.definition_digest,
        ..f.request.clone()
    };
    let (status, accepted_rec) = f
        .hub
        .request_admin(
            Method::POST,
            "/v1/tools/big-out/test",
            Some(serde_json::to_value(&reclaimed_req)?),
        )
        .await?;
    assert_eq!(status, StatusCode::ACCEPTED, "{accepted_rec}");
    let reclaimed_id: ExecutionId = serde_json::from_value(accepted_rec["execution_id"].clone())?;
    let mut reclaimed_meta = receipt_meta.clone();
    reclaimed_meta.execution_id = reclaimed_id;
    reclaimed_meta.request_key = reclaimed_req.request_key();
    let reclaimed_frame = encode_execute_res_frame(1, &reclaimed_meta, Some(&big_stdout), None)?;
    let BridgeMessage::ExecuteRes(reclaimed_receipt) =
        decode_bridge_frame(&reclaimed_frame, BridgeReceiver::Hub)?.message
    else {
        return Err("expected ExecuteRes".into());
    };
    f.finish(reclaimed_receipt).await?;

    let (base_off, base_rec) = *progress.borrow_and_update();
    let held = f
        .hub
        .state
        .cpu_offload
        .acquire_many(crate::http::MAX_APP_CPU_OFFLOAD as u32)
        .await?;
    let reclaimed_body = {
        let path = format!("/v1/executions/{reclaimed_id}?sensitive=true");
        let read_fut = f.hub.request(Method::GET, &path, &observer_token, None);
        tokio::pin!(read_fut);
        timeout(SHORT, async {
            tokio::select! {
                biased;
                res = progress.wait_for(|(o, _)| *o > base_off) => res.map(|_| ()).map_err(Into::<Box<dyn std::error::Error + Send + Sync>>::into),
                res = &mut read_fut => Err(format!("read finished before offload: {res:?}").into()),
            }
        })
        .await??;
        assert!(futures_util::poll!(&mut read_fut).is_pending());
        // Mirror the real storage-pressure GC SQL (`maintenance.rs:release_results`):
        // preserve the terminal outcome (`succeeded`, `exit_code: 0`,
        // `effect_may_have_occurred: true`) while marking `loss_reason` and
        // `truncated = true` and clearing `sealed_result_blob`.
        f.hub
            .write(move |conn| {
                conn.execute(
                    "UPDATE executions
                     SET revision = revision + 1,
                         summary_json = json_set(summary_json, '$.loss_reason', 'storage_pressure',
                                                 '$.truncated', json('true')),
                         result_status = 'lost',
                         result_bytes = 0,
                         sealed_result_blob = NULL
                     WHERE execution_id = ?1",
                    rusqlite::params![reclaimed_id.to_string()],
                )?;
                Ok(())
            })
            .await?;
        drop(held);
        timeout(SHORT, read_fut).await??
    };
    assert_eq!(reclaimed_body.0, StatusCode::OK, "{}", reclaimed_body.1);
    assert_eq!(reclaimed_body.1["access"], "lost");
    assert!(reclaimed_body.1.get("payload").is_none());
    assert_eq!(
        reclaimed_body.1["summary"]["loss_reason"],
        "storage_pressure"
    );
    assert_eq!(reclaimed_body.1["summary"]["truncated"], true);
    assert_eq!(reclaimed_body.1["effect_may_have_occurred"], true);
    let parsed_summary: efferian_protocol::ExecutionSummary =
        serde_json::from_value(reclaimed_body.1["summary"].clone())?;
    efferian_protocol::validate_terminal_summary(
        efferian_protocol::TerminalExecutionState::Succeeded,
        &parsed_summary,
        false,
    )?;
    assert_eq!(*progress.borrow(), (base_off + 1, base_rec + 1));

    // 2. Two consecutive revision bumps (one during offload #1 and one while
    //    offload #2 waits on `cpu_offload`) exhaust the single retry budget and
    //    return a retryable 503 overloaded error with no payload.
    let (base_off, base_rec) = *progress.borrow_and_update();
    let mut held = Arc::clone(&f.hub.state.cpu_offload)
        .acquire_many_owned(crate::http::MAX_APP_CPU_OFFLOAD as u32)
        .await?;
    let overloaded_resp = {
        let path = format!("/v1/executions/{id}?sensitive=true");
        let read_fut = f.hub.request(Method::GET, &path, &observer_token, None);
        tokio::pin!(read_fut);
        timeout(SHORT, async {
            tokio::select! {
                biased;
                res = progress.wait_for(|(o, _)| *o > base_off) => res.map(|_| ()).map_err(Into::<Box<dyn std::error::Error + Send + Sync>>::into),
                res = &mut read_fut => Err(format!("read finished before offload #1: {res:?}").into()),
            }
        })
        .await??;
        assert!(futures_util::poll!(&mut read_fut).is_pending());
        f.hub
            .write(move |conn| {
                conn.execute(
                    "UPDATE executions SET revision = revision + 1 WHERE execution_id = ?1",
                    [id.to_string()],
                )?;
                Ok(())
            })
            .await?;
        let reacquire = Arc::clone(&f.hub.state.cpu_offload).acquire_owned();
        tokio::pin!(reacquire);
        assert!(futures_util::poll!(&mut reacquire).is_pending());
        drop(held.split(1).ok_or("missing held permit")?);
        let regained = timeout(SHORT, async {
            tokio::select! {
                biased;
                permit = &mut reacquire => permit.map_err(Into::<Box<dyn std::error::Error + Send + Sync>>::into),
                res = &mut read_fut => Err(format!("read finished before retry offload: {res:?}").into()),
            }
        })
        .await??;
        held.merge(regained);
        timeout(SHORT, async {
            tokio::select! {
                biased;
                res = progress.wait_for(|(o, r)| *r > base_rec && *o >= base_off + 2) => res.map(|_| ()).map_err(Into::<Box<dyn std::error::Error + Send + Sync>>::into),
                res = &mut read_fut => Err(format!("read finished before offload #2: {res:?}").into()),
            }
        })
        .await??;
        assert!(futures_util::poll!(&mut read_fut).is_pending());
        f.hub
            .write(move |conn| {
                conn.execute(
                    "UPDATE executions SET revision = revision + 1 WHERE execution_id = ?1",
                    [id.to_string()],
                )?;
                Ok(())
            })
            .await?;
        drop(held);
        timeout(SHORT, read_fut).await??
    };
    assert_eq!(
        overloaded_resp.0,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        overloaded_resp.1
    );
    assert_eq!(
        overloaded_resp.1["code"],
        efferian_protocol::error_codes::OVERLOADED
    );
    assert_eq!(overloaded_resp.1["retryable"], true);
    assert!(
        overloaded_resp.1.get("payload").is_none(),
        "{}",
        overloaded_resp.1
    );
    assert_eq!(*progress.borrow(), (base_off + 2, base_rec + 2));

    // 3. Revision bump during offload #1 followed by caller revocation while
    //    retry offload #2 waits on `cpu_offload` forces the post-2nd-offload
    //    recheck to reject disclosure with 401 and no sensitive payload bytes.
    let (base_off, base_rec) = *progress.borrow_and_update();
    let mut held = Arc::clone(&f.hub.state.cpu_offload)
        .acquire_many_owned(crate::http::MAX_APP_CPU_OFFLOAD as u32)
        .await?;
    let revoked_resp = {
        let path = format!("/v1/executions/{id}?sensitive=true");
        let read_fut = f.hub.request(Method::GET, &path, &observer_token, None);
        tokio::pin!(read_fut);
        timeout(SHORT, async {
            tokio::select! {
                biased;
                res = progress.wait_for(|(o, _)| *o > base_off) => res.map(|_| ()).map_err(Into::<Box<dyn std::error::Error + Send + Sync>>::into),
                res = &mut read_fut => Err(format!("read finished before offload #1: {res:?}").into()),
            }
        })
        .await??;
        assert!(futures_util::poll!(&mut read_fut).is_pending());
        f.hub
            .write(move |conn| {
                conn.execute(
                    "UPDATE executions SET revision = revision + 1 WHERE execution_id = ?1",
                    [id.to_string()],
                )?;
                Ok(())
            })
            .await?;
        let reacquire = Arc::clone(&f.hub.state.cpu_offload).acquire_owned();
        tokio::pin!(reacquire);
        assert!(futures_util::poll!(&mut reacquire).is_pending());
        drop(held.split(1).ok_or("missing held permit")?);
        let regained = timeout(SHORT, async {
            tokio::select! {
                biased;
                permit = &mut reacquire => permit.map_err(Into::<Box<dyn std::error::Error + Send + Sync>>::into),
                res = &mut read_fut => Err(format!("read finished before retry offload: {res:?}").into()),
            }
        })
        .await??;
        held.merge(regained);
        timeout(SHORT, async {
            tokio::select! {
                biased;
                res = progress.wait_for(|(o, r)| *r > base_rec && *o >= base_off + 2) => res.map(|_| ()).map_err(Into::<Box<dyn std::error::Error + Send + Sync>>::into),
                res = &mut read_fut => Err(format!("read finished before offload #2: {res:?}").into()),
            }
        })
        .await??;
        assert!(futures_util::poll!(&mut read_fut).is_pending());
        let (revoke_status, _) = f
            .hub
            .request_admin(
                Method::POST,
                &format!("/v1/tokens/{observer_id}/revoke"),
                None,
            )
            .await?;
        assert_eq!(revoke_status, StatusCode::NO_CONTENT);
        drop(held);
        timeout(SHORT, read_fut).await??
    };
    assert_eq!(
        revoked_resp.0,
        StatusCode::UNAUTHORIZED,
        "{}",
        revoked_resp.1
    );
    assert!(
        revoked_resp.1.get("payload").is_none(),
        "{}",
        revoked_resp.1
    );
    assert_eq!(*progress.borrow(), (base_off + 2, base_rec + 1));

    f.hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn detail_read_and_node_receipt_enforce_bulkheads_cancellation_sql_guards_and_offload()
-> TestResult {
    let f = Fixture::start(8, 8).await?;
    let node_id = f.request.node_id;
    let account = f.request.account.ok_or("missing account pin")?;
    let arguments = f.request.arguments.clone();
    // Stage a real tool whose definition exceeds JSON_OFFLOAD_BYTES (4 KiB) so
    // both `apply_node_result`'s `OutputSpec::parse` and `detail::read`'s
    // `RawDetail::parse` exercise the `cpu_offload` path.
    let (status, tool_resp) = f
        .hub
        .request_admin(
            Method::PUT,
            "/v1/tools/offload-def",
            Some(json!({
                "candidate": {
                    "kind": "managed",
                    "definition": {
                        "description": "d".repeat(6 * 1024),
                        "input_schema": {"type": "object", "properties": {"sku": {"type": "string"}}, "required": ["sku"]},
                        "spec": {
                            "kind": "command", "io": "text", "program": "/bin/cat", "cwd": "/work", "args": [],
                            "env": {"TOKEN": {"kind": "secret", "key": "token"}},
                            "account_id": account.account_id,
                            "target_selector": {"kind": "fixed", "node_ids": [node_id]},
                            "runtime_ms": 30000, "max_output_bytes": 65536
                        }
                    },
                    "account": account,
                    "example": arguments
                },
                "expected": {"kind": "absent"},
                "proposed_version": 1,
                "pins": {"kind": "managed", "node_ids": [node_id], "account": account}
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{tool_resp}");
    let tool: efferian_protocol::ToolPutResponse = serde_json::from_value(tool_resp)?;
    let saved_def: String = f
        .hub
        .state
        .storage
        .read_snapshot({
            let tid = tool.tool_id.to_string();
            move |conn| {
                Ok::<_, crate::http::ApiError>(conn.query_row(
                    "SELECT definition_json FROM tool_revisions WHERE tool_id = ?1",
                    [tid],
                    |row| row.get(0),
                )?)
            }
        })
        .await?;
    assert!(saved_def.len() >= crate::http::JSON_OFFLOAD_BYTES);

    let req = ToolTestRequest {
        request_id: RequestId::new(),
        tool_id: tool.tool_id,
        tool_version: tool.tool_version,
        definition_digest: tool.definition_digest.clone(),
        ..f.request.clone()
    };
    let (status, accepted) = f
        .hub
        .request_admin(
            Method::POST,
            "/v1/tools/offload-def/test",
            Some(serde_json::to_value(&req)?),
        )
        .await?;
    assert_eq!(status, StatusCode::ACCEPTED, "{accepted}");
    let id: ExecutionId = serde_json::from_value(accepted["execution_id"].clone())?;

    // 1. `apply_node_result` offloads `OutputSpec::parse` when definition >= 4 KiB,
    //    even for a tiny `< 4 KiB` stdout receipt where `prepare_and_seal_result`
    //    runs inline (so `OutputSpec::parse` is the sole `cpu_offload` user).
    let req_small = ToolTestRequest {
        request_id: RequestId::new(),
        tool_id: tool.tool_id,
        tool_version: tool.tool_version,
        definition_digest: tool.definition_digest.clone(),
        ..f.request.clone()
    };
    let (st_small, acc_small) = f
        .hub
        .request_admin(
            Method::POST,
            "/v1/tools/offload-def/test",
            Some(serde_json::to_value(&req_small)?),
        )
        .await?;
    assert_eq!(st_small, StatusCode::ACCEPTED, "{acc_small}");
    let id_small: ExecutionId = serde_json::from_value(acc_small["execution_id"].clone())?;
    let small_meta = ExecuteResPayload {
        execution_id: id_small,
        request_key: req_small.request_key(),
        state: TerminalExecutionState::Succeeded,
        effect_may_have_occurred: true,
        exit_code: Some(0),
        http_status: None,
        error_code: None,
        error_message: None,
        stdout_b64: None,
        stderr_b64: None,
        truncated: false,
        stdout_truncated: false,
        stderr_truncated: false,
        body_truncation_reason: None,
        loss_reason: None,
        finished_at_ms: req_small.request_id.timestamp_ms(),
    };
    let small_frame = encode_execute_res_frame(1, &small_meta, Some(b"ok"), None)?;
    let BridgeMessage::ExecuteRes(small_receipt) =
        decode_bridge_frame(&small_frame, BridgeReceiver::Hub)?.message
    else {
        return Err("expected ExecuteRes".into());
    };
    let cpu_total = f.hub.state.cpu_offload.available_permits();
    let cpu_held = Arc::clone(&f.hub.state.cpu_offload)
        .acquire_many_owned(cpu_total as u32)
        .await?;
    let mut finish_small = Box::pin(f.finish(small_receipt));
    assert!(
        timeout(Duration::from_millis(100), &mut finish_small)
            .await
            .is_err(),
        "apply_node_result must offload OutputSpec::parse for >= 4 KiB definition"
    );
    drop(cpu_held);
    timeout(SHORT, finish_small).await??;

    // Now finish a second execution with a 6 KiB stdout payload for detail::read
    // bulkhead, cancellation, and SQL guard tests below.
    let big_stdout = vec![b'q'; 6 * 1024];
    let mut receipt_meta = small_meta;
    receipt_meta.execution_id = id;
    receipt_meta.request_key = req.request_key();
    let raw_frame = encode_execute_res_frame(1, &receipt_meta, Some(&big_stdout), None)?;
    let BridgeMessage::ExecuteRes(receipt) =
        decode_bridge_frame(&raw_frame, BridgeReceiver::Hub)?.message
    else {
        return Err("expected ExecuteRes".into());
    };
    f.finish(receipt).await?;

    // 2. `catalog_reads` bounds BOTH `sensitive=false` and `sensitive=true`.
    let initial_reads = f.hub.state.catalog_reads.available_permits();
    for query in ["", "?sensitive=true"] {
        let reads_held = Arc::clone(&f.hub.state.catalog_reads)
            .acquire_many_owned(initial_reads as u32)
            .await?;
        let path = format!("/v1/executions/{id}{query}");
        let mut read_fut = Box::pin(f.hub.request_admin(Method::GET, &path, None));
        assert!(
            timeout(Duration::from_millis(100), &mut read_fut)
                .await
                .is_err(),
            "{query}: detail::read must block while catalog_reads is saturated"
        );
        assert_eq!(f.hub.state.cpu_offload_waiters(), 0);
        drop(reads_held);
        let (st, body) = timeout(SHORT, read_fut).await??;
        assert_eq!(st, StatusCode::OK, "{query}: {body}");
        assert_eq!(f.hub.state.catalog_reads.available_permits(), initial_reads);
    }

    // 3. Mid-`run_cpu(build)` cancellation holds `catalog_reads` while parked
    //    and releases cleanly once dropped.
    let mut progress = f.hub.state.waiters.subscribe_detail_progress();
    let (base_off, _) = *progress.borrow_and_update();
    let mut cpu_held = Arc::clone(&f.hub.state.cpu_offload)
        .acquire_many_owned(cpu_total as u32)
        .await?;
    let path = format!("/v1/executions/{id}?sensitive=true");
    let mut cancel_fut = Box::pin(f.hub.request_admin(Method::GET, &path, None));
    // First cpu_offload waiter is `RawDetail::parse` (6 KiB definition);
    // release 1 slot so it advances into `run_cpu(build)`.
    tokio::select! {
        res = &mut cancel_fut => return Err(format!("cancelled read finished before parse offload: {res:?}").into()),
        res = timeout(SHORT, async {
            while f.hub.state.cpu_offload_waiters() < 1 {
                tokio::task::yield_now().await;
            }
        }) => res?,
    }
    let reacquire = Arc::clone(&f.hub.state.cpu_offload).acquire_owned();
    tokio::pin!(reacquire);
    assert!(futures_util::poll!(&mut reacquire).is_pending());
    drop(cpu_held.split(1).ok_or("missing cpu permit")?);
    let regained = tokio::select! {
        res = &mut cancel_fut => return Err(format!("cancelled read finished during parse offload: {res:?}").into()),
        res = timeout(SHORT, &mut reacquire) => res??,
    };
    cpu_held.merge(regained);
    timeout(SHORT, async {
        tokio::select! {
            biased;
            res = progress.wait_for(|(o, _)| *o > base_off) => res.map(|_| ()).map_err(Into::<Box<dyn std::error::Error + Send + Sync>>::into),
            res = &mut cancel_fut => Err(format!("cancelled read finished early: {res:?}").into()),
        }
    })
    .await??;
    assert_eq!(
        f.hub.state.catalog_reads.available_permits(),
        initial_reads - 1
    );
    drop(cancel_fut);
    drop(cpu_held);
    timeout(SHORT, async {
        while f.hub.state.catalog_reads.available_permits() != initial_reads {
            tokio::task::yield_now().await;
        }
    })
    .await?;

    // 4. SQL guards in `detail::read` reject non-blob `sealed_result_blob`,
    //    oversized `summary_json`, and oversized `definition_json` with 500.
    let saved_row: (String, Vec<u8>) = f
        .hub
        .state
        .storage
        .read_snapshot(move |conn| {
            Ok::<_, crate::http::ApiError>(conn.query_row(
                "SELECT summary_json, sealed_result_blob FROM executions WHERE execution_id = ?1",
                [id.to_string()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?)
        })
        .await?;
    // 4a. Text instead of BLOB in `sealed_result_blob` -> 500.
    f.hub
        .write(move |conn| {
            conn.execute(
                "UPDATE executions
                 SET sealed_result_blob = 'not-a-blob', result_bytes = length('not-a-blob')
                 WHERE execution_id = ?1",
                [id.to_string()],
            )?;
            Ok(())
        })
        .await?;
    let (st, _) = f
        .hub
        .request_admin(
            Method::GET,
            &format!("/v1/executions/{id}?sensitive=true"),
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);

    // 4b. Oversized valid JSON `summary_json` (> MAX_API_BODY_BYTES) -> 500
    //     specifically via SQL `octet_length` guard (valid whitespace-padded JSON
    //     would parse to 200 OK if the SQL guard were removed).
    let restore_blob = saved_row.1.clone();
    let padded_summary = format!(
        "{}{}",
        " ".repeat(efferian_protocol::MAX_API_BODY_BYTES + 16),
        saved_row.0
    );
    f.hub
        .write(move |conn| {
            conn.execute(
                "UPDATE executions
                 SET sealed_result_blob = ?1, result_bytes = length(?1), summary_json = ?2
                 WHERE execution_id = ?3",
                rusqlite::params![restore_blob, padded_summary, id.to_string()],
            )?;
            Ok(())
        })
        .await?;
    let (st, _) = f
        .hub
        .request_admin(Method::GET, &format!("/v1/executions/{id}"), None)
        .await?;
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);

    // 4c. Oversized valid JSON `definition_json` (> MAX_TOOL_DEFINITION_BYTES) ->
    //     500 on `detail::read` AND `Unavailable` on `apply_node_result`
    //     specifically via SQL `octet_length` guards.
    let restore_summary = saved_row.0;
    let tid_oversize = tool.tool_id.to_string();
    let padded_oversize_def = format!(
        "{}{}",
        " ".repeat(efferian_protocol::MAX_TOOL_DEFINITION_BYTES + 16),
        saved_def
    );
    let padded_oversize_def2 = padded_oversize_def.clone();
    f.hub
        .write(move |conn| {
            conn.execute(
                "UPDATE executions SET summary_json = ?1 WHERE execution_id = ?2",
                rusqlite::params![restore_summary, id.to_string()],
            )?;
            conn.execute(
                "UPDATE tool_revisions SET definition_json = ?1 WHERE tool_id = ?2",
                rusqlite::params![padded_oversize_def, tid_oversize],
            )?;
            Ok(())
        })
        .await?;
    let (st, _) = f
        .hub
        .request_admin(Method::GET, &format!("/v1/executions/{id}"), None)
        .await?;
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);

    // Also verify `apply_node_result` fails closed with `Unavailable` on an
    // active execution referencing an oversized valid JSON `definition_json`.
    let tid_restore = tool.tool_id.to_string();
    f.hub
        .write(move |conn| {
            conn.execute(
                "UPDATE tool_revisions SET definition_json = ?1 WHERE tool_id = ?2",
                rusqlite::params![saved_def, tid_restore],
            )?;
            Ok(())
        })
        .await?;
    let req2 = ToolTestRequest {
        request_id: RequestId::new(),
        tool_id: tool.tool_id,
        tool_version: tool.tool_version,
        definition_digest: tool.definition_digest,
        ..f.request.clone()
    };
    let (st2, acc2) = f
        .hub
        .request_admin(
            Method::POST,
            "/v1/tools/offload-def/test",
            Some(serde_json::to_value(&req2)?),
        )
        .await?;
    assert_eq!(st2, StatusCode::ACCEPTED, "{acc2}");
    let id2: ExecutionId = serde_json::from_value(acc2["execution_id"].clone())?;
    let tid_oversize2 = tool.tool_id.to_string();
    f.hub
        .write(move |conn| {
            conn.execute(
                "UPDATE tool_revisions SET definition_json = ?1 WHERE tool_id = ?2",
                rusqlite::params![padded_oversize_def2, tid_oversize2],
            )?;
            Ok(())
        })
        .await?;
    let mut meta2 = receipt_meta;
    meta2.execution_id = id2;
    meta2.request_key = req2.request_key();
    let frame2 = encode_execute_res_frame(1, &meta2, Some(b"ok"), None)?;
    let BridgeMessage::ExecuteRes(receipt2) =
        decode_bridge_frame(&frame2, BridgeReceiver::Hub)?.message
    else {
        return Err("expected ExecuteRes".into());
    };
    assert_eq!(f.finish(receipt2).await, Err(NodeReceiptError::Unavailable));

    f.hub.shutdown().await;
    Ok(())
}
