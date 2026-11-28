use super::*;
use crate::storage::{PriorityKind, WriteTxError};

#[tokio::test]
async fn nonwaiting_get_and_terminal_replay_observe_expiry_during_result_open() -> TestResult {
    use crate::storage::StorageClock;
    let fixture = Fixture::start(true, "none").await?;
    let request_id = RequestId::new();
    let original = json!({"handle":"remote", "request_id":request_id});
    let done = fixture
        .call_json(
            &fixture.hub.admin_token,
            "efferian_invoke",
            original.clone(),
        )
        .await?;
    let execution_id = &done["result"]["_meta"]["efferian/execution_id"];
    assert!(execution_id.is_string(), "{done}");
    for (tool, args) in [
        (
            "efferian_execution_get",
            json!({"execution_id":execution_id,"wait_ms":0}),
        ),
        ("efferian_invoke", original),
    ] {
        let expiry = fixture.hub.clock.wall_now_ms() + 60000;
        let (status, minted) = fixture.hub.request_admin(Method::POST, "/v1/tokens", Some(json!({
             "principal_id":fixture.hub.admin_id,"label":"short-lived","expires_at_ms":expiry
        }))).await?;
        assert_eq!(status, StatusCode::CREATED);
        let gate = fixture.hub.state.vault.before_result_open.arm();
        let response = tokio::spawn(
            fixture
                .call(minted["token"].as_str().ok_or("missing token")?, tool, args)
                .send(),
        );
        tokio::time::timeout(Duration::from_secs(5), gate.wait()).await?;
        fixture.hub.clock.set(expiry);
        tokio::time::timeout(Duration::from_secs(3), gate.wait()).await?;
        let reply: Value = response.await??.json().await?;
        assert_eq!(reply["error"]["code"], -32001, "{reply}");
        assert!(reply.get("result").is_none());
    }
    assert_eq!(fixture.peer.requests("tools/call").len(), 1);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn shutdown_preserves_a_validated_reply_queued_for_sdk_delivery() -> TestResult {
    let fixture = Fixture::start(true, "none").await?;
    let gate = fixture.hub.state.execution.after_wire_reply.arm();
    let started = fixture
        .call_json(
            &fixture.hub.admin_token,
            "efferian_invoke",
            json!({"handle":"remote", "wait_ms":0}),
        )
        .await?;
    let id = started["result"]["structuredContent"]["execution_id"]
        .as_str()
        .ok_or("missing execution id")?;
    tokio::time::timeout(Duration::from_secs(3), gate.wait()).await?;
    fixture.hub.state.execution.stop();
    {
        let cleanup = crate::cli::cleanup_dispatchers(&fixture.hub.state, true);
        tokio::pin!(cleanup);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut cleanup)
                .await
                .is_err()
        );
        tokio::time::timeout(Duration::from_secs(3), gate.wait()).await?;
        cleanup.await.map_err(|error| error.to_string())?;
    }
    let (_, view) = fixture
        .hub
        .request_admin(
            Method::GET,
            &format!("/v1/executions/{id}?sensitive=true"),
            None,
        )
        .await?;
    assert_eq!(view["state"], "succeeded", "{view}");
    assert_eq!(view["result"]["result"]["content"][0]["data"], PNG);
    assert_eq!(fixture.peer.requests("tools/call").len(), 1);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn abandoned_discovery_releases_the_only_slot_on_either_side_of_handoff() -> TestResult {
    let fixture = Fixture::start_with_capacity(false, "none", Some(1)).await?;
    let discover = || {
        fixture.hub.request_admin(
            Method::POST,
            "/v1/upstreams/fixture/discover",
            Some(json!({})),
        )
    };
    fixture.peer.pause_bootstrap.store(true, Ordering::Release);
    {
        let mut pending = Box::pin(discover());
        tokio::select! {
            result = &mut pending => return Err(format!("unexpected discovery result {result:?}").into()),
            seen = fixture.peer.seen("server/discover", 2) => seen?,
        }
    }
    fixture.peer.pause_bootstrap.store(false, Ordering::Release);
    fixture.peer.bootstrap_resumed.cancel();
    fixture.peer.hold_list.store(true, Ordering::Release);
    let deletes_before_cancel = {
        let mut pending = Box::pin(discover());
        tokio::select! {
            result = &mut pending => return Err(format!("unexpected discovery result {result:?}").into()),
            seen = fixture.peer.seen("tools/list", 2) => seen?,
        }
        fixture.peer.requests("DELETE").len()
    };
    fixture.peer.seen("notifications/cancelled", 1).await?;
    fixture.peer.hold_list.store(false, Ordering::Release);
    // The cancel POST can still own the only slot when it reaches the peer.
    // The legacy session's DELETE proves that its last lease is draining.
    fixture
        .peer
        .seen("DELETE", deletes_before_cancel + 1)
        .await?;
    let (status, body) = discover().await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(fixture.peer.requests("tools/list").len(), 3);
    assert_eq!(fixture.peer.requests("notifications/cancelled").len(), 1);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn poll_budget_expires_while_waiter_registration_is_queued() -> TestResult {
    let fixture = Fixture::start(true, "none").await?;
    let token = &fixture.hub.admin_token;
    let completed = fixture.call_json(token, "remote", json!({})).await?;
    let completed_id = completed["result"]["_meta"]["efferian/execution_id"]
        .as_str()
        .ok_or("missing terminal execution")?;
    let started = fixture
        .call_json(
            token,
            "efferian_invoke",
            json!({
                "handle":"remote", "arguments":{"case":"hold"}, "wait_ms":0
            }),
        )
        .await?;
    let id = &started["result"]["structuredContent"]["execution_id"];
    fixture.peer.seen("tools/call", 2).await?;
    let storage = fixture.hub.state.storage.clone();
    let (entered, ready) = tokio::sync::oneshot::channel();
    let (release, blocked) = tokio::sync::oneshot::channel::<()>();
    let writer = tokio::spawn(async move {
        storage
            .execute_priority(PriorityKind::CancelExecution, move |_| {
                let _ = entered.send(());
                let _ = blocked.blocking_recv();
                Ok::<_, WriteTxError<Infallible>>(())
            })
            .await
    });
    ready.await?;
    // The normal 20-second GET of a finished row must complete from a reader
    // while the writer remains blocked and without consuming a wait slot.
    let done = tokio::time::timeout(
        Duration::from_secs(2),
        fixture.call_json(
            token,
            "efferian_execution_get",
            json!({"execution_id":completed_id}),
        ),
    )
    .await??;
    assert_eq!(
        done["result"]["structuredContent"]["state"], "succeeded",
        "{done}"
    );
    let result = tokio::time::timeout(
        Duration::from_secs(3),
        fixture.call_json(
            token,
            "efferian_execution_get",
            json!({"execution_id":id, "wait_ms":50}),
        ),
    )
    .await;
    drop(release);
    writer.await??;
    let poll = result??;
    assert_eq!(
        poll["result"]["structuredContent"]["state"], "running",
        "{poll}"
    );
    fixture.peer.released.cancel();
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn long_poll_defaults_and_progress_boundary_on_the_wire() -> TestResult {
    let fixture = Fixture::start(true, "none").await?;
    let token = &fixture.hub.admin_token;
    let started = fixture
        .call_json(
            token,
            "efferian_invoke",
            json!({
                "handle":"remote", "arguments":{"case":"hold"}, "wait_ms":0
            }),
        )
        .await?;
    let id = &started["result"]["structuredContent"]["execution_id"];
    let default = tokio::time::Instant::now();
    let default_poll = tokio::spawn(
        fixture
            .call(token, "efferian_execution_get", json!({"execution_id":id}))
            .send(),
    );
    let at_first_tick = fixture
        .rpc(
            HUB_ROUTE,
            token,
            "tools/call",
            json!({
                "name":"efferian_execution_get", "arguments":{"execution_id":id, "wait_ms":5000},
                "_meta":{"progressToken":"boundary"}
            }),
            LEGACY,
        )
        .send()
        .await?;
    assert_eq!(
        at_first_tick.headers()[header::CONTENT_TYPE],
        "application/json"
    );
    assert_eq!(
        at_first_tick.json::<Value>().await?["result"]["structuredContent"]["state"],
        "running"
    );
    let over = fixture
        .call_json(
            token,
            "efferian_execution_get",
            json!({"execution_id":id, "wait_ms":25001}),
        )
        .await?;
    assert_eq!(over["error"]["code"], -32602, "{over}");
    let still_running: Value = default_poll.await??.json().await?;
    assert!(default.elapsed() >= Duration::from_secs(20));
    assert_eq!(
        still_running["result"]["structuredContent"]["state"],
        "running"
    );
    fixture.peer.released.cancel();
    let done = fixture
        .call_json(
            token,
            "efferian_execution_get",
            json!({"execution_id":id, "wait_ms":25000}),
        )
        .await?;
    assert_eq!(done["result"]["structuredContent"]["state"], "succeeded");
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn bootstrap_timeout_precedes_any_tool_effect() -> TestResult {
    let fixture = Fixture::start(true, "none").await?;
    fixture.peer.pause_bootstrap.store(true, Ordering::Release);
    let result = fixture
        .call_json(
            &fixture.hub.admin_token,
            "efferian_invoke",
            json!({
                "handle":"remote", "wait_ms":25000
            }),
        )
        .await?;
    let summary = &result["result"]["structuredContent"];
    assert_eq!(summary["state"], "failed", "{summary}");
    assert_eq!(summary["effect_may_have_occurred"], false);
    assert!(fixture.peer.requests("tools/call").is_empty());
    fixture.peer.bootstrap_resumed.cancel();
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn short_tool_budget_distinguishes_bootstrap_from_an_in_flight_call() -> TestResult {
    let fixture = Fixture::start(true, "none").await?;
    let (status, _) = fixture
        .hub
        .request_admin(
            Method::PUT,
            "/v1/tools/example",
            Some(json!({
                "spec": {"kind":"upstream_ref", "upstream_id":fixture.upstream_id,
                    "upstream_tool_name":"echo", "account_mode":"none", "runtime_ms":1000}
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::OK);
    let invoke = || {
        fixture.hub.request_admin(
            Method::POST,
            "/v1/tools/example/test",
            Some(json!({"wait_ms":5000, "arguments":{"case":"hold"}})),
        )
    };

    fixture.peer.pause_bootstrap.store(true, Ordering::Release);
    let (status, before) = invoke().await?;
    assert_eq!(status, StatusCode::OK, "{before}");
    assert_eq!(before["state"], "failed", "{before}");
    assert_eq!(before["summary"]["error_code"], "upstream_unavailable");
    assert_eq!(before["summary"]["effect_may_have_occurred"], false);
    assert!(fixture.peer.requests("server/discover").len() >= 2);
    assert!(fixture.peer.requests("tools/call").is_empty());

    fixture.peer.pause_bootstrap.store(false, Ordering::Release);
    fixture.peer.bootstrap_resumed.cancel();
    let (status, after) = invoke().await?;
    assert_eq!(status, StatusCode::OK, "{after}");
    assert_eq!(after["state"], "timed_out", "{after}");
    assert_eq!(after["summary"]["error_code"], "upstream_timeout");
    assert_eq!(after["summary"]["effect_may_have_occurred"], true);
    assert_eq!(fixture.peer.requests("tools/call").len(), 1);
    fixture.peer.released.cancel();
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn changing_discovery_dependencies_during_bootstrap_returns_conflict() -> TestResult {
    let fixture = Fixture::start(true, "none").await?;
    fixture.peer.pause_bootstrap.store(true, Ordering::Release);
    let discover = tokio::spawn(
        fixture
            .request(
                Method::POST,
                "/v1/upstreams/fixture/discover",
                Some(&fixture.hub.admin_token),
            )
            .json(&json!({}))
            .send(),
    );
    fixture.peer.seen("server/discover", 2).await?;
    let (status, _) = fixture
        .hub
        .request_admin(Method::POST, "/v1/upstreams/fixture/disable", None)
        .await?;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(discover.await??.status(), StatusCode::CONFLICT);
    fixture.peer.bootstrap_resumed.cancel();
    assert_eq!(fixture.peer.requests("tools/list").len(), 1);
    fixture.close().await;
    Ok(())
}
