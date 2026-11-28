use super::*;

#[tokio::test]
async fn caller_bound_credentials_are_isolated_on_the_wire() -> TestResult {
    let fixture = Fixture::start(true, "caller_bound").await?;
    let a = member(&fixture.hub, "member-a", "invoke").await?;
    let b = member(&fixture.hub, "member-b", "invoke").await?;
    for (token, secret) in [(&a, "fixture-a"), (&b, "fixture-b")] {
        let (status, account) = fixture
            .hub
            .request(
                Method::PUT,
                "/v1/accounts/own",
                token,
                Some(json!({
                    "upstream_id": fixture.upstream_id,
                    "secret": {"kind":"http_auth", "auth": {"kind":"bearer", "token":secret}}
                })),
            )
            .await?;
        assert_eq!(status, StatusCode::CREATED, "{account}");
        let (status, binding) = fixture
            .hub
            .request(
                Method::PUT,
                "/v1/account-bindings/me/fixture",
                token,
                Some(json!({
                    "account_slug":"own"
                })),
            )
            .await?;
        assert_eq!(status, StatusCode::CREATED, "{binding}");
    }
    let (a_result, b_result) = tokio::try_join!(
        fixture.call_json(&a, "remote", json!({})),
        fixture.call_json(&b, "remote", json!({})),
    )?;
    let a_id = a_result["result"]["_meta"]["efferian/execution_id"].clone();
    assert_eq!(
        a_result["result"]["content"][5]["text"], "Bearer fixture-a",
        "{a_result}"
    );
    assert_eq!(
        b_result["result"]["content"][5]["text"], "Bearer fixture-b",
        "{b_result}"
    );
    let cross = fixture
        .call_json(&b, "efferian_execution_get", json!({"execution_id":a_id}))
        .await?;
    assert_eq!(
        cross["result"]["structuredContent"]["code"], "not_found",
        "{cross}"
    );
    let posts = fixture.peer.requests("tools/call");
    let mut credentials = posts
        .iter()
        .filter_map(|post| post.authorization.as_deref())
        .collect::<Vec<_>>();
    credentials.sort_unstable();
    assert_eq!(credentials, ["Bearer fixture-a", "Bearer fixture-b"]);
    assert_eq!(fixture.peer.requests("tools/list").len(), 1);

    let (status, _) = fixture
        .hub
        .request(Method::DELETE, "/v1/account-bindings/me/fixture", &b, None)
        .await?;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let missing = fixture.call_json(&b, "remote", json!({})).await?;
    assert_eq!(
        missing["result"]["structuredContent"]["code"], "account_not_bound",
        "{missing}"
    );
    assert_eq!(fixture.peer.requests("tools/call").len(), 2);
    fixture.close().await;
    Ok(())
}

async fn member(hub: &TestHub, name: &str, capability: &str) -> TestResult<String> {
    let (status, member) = hub
        .request_admin(
            Method::PUT,
            &format!("/v1/principals/{name}"),
            Some(json!({"kind":"member"})),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{member}");
    let principal = &member["principal"]["principal_id"];
    let (status, grant) = hub
        .request_admin(
            Method::PUT,
            "/v1/grants",
            Some(json!({
                "principal_id":principal, "scope":{"scope_kind":"global"}, "capability":capability
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{grant}");
    let (status, token) = hub
        .request_admin(
            Method::POST,
            "/v1/tokens",
            Some(json!({
                "principal_id":principal, "label":"fixture"
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{token}");
    Ok(token["token"]
        .as_str()
        .ok_or("missing member token")?
        .to_owned())
}

#[tokio::test]
async fn expired_session_reopens_only_for_a_new_execution() -> TestResult {
    let fixture = Fixture::start(false, "none").await?;
    let token = &fixture.hub.admin_token;
    let request = json!({
        "handle":"remote","arguments":{"case":"expired"},"request_id": RequestId::new()
    });
    let expired = fixture
        .call_json(token, "efferian_invoke", request.clone())
        .await?;
    assert_eq!(
        expired["result"]["structuredContent"]["state"], "unknown",
        "{expired}"
    );
    assert_eq!(
        expired["result"]["structuredContent"]["effect_may_have_occurred"],
        true
    );
    assert_eq!(fixture.peer.requests("tools/call").len(), 1);
    assert_eq!(fixture.peer.requests("initialize").len(), 2);
    let replay = fixture.call_json(token, "efferian_invoke", request).await?;
    assert_eq!(
        replay["result"]["structuredContent"],
        expired["result"]["structuredContent"]
    );
    assert_eq!(fixture.peer.requests("tools/call").len(), 1);

    let fresh = fixture
        .call_json(token, "remote", json!({"case":"quick"}))
        .await?;
    assert_eq!(fresh["result"]["content"][1]["data"], PNG, "{fresh}");
    assert_eq!(fixture.peer.requests("initialize").len(), 3);
    let posts = fixture.peer.requests("tools/call");
    assert_eq!(posts.len(), 2);
    assert_eq!(posts[0].session.as_deref(), Some("fixture-2"));
    assert_eq!(posts[1].session.as_deref(), Some("fixture-3"));
    assert!(posts.iter().all(|post| post.parameter.is_none()));
    assert!(fixture.peer.requests("GET").is_empty());
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn sep_1699_resumes_a_clean_stream_and_rejects_malformed_frames() -> TestResult {
    let fixture = Fixture::start(true, "none").await?;
    let token = &fixture.hub.admin_token;
    let resumed = fixture
        .call_json(token, "remote", json!({"case":"resume"}))
        .await?;
    assert_eq!(resumed["result"]["content"][1]["data"], PNG, "{resumed}");
    let calls = fixture.peer.requests("tools/call");
    let gets = fixture.peer.requests("GET");
    assert_eq!(calls.len(), 1);
    assert_eq!(gets.len(), 1);
    assert_eq!(gets[0].event_id, Some(calls[0].payload["id"].to_string()));
    assert!(gets[0].session.is_none());

    for case in ["bad-sse", "accepted"] {
        let failed = fixture
            .call_json(token, "remote", json!({"case":case}))
            .await?;
        assert_eq!(
            failed["result"]["structuredContent"]["error_code"], "upstream_invalid_response",
            "{failed}"
        );
        assert_eq!(
            failed["result"]["structuredContent"]["effect_may_have_occurred"],
            true
        );
    }
    assert_eq!(fixture.peer.requests("GET").len(), 1);
    assert_eq!(fixture.peer.requests("tools/call").len(), 3);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn streamed_json_and_sse_caps_apply_at_the_last_raw_byte() -> TestResult {
    let fixture = Fixture::start(true, "none").await?;
    let token = &fixture.hub.admin_token;
    for case in ["large-json", "large-sse"] {
        let exact = fixture
            .call_json(token, "remote", json!({"case":case}))
            .await?;
        assert!(
            exact["result"]["content"][0]["text"]
                .as_str()
                .is_some_and(|text| text.len() > 2_000_000),
            "exact cap rejected for {case}: {}",
            exact["result"]["structuredContent"]
        );
        let excess = fixture
            .call_json(token, "remote", json!({"case":case, "over":true}))
            .await?;
        assert_eq!(
            excess["result"]["structuredContent"]["error_code"], "upstream_invalid_response",
            "{excess}"
        );
    }
    assert!(fixture.peer.requests("GET").is_empty());
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn wire_cancellation_closes_only_the_selected_request() -> TestResult {
    for modern in [false, true] {
        let fixture = Fixture::start(modern, "none").await?;
        let token = &fixture.hub.admin_token;
        let (a, b) = tokio::try_join!(
            fixture.call_json(
                token,
                "efferian_invoke",
                json!({
                    "handle":"remote","arguments":{"case":"pending-stream"},"wait_ms":0
                })
            ),
            fixture.call_json(
                token,
                "efferian_invoke",
                json!({
                    "handle":"remote","arguments":{"case":"hold"},"wait_ms":0
                })
            ),
        )?;
        fixture.peer.seen("tools/call", 2).await?;
        let a = &a["result"]["structuredContent"]["execution_id"];
        let b = &b["result"]["structuredContent"]["execution_id"];
        let cancel = fixture
            .call_json(
                token,
                "efferian_execution_cancel",
                json!({"execution_id":a}),
            )
            .await?;
        assert_eq!(
            cancel["result"]["structuredContent"]["state"], "cancelled",
            "{cancel}"
        );
        if !modern {
            fixture.peer.seen("notifications/cancelled", 1).await?;
            let requests = fixture.peer.requests("tools/call");
            let cancelled = requests
                .iter()
                .find(|request| request.payload["params"]["arguments"]["case"] == "pending-stream")
                .ok_or("missing selected upstream call")?;
            let notifications = fixture.peer.requests("notifications/cancelled");
            assert_eq!(
                notifications[0].payload["params"]["requestId"],
                cancelled.payload["id"]
            );
        }
        tokio::time::timeout(
            Duration::from_secs(4),
            fixture.peer.stream_closed.cancelled(),
        )
        .await?;
        assert_eq!(
            fixture.peer.requests("notifications/cancelled").len(),
            usize::from(!modern)
        );
        assert_eq!(fixture.peer.requests("server/discover").len(), 2);
        fixture.peer.released.cancel();
        let other = fixture
            .call_json(token, "efferian_execution_get", json!({"execution_id":b}))
            .await?;
        assert_eq!(
            other["result"]["structuredContent"]["state"], "succeeded",
            "{other}"
        );
        assert_eq!(other["result"]["content"][1]["data"], PNG);
        fixture.close().await;
    }
    Ok(())
}

#[tokio::test]
async fn route_scope_and_current_edition_republication() -> TestResult {
    let fixture = Fixture::start(true, "none").await?;
    let token = &fixture.hub.admin_token;
    let fast = fixture.call_json(token, "remote", json!({})).await?;
    let id = &fast["result"]["_meta"]["efferian/execution_id"];
    fixture.publish("other", "full", "remote", true).await?;
    fixture.publish("demo", "search", "remote", true).await?;
    let reader = member(&fixture.hub, "read-only", "discover").await?;
    for path in ["/mcp/other", "/mcp/demo/v/2"] {
        for tool in ["efferian_execution_get", "efferian_execution_cancel"] {
            for token in [token.as_str(), &reader] {
                let response = fixture
                    .rpc(
                        path,
                        token,
                        "tools/call",
                        json!({
                            "name":tool, "arguments":{"execution_id":id}
                        }),
                        LEGACY,
                    )
                    .send()
                    .await?;
                let denied: Value = response.json().await?;
                assert_eq!(
                    denied["result"]["structuredContent"]["code"], "not_found",
                    "{denied}"
                );
            }
        }
    }
    let active = fixture
        .call_json(
            token,
            "efferian_execution_get",
            json!({"execution_id":id,"sensitive":false}),
        )
        .await?;
    assert_eq!(
        active["result"]["structuredContent"]["state"], "succeeded",
        "{active}"
    );
    assert_eq!(
        active["result"]["structuredContent"]["result_access"],
        "not_requested"
    );
    assert_eq!(
        active["result"]["content"].as_array().map(Vec::len),
        Some(1)
    );

    let list: Value = fixture
        .rpc(HUB_ROUTE, token, "tools/list", json!({}), LEGACY)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(list["result"]["tools"].as_array().map(Vec::len), Some(5));
    let direct = fixture.call_json(token, "remote", json!({})).await?;
    assert_eq!(
        direct["result"]["structuredContent"]["code"], "not_found",
        "{direct}"
    );
    let search = fixture
        .call_json(token, "efferian_search", json!({"query":"RETURN"}))
        .await?;
    assert_eq!(
        search["result"]["structuredContent"]["items"][0]["handle"],
        "remote"
    );
    let inspect = fixture
        .call_json(token, "efferian_inspect", json!({"handle":"remote"}))
        .await?;
    let schema = &inspect["result"]["structuredContent"]["input_schema"];
    assert!(schema["properties"]["case"].get("x-mcp-header").is_none());

    fixture.publish("demo", "curated", "hidden", false).await?;
    let list: Value = fixture
        .rpc(HUB_ROUTE, token, "tools/list", json!({}), LEGACY)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(list["result"]["tools"].as_array().map(Vec::len), Some(5));
    fixture.publish("demo", "curated", "included", true).await?;
    let list: Value = fixture
        .rpc(HUB_ROUTE, token, "tools/list", json!({}), LEGACY)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(list["result"]["tools"][5]["name"], "included");
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn disable_interrupts_a_wait_and_shutdown_returns_active_state() -> TestResult {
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
    let id = started["result"]["structuredContent"]["execution_id"].clone();
    let response = fixture.rpc(HUB_ROUTE, token, "tools/call", json!({
        "name":"efferian_execution_get","arguments":{"execution_id":id},"_meta":{"progressToken":"revoked"}
    }), LEGACY).send().await?;
    assert!(
        response.headers()[header::CONTENT_TYPE]
            .to_str()?
            .starts_with("text/event-stream")
    );
    let mut frames = sse_stream::SseStream::from_bytes_stream(response.bytes_stream()).boxed();
    let progress = frames.next().await.ok_or("missing progress")??;
    let progress: Value =
        serde_json::from_str(progress.data.as_deref().ok_or("missing progress data")?)?;
    assert_eq!(progress["method"], "notifications/progress");
    fixture.publish("demo", "full", "remote-v2", true).await?;
    let (status, response) = fixture
        .hub
        .request_admin(Method::POST, "/v1/profiles/demo/versions/2/disable", None)
        .await?;
    assert_eq!(status, StatusCode::NO_CONTENT, "{response}");
    let error = frames.next().await.ok_or("missing revocation error")??;
    let error: Value =
        serde_json::from_str(error.data.as_deref().ok_or("missing revocation data")?)?;
    assert_eq!(error["error"]["code"], -32001);
    assert!(error.get("result").is_none());

    fixture.publish("demo", "full", "remote-v3", true).await?;
    let poll = fixture.call(token, "efferian_execution_get", json!({"execution_id":id}));
    let task = tokio::spawn(poll.send());
    tokio::time::timeout(Duration::from_secs(2), async {
        while fixture.hub.state.execution.active_waiter_permits() == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    fixture.hub.state.execution.stop();
    let response = task.await??;
    assert_eq!(response.status(), StatusCode::OK);
    let active: Value = response.json().await?;
    assert_eq!(
        active["result"]["structuredContent"]["state"], "running",
        "{active}"
    );
    assert!(
        active["result"]["structuredContent"]
            .get("result_access")
            .is_none()
    );
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn committed_disable_during_bootstrap_prevents_the_tool_post() -> TestResult {
    let fixture = Fixture::start(true, "none").await?;
    fixture.peer.pause_bootstrap.store(true, Ordering::Release);
    let token = &fixture.hub.admin_token;
    let early = fixture
        .call_json(
            token,
            "efferian_invoke",
            json!({
                "handle":"remote", "wait_ms":0
            }),
        )
        .await?;
    let id = &early["result"]["structuredContent"]["execution_id"];
    fixture.peer.seen("server/discover", 2).await?;
    let (status, detail) = fixture
        .hub
        .request_admin(Method::POST, "/v1/profiles/demo/disable", None)
        .await?;
    assert_eq!(status, StatusCode::NO_CONTENT, "{detail}");
    fixture.peer.bootstrap_resumed.cancel();

    let path = format!(
        "/v1/executions/{}?wait_ms=3000",
        id.as_str().ok_or("missing execution id")?
    );
    let (status, terminal) = fixture.hub.request_admin(Method::GET, &path, None).await?;
    assert_eq!(status, StatusCode::OK, "{terminal}");
    assert_eq!(terminal["state"], "failed", "{terminal}");
    assert_eq!(terminal["summary"]["effect_may_have_occurred"], false);
    assert!(fixture.peer.requests("tools/call").is_empty());
    let missing = fixture
        .rpc(HUB_ROUTE, token, "ping", json!({}), LEGACY)
        .send()
        .await?;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    fixture.close().await;
    Ok(())
}
