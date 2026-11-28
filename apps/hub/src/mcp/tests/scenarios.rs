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
async fn sdk_and_mcp_replay_the_same_upstream_execution() -> TestResult {
    use efferian_client::{ApiToken, HubClient, Invocation, ProfileInvokeRequest};
    use efferian_protocol::StoredResult;

    let fixture = Fixture::start(true, "none").await?;
    let token = &fixture.hub.admin_token;
    let client = HubClient::builder(&fixture.hub_listener.base)
        .hub_id(*fixture.hub.state.storage.hub_id())
        .build()?
        .with_api_token(ApiToken::new(token.clone())?);
    let request_id = RequestId::new();
    let reply: Value = fixture
        .rpc(
            "/mcp/demo/v/1",
            token,
            "tools/call",
            json!({
                "name":"remote", "arguments":{}, "_meta":{"efferian/request_id":request_id}
            }),
            MODERN,
        )
        .send()
        .await?
        .json()
        .await?;
    let request = ProfileInvokeRequest {
        public_name: "remote".into(),
        arguments: Some(Default::default()),
        target: None,
        request_id: Some(request_id),
        wait_ms: Some(0),
    };
    let Invocation::Finished(replay) = client.invoke_profile("demo", &request).await? else {
        return Err("expected a terminal replay".into());
    };
    assert_eq!(
        reply["result"]["_meta"]["efferian/execution_id"],
        replay.fields.execution_id.to_string()
    );
    let Some(StoredResult::UpstreamMcp { result }) = replay.result else {
        return Err("expected the stored upstream result".into());
    };
    assert_eq!(reply["result"]["content"], json!(result.content));
    assert_eq!(fixture.peer.requests("tools/call").len(), 1);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn route_scope_and_current_edition_republication() -> TestResult {
    let fixture = Fixture::start(true, "none").await?;
    let token = &fixture.hub.admin_token;
    let original =
        json!({"name":"remote","arguments":{},"_meta":{"efferian/request_id": RequestId::new()}});
    let direct =
        |path, token: &str| fixture.rpc(path, token, "tools/call", original.clone(), LEGACY);
    let fast: Value = direct(HUB_ROUTE, token).send().await?.json().await?;
    let id = &fast["result"]["_meta"]["efferian/execution_id"];
    assert!(id.is_string(), "{fast}");
    fixture.publish("other", "full", "remote", true).await?;
    fixture.publish("demo", "search", "remote", true).await?;
    let replay: Value = direct(HUB_ROUTE, token).send().await?.json().await?;
    assert_eq!(&replay["result"]["_meta"]["efferian/execution_id"], id);
    let conflict: Value = direct("/mcp/demo/v/2", token).send().await?.json().await?;
    assert_eq!(
        conflict["result"]["structuredContent"]["code"],
        "request_id_conflict"
    );
    let (status, restricted) = fixture
        .hub
        .request_admin(
            Method::POST,
            "/v1/tokens",
            Some(json!({
                "principal_id": fixture.hub.admin_id, "label":"metadata", "withhold_sensitive":true
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{restricted}");
    let restricted = restricted["token"].as_str().ok_or("missing token")?;
    let denied: Value = direct(HUB_ROUTE, restricted).send().await?.json().await?;
    let denied_get = fixture
        .call_json(
            restricted,
            "efferian_execution_get",
            json!({"execution_id":id}),
        )
        .await?;
    for response in [denied, denied_get] {
        assert_eq!(
            response["result"]["structuredContent"]["result_access"], "denied",
            "{response}"
        );
        assert_eq!(response["result"]["isError"], false);
        assert!(!response.to_string().contains(PNG));
    }
    let stored_id = id.as_str().ok_or("missing execution id")?.to_owned();
    fixture.hub.write(move |conn| {
        conn.execute("UPDATE executions SET sealed_result_blob = NULL, result_bytes = 0, result_expired = 1 WHERE execution_id = ?1", [stored_id])?;
        Ok(())
    }).await?;
    let expired: Value = direct(HUB_ROUTE, token).send().await?.json().await?;
    assert_eq!(
        expired["result"]["structuredContent"]["result_access"], "expired",
        "{expired}"
    );
    assert_eq!(expired["result"]["isError"], false);
    assert!(!expired.to_string().contains(PNG));
    assert_eq!(fixture.peer.requests("tools/call").len(), 1);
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
    tokio::time::timeout(Duration::from_secs(2), async {
        while fixture.hub.state.upstream.pool_connections_count() != 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    let (status, _) = fixture
        .hub
        .request_admin(Method::POST, "/v1/profiles/demo/enable", None)
        .await?;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let fresh = fixture.call_json(token, "remote", json!({})).await?;
    assert_eq!(fresh["result"]["content"][1]["data"], PNG, "{fresh}");
    assert_eq!(fixture.peer.requests("server/discover").len(), 3);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn terminal_frame_survives_trailing_bytes_and_get_reports_upstream_error() -> TestResult {
    let fixture = Fixture::start(true, "none").await?;
    let token = &fixture.hub.admin_token;
    let terminal = fixture
        .call_json(token, "remote", json!({"case":"terminal-before-malformed"}))
        .await?;
    assert_eq!(terminal["result"]["content"][1]["data"], PNG, "{terminal}");
    let failed = fixture
        .call_json(token, "remote", json!({"case":"app-error"}))
        .await?;
    assert_eq!(failed["result"]["isError"], true, "{failed}");
    let id = &failed["result"]["_meta"]["efferian/execution_id"];
    let result = fixture
        .call_json(token, "efferian_execution_get", json!({"execution_id":id}))
        .await?;
    assert_eq!(result["result"]["isError"], false, "{result}");
    let metadata: Value = serde_json::from_str(
        result["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing result header")?,
    )?;
    assert_eq!(metadata["upstream_is_error"], true);
    assert_eq!(
        result["result"]["structuredContent"]["upstream_is_error"],
        true
    );
    assert_eq!(result["result"]["content"][1]["data"], PNG);
    let bad_meta: Value = fixture
        .rpc(
            HUB_ROUTE,
            token,
            "tools/call",
            json!({
                "name":"remote","_meta":{"efferian/target":"node name"}
            }),
            LEGACY,
        )
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(bad_meta["error"]["code"], -32602, "{bad_meta}");
    let bad_control = fixture
        .call_json(
            token,
            "efferian_invoke",
            json!({"handle":"remote","target":"node name"}),
        )
        .await?;
    assert_eq!(bad_control["error"]["code"], -32602, "{bad_control}");
    assert_eq!(fixture.peer.requests("tools/call").len(), 2);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn colliding_event_ids_fail_both_requests_without_cross_resume() -> TestResult {
    let fixture = Fixture::start(true, "none").await?;
    let token = &fixture.hub.admin_token;
    let call = json!({"case":"pending-stream"});
    let (a, b) = tokio::time::timeout(Duration::from_secs(4), async {
        tokio::try_join!(
            fixture.call_json(token, "remote", call.clone()),
            fixture.call_json(token, "remote", call),
        )
    })
    .await??;
    for response in [a, b] {
        assert_eq!(
            response["result"]["structuredContent"]["error_code"], "upstream_invalid_response",
            "{response}"
        );
    }
    assert!(fixture.peer.requests("GET").is_empty());
    let follow_up = fixture
        .call_json(token, "remote", json!({"case":"resume"}))
        .await?;
    assert_eq!(
        follow_up["result"]["content"][1]["data"], PNG,
        "{follow_up}"
    );
    assert_eq!(fixture.peer.requests("GET").len(), 1);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn resumed_auth_and_expiry_retire_without_replay_and_bootstrap_rejects_bad_errors()
-> TestResult {
    let fixture = Fixture::start(true, "none").await?;
    let token = &fixture.hub.admin_token;
    for (index, status) in [401, 403, 404].into_iter().enumerate() {
        fixture.peer.resume_status.store(status, Ordering::Release);
        let failure = fixture
            .call_json(token, "remote", json!({"case":"resume"}))
            .await?;
        assert_eq!(
            failure["result"]["structuredContent"]["state"], "unknown",
            "{failure}"
        );
        assert_eq!(
            failure["result"]["structuredContent"]["effect_may_have_occurred"],
            true
        );
        assert_eq!(fixture.peer.requests("tools/call").len(), index + 1);
        assert_eq!(fixture.peer.requests("GET").len(), index + 1);
    }
    assert_eq!(fixture.peer.requests("server/discover").len(), 4);
    for (index, status) in [503, 400].into_iter().enumerate() {
        fixture
            .peer
            .bootstrap_status
            .store(status, Ordering::Release);
        let failed = fixture.call_json(token, "remote", json!({})).await?;
        assert_eq!(
            failed["result"]["structuredContent"]["state"], "failed",
            "{failed}"
        );
        assert_eq!(
            failed["result"]["structuredContent"]["effect_may_have_occurred"],
            false
        );
        assert_eq!(fixture.peer.requests("server/discover").len(), index + 5);
    }
    assert_eq!(fixture.peer.requests("tools/call").len(), 3);
    assert!(fixture.peer.requests("initialize").is_empty());
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn bootstrap_notification_can_only_precede_a_response_on_an_open_stream() -> TestResult {
    for streamed in [false, true] {
        let fixture = Fixture::start(true, "none").await?;
        fixture
            .peer
            .bootstrap_notification
            .store(true, Ordering::Release);
        fixture
            .peer
            .bootstrap_sse
            .store(streamed, Ordering::Release);
        let reply = tokio::time::timeout(
            Duration::from_secs(5),
            fixture.call_json(&fixture.hub.admin_token, "remote", json!({})),
        )
        .await??;
        assert_eq!(fixture.peer.requests("initialize").len(), 0);
        if streamed {
            assert_eq!(reply["result"]["content"][1]["data"], PNG, "{reply}");
            assert_eq!(fixture.peer.requests("tools/call").len(), 1);
        } else {
            assert_eq!(
                reply["result"]["structuredContent"]["state"], "failed",
                "{reply}"
            );
            assert!(fixture.peer.requests("tools/call").is_empty());
        }
        fixture.close().await;
    }
    Ok(())
}

#[tokio::test]
async fn bootstrap_errors_and_notification_acknowledgements_respect_the_request_kind() -> TestResult
{
    for (sse, reject_ack) in [(false, false), (true, false), (false, true)] {
        let fixture = Fixture::start(true, "none").await?;
        fixture.peer.bootstrap_status.store(200, Ordering::Release);
        fixture.peer.bootstrap_sse.store(sse, Ordering::Release);
        fixture
            .peer
            .fail_initialized
            .store(reject_ack, Ordering::Release);
        let result = fixture
            .call_json(&fixture.hub.admin_token, "remote", json!({}))
            .await?;
        assert_eq!(fixture.peer.requests("server/discover").len(), 2);
        assert_eq!(fixture.peer.requests("initialize").len(), 1);
        assert_eq!(fixture.peer.requests("notifications/initialized").len(), 1);
        if reject_ack {
            assert_eq!(
                result["result"]["structuredContent"]["state"], "failed",
                "{result}"
            );
            assert!(fixture.peer.requests("tools/call").is_empty());
        } else {
            assert_eq!(result["result"]["content"][1]["data"], PNG, "{result}");
            assert_eq!(fixture.peer.requests("tools/call").len(), 1);
        }
        fixture.close().await;
    }
    Ok(())
}

#[tokio::test]
async fn oversized_catalog_tools_make_progress_and_cursors_remain_edition_bound() -> TestResult {
    let fixture = Fixture::start(true, "none").await?;
    let token = &fixture.hub.admin_token;
    fixture.peer.large_schema.store(true, Ordering::Release);
    let (status, discover) = fixture
        .hub
        .request_admin(
            Method::POST,
            "/v1/upstreams/fixture/discover",
            Some(json!({})),
        )
        .await?;
    assert_eq!(status, StatusCode::OK, "{}", discover["code"]);
    let (status, tool) = fixture
        .hub
        .request_admin(
            Method::PUT,
            "/v1/tools/example",
            Some(json!({
                "spec": {"kind":"upstream_ref", "upstream_id":fixture.upstream_id,
                    "upstream_tool_name":"echo", "account_mode":"none", "runtime_ms":60000}
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::OK, "{}", tool["code"]);
    let (status, draft) = fixture
        .hub
        .request_admin(
            Method::PUT,
            "/v1/profiles/demo",
            Some(json!({
                "discovery_mode":"full","bindings":[
                    {"public_name":"z", "tool_id":fixture.tool_id, "tool_version":2},
                    {"public_name":"a", "tool_id":fixture.tool_id, "tool_version":2,
                        "description_override":format!("{}needle", "€".repeat(1024))}
                ]
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::OK, "{}", draft["code"]);
    let (status, published) = fixture
        .hub
        .request_admin(Method::POST, "/v1/profiles/demo/publish", None)
        .await?;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(published["edition"]["version"], 2);
    let search = fixture
        .call_json(token, "efferian_search", json!({"query":"needle"}))
        .await?;
    let item = &search["result"]["structuredContent"]["items"][0];
    assert_eq!(item["handle"], "a");
    let preview = item["description"]
        .as_str()
        .ok_or("missing description preview")?;
    assert!(preview.len() <= 512 && preview.ends_with('…'));
    let inspect = fixture
        .call_json(token, "efferian_inspect", json!({"handle":"a"}))
        .await?;
    assert!(
        inspect["result"]["structuredContent"]["description"]
            .as_str()
            .is_some_and(|text| text.ends_with("needle"))
    );
    let first: Value = fixture
        .rpc(HUB_ROUTE, token, "tools/list", json!({}), LEGACY)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(first["result"]["tools"].as_array().map(Vec::len), Some(5));
    let cursor = first["result"]["nextCursor"]
        .as_str()
        .ok_or("missing continuation")?;
    let second: Value = fixture
        .rpc(
            HUB_ROUTE,
            token,
            "tools/list",
            json!({"cursor":cursor}),
            LEGACY,
        )
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(second["result"]["tools"].as_array().map(Vec::len), Some(1));
    assert_eq!(second["result"]["tools"][0]["name"], "a");
    let after_a = second["result"]["nextCursor"]
        .as_str()
        .ok_or("missing final cursor")?;
    let third: Value = fixture
        .rpc(
            HUB_ROUTE,
            token,
            "tools/list",
            json!({"cursor":after_a}),
            LEGACY,
        )
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(third["result"]["tools"].as_array().map(Vec::len), Some(1));
    assert_eq!(third["result"]["tools"][0]["name"], "z");
    assert!(third["result"].get("nextCursor").is_none());

    fixture.publish("demo", "full", "replacement", true).await?;
    let stale: Value = fixture
        .rpc(
            HUB_ROUTE,
            token,
            "tools/list",
            json!({"cursor":cursor}),
            LEGACY,
        )
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(stale["error"]["code"], -32602, "{stale}");
    let pinned: Value = fixture
        .rpc(
            "/mcp/demo/v/2",
            token,
            "tools/list",
            json!({"cursor":cursor}),
            LEGACY,
        )
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(pinned["result"]["tools"][0]["name"], "a");
    fixture.close().await;
    Ok(())
}

async fn wait_for_execution_waiters(fixture: &Fixture, count: usize) -> TestResult {
    tokio::time::timeout(Duration::from_secs(2), async {
        while fixture.hub.state.execution.active_waiter_permits() != count {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    Ok(())
}

#[tokio::test]
async fn inbound_disconnect_releases_waiter_and_profile_disable_revokes_an_active_poll()
-> TestResult {
    use tokio::io::AsyncWriteExt;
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
    fixture.peer.seen("tools/call", 1).await?;

    let authority = fixture
        .hub_listener
        .base
        .strip_prefix("http://")
        .ok_or("fixture must use HTTP")?;
    let mut socket = tokio::net::TcpStream::connect(authority).await?;
    let body = json!({
        "jsonrpc":"2.0", "id":9, "method":"tools/call",
        "params":{"name":"efferian_execution_get","arguments":{"execution_id":id}}
    })
    .to_string();
    let headers = format!(
        "POST {HUB_ROUTE} HTTP/1.1\r\nHost: {authority}\r\nAuthorization: Bearer {token}\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    socket.write_all(headers.as_bytes()).await?;
    socket.write_all(body.as_bytes()).await?;
    wait_for_execution_waiters(&fixture, 1).await?;
    drop(socket);
    wait_for_execution_waiters(&fixture, 0).await?;
    assert!(fixture.peer.requests("notifications/cancelled").is_empty());

    let poll = tokio::spawn(
        fixture
            .call(token, "efferian_execution_get", json!({"execution_id":id}))
            .send(),
    );
    wait_for_execution_waiters(&fixture, 1).await?;
    let (status, _) = fixture
        .hub
        .request_admin(Method::POST, "/v1/profiles/demo/disable", None)
        .await?;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let response = tokio::time::timeout(Duration::from_secs(2), poll).await???;
    assert_eq!(response.status(), StatusCode::OK);
    let error: Value = response.json().await?;
    assert_eq!(error["error"]["code"], -32001, "{error}");
    assert!(error.get("result").is_none());
    let rest_path = format!(
        "/v1/executions/{}",
        id.as_str().ok_or("missing execution ID")?
    );
    let (_, active) = fixture
        .hub
        .request_admin(Method::GET, &rest_path, None)
        .await?;
    assert_eq!(active["state"], "running", "{active}");
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn a_single_physical_slot_waits_for_delete_and_reaps_idle_generations() -> TestResult {
    let fixture = Fixture::start_with_capacity(false, "none", Some(1)).await?;
    let token = &fixture.hub.admin_token;
    let first = fixture.call_json(token, "remote", json!({})).await?;
    assert_eq!(first["result"]["content"][1]["data"], PNG, "{first}");
    assert_eq!(fixture.hub.state.upstream.pool_connections_count(), 1);
    fixture.peer.pause_delete.store(true, Ordering::Release);
    let (status, update) = fixture.hub.request_admin(Method::PUT, "/v1/upstreams/fixture", Some(json!({
        "url":format!("{}/mcp", fixture.peer_listener.base), "headers":{"x-fixture-revision":"two"}
    }))).await?;
    assert_eq!(status, StatusCode::OK, "{update}");
    fixture.peer.seen("DELETE", 2).await?;
    let second = tokio::spawn(fixture.call(token, "remote", json!({})).send());
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(fixture.hub.state.upstream.pool_connections_count(), 1);
    assert_eq!(fixture.peer.requests("initialize").len(), 2);
    fixture.peer.delete_resumed.cancel();
    let second: Value = second.await??.json().await?;
    assert_eq!(second["result"]["content"][1]["data"], PNG, "{second}");
    assert_eq!(fixture.peer.requests("initialize").len(), 3);

    fixture.hub.clock.set_monotonic(Duration::from_secs(601));
    let after_ttl = fixture.call_json(token, "remote", json!({})).await?;
    assert_eq!(
        after_ttl["result"]["content"][1]["data"], PNG,
        "{after_ttl}"
    );
    assert_eq!(fixture.peer.requests("initialize").len(), 4);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn cancelling_the_first_consumer_preserves_single_flight_for_a_second_consumer() -> TestResult
{
    let fixture = Fixture::start_with_capacity(true, "none", Some(1)).await?;
    fixture.peer.pause_bootstrap.store(true, Ordering::Release);
    let token = &fixture.hub.admin_token;
    let start = json!({"handle":"remote","wait_ms":0});
    let first = fixture
        .call_json(token, "efferian_invoke", start.clone())
        .await?;
    fixture.peer.seen("server/discover", 2).await?;
    let second = fixture.call_json(token, "efferian_invoke", start).await?;
    let first_id = &first["result"]["structuredContent"]["execution_id"];
    let second_id = &second["result"]["structuredContent"]["execution_id"];
    // Independently observe the second execution admitted while the sole
    // physical session is still bootstrapping.
    assert_eq!(
        second["result"]["structuredContent"]["state"], "running",
        "{second}"
    );
    let cancelled = fixture
        .call_json(
            token,
            "efferian_execution_cancel",
            json!({"execution_id":first_id}),
        )
        .await?;
    assert_eq!(
        cancelled["result"]["structuredContent"]["state"], "cancelled",
        "{cancelled}"
    );
    fixture.peer.bootstrap_resumed.cancel();
    let finished = fixture
        .call_json(
            token,
            "efferian_execution_get",
            json!({"execution_id":second_id}),
        )
        .await?;
    assert_eq!(
        finished["result"]["structuredContent"]["state"], "succeeded",
        "{finished}"
    );
    assert_eq!(fixture.peer.requests("server/discover").len(), 2);
    assert_eq!(fixture.peer.requests("tools/call").len(), 1);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn unrelated_revocation_rechecks_authority_without_discarding_bootstrap() -> TestResult {
    let fixture = Fixture::start(true, "none").await?;
    let token = &fixture.hub.admin_token;
    let (status, unrelated) = fixture
        .hub
        .request_admin(
            Method::PUT,
            "/v1/principals/unrelated",
            Some(json!({"kind":"member"})),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED);
    let id = unrelated["principal"]["principal_id"]
        .as_str()
        .ok_or("missing principal ID")?;
    fixture.peer.pause_bootstrap.store(true, Ordering::Release);
    let tool = tokio::spawn(fixture.call(token, "remote", json!({})).send());
    fixture.peer.seen("server/discover", 2).await?;
    let (status, _) = fixture
        .hub
        .request_admin(Method::POST, &format!("/v1/principals/{id}/disable"), None)
        .await?;
    assert_eq!(status, StatusCode::NO_CONTENT);
    fixture.peer.bootstrap_resumed.cancel();
    let response: Value = tool.await??.json().await?;
    assert_eq!(response["result"]["content"][1]["data"], PNG, "{response}");
    assert_eq!(fixture.peer.requests("server/discover").len(), 2);
    assert_eq!(fixture.peer.requests("tools/call").len(), 1);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn bare_cr_terminal_returns_while_the_upstream_body_remains_open() -> TestResult {
    let fixture = Fixture::start(true, "none").await?;
    let call = fixture.call_json(
        &fixture.hub.admin_token,
        "remote",
        json!({"case":"terminal-cr-open"}),
    );
    let result = tokio::time::timeout(Duration::from_secs(2), call).await??;
    assert_eq!(result["result"]["content"][1]["data"], PNG, "{result}");
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn an_event_id_collision_interrupts_a_pending_sse_retry() -> TestResult {
    let fixture = Fixture::start(true, "none").await?;
    let token = &fixture.hub.admin_token;
    let first = tokio::spawn(
        fixture
            .call(token, "remote", json!({"case":"resuming-stream"}))
            .send(),
    );
    fixture.peer.seen("tools/call", 1).await?;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let second = fixture.call_json(token, "remote", json!({"case":"pending-stream"}));
    let (first, second) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::try_join!(
            async {
                Ok::<Value, Box<dyn std::error::Error + Send + Sync>>(first.await??.json().await?)
            },
            second
        )
    })
    .await??;
    for result in [first, second] {
        assert_eq!(
            result["result"]["structuredContent"]["error_code"], "upstream_invalid_response",
            "{result}"
        );
    }
    assert!(fixture.peer.requests("GET").is_empty());
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn terminal_poll_classifies_route_revocation_before_or_after_publication() -> TestResult {
    use crate::storage::{PriorityKind, RevocationReason, RevocationSignal, WriteTxError};

    let fixture = Fixture::start(true, "none").await?;
    let token = &fixture.hub.admin_token;
    let terminal = fixture.call_json(token, "remote", json!({})).await?;
    let id = terminal["result"]["_meta"]["efferian/execution_id"].clone();
    assert!(id.is_string(), "{terminal}");
    let unknown = fixture
        .call_json(
            token,
            "efferian_execution_get",
            json!({
                "execution_id": efferian_protocol::ExecutionId::new()
            }),
        )
        .await?;
    assert_eq!(
        unknown["result"]["structuredContent"]["code"], "not_found",
        "{unknown}"
    );

    for publish_signal in [true, false] {
        let storage = fixture.hub.state.storage.clone();
        let (entered, before_commit) = tokio::sync::oneshot::channel();
        let (release, blocked) = tokio::sync::oneshot::channel();
        let disable = tokio::spawn(async move {
            storage
                .execute_priority(PriorityKind::DisableProfile, move |tx| {
                    let profile = tx.conn().query_row(
                        "SELECT profile_id FROM profiles WHERE slug = 'demo'",
                        [],
                        |row| crate::storage::id(row, 0),
                    )?;
                    tx.conn().execute(
                        "UPDATE profiles SET disabled_at_ms = ?1 WHERE slug = 'demo'",
                        [tx.now_ms()],
                    )?;
                    // Omitting the signal in the second pass lets the snapshot
                    // deterministically observe COMMIT before revocation delivery.
                    if publish_signal {
                        tx.stage_revocation(RevocationSignal {
                            reason: RevocationReason::ProfileDisabled(profile),
                            affected_principals: Vec::new(),
                            affected_nodes: Vec::new(),
                        });
                    }
                    let _ = entered.send(());
                    let _ = blocked.blocking_recv();
                    Ok::<_, WriteTxError<Infallible>>(())
                })
                .await
        });
        tokio::time::timeout(Duration::from_secs(2), before_commit).await??;
        let snapshot = fixture.hub.state.execution.before_mcp_snapshot.arm();
        let poll = tokio::spawn(
            fixture
                .call(token, "efferian_execution_get", json!({"execution_id":id}))
                .send(),
        );
        tokio::time::timeout(Duration::from_secs(2), snapshot.wait()).await?;
        release
            .send(())
            .map_err(|_| "writer exited before the barrier")?;
        disable.await??;
        tokio::time::timeout(Duration::from_secs(2), snapshot.wait()).await?;
        let response = tokio::time::timeout(Duration::from_secs(2), poll).await???;
        assert_eq!(response.status(), StatusCode::OK);
        let error: Value = response.json().await?;
        assert_eq!(
            error["error"]["code"], -32001,
            "published={publish_signal}: {error}"
        );
        assert!(error.get("result").is_none());

        let (status, _) = fixture
            .hub
            .request_admin(Method::POST, "/v1/profiles/demo/enable", None)
            .await?;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }
    fixture.close().await;
    Ok(())
}
