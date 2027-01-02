use std::num::NonZeroU64;

use efferian_client::{AccountPutRequest, ExecutionQuery, ToolTestRequest};
use efferian_protocol::{AccountId, MAX_API_BODY_BYTES, RequestId};

use super::{
    history::{exchange, preflight, respond, setup},
    *,
};

fn sample_test(pins: Pins) -> ToolTestRequest {
    ToolTestRequest {
        hub_id: pins.hub,
        history_id: pins.history,
        caller_principal_id: PrincipalId::new_user(),
        request_id: RequestId::new(),
        tool_id: ToolId::new(),
        tool_version: NonZeroU64::MIN,
        definition_digest: "a".repeat(64),
        node_id: NodeId::new(),
        account: None,
        arguments: serde_json::Map::new(),
        wait_ms: None,
    }
}

fn sample_result(body: &ToolTestRequest, id: ExecutionId) -> Value {
    json!({
        "hub_id": body.hub_id, "history_id": body.history_id, "origin_history_id": body.history_id,
        "execution_id": id, "request_id": body.request_id, "caller_principal_id": body.caller_principal_id,
        "invoke_kind": "tool_test", "public_name": "stock", "tool_id": body.tool_id,
        "tool_version": 1, "definition_digest": body.definition_digest, "node_id": body.node_id,
        "runtime_ms": 1000, "max_output_bytes": 4096,
        "output_budget": {"stdout_bytes": 3072, "stderr_bytes": 1024},
        "revision": 3, "state": "succeeded", "effect_may_have_occurred": true,
        "summary": {
            "exit_code": 0, "effect_may_have_occurred": true, "duration_ms": 5,
            "truncated": false, "stdout_truncated": false, "stderr_truncated": false
        },
        "access": "available", "preview_truncated": false,
        "payload": {"kind": "json_value_and_stderr", "value": null, "stderr": "private-output"}
    })
}

#[tokio::test]
async fn shared_account_rejects_misdirected_or_secret_bearing_responses() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let mut account = json!({
        "slug":"reports", "account_id":AccountId::new(), "secret_version":2,
        "target":{"kind":"managed"},
        "kind":"secret_kv", "available":true
    });
    let body: AccountPutRequest = serde_json::from_value(json!({
        "expected":{"kind":"existing", "account_id":AccountId::new(), "secret_version":1},
        "target":{"kind":"managed"},
        "secret":{"kind":"secret_kv", "entries":{"token":"confidential-token"}}
    }))?;
    assert!(!format!("{body:?}").contains("confidential-token"));
    let serve = async {
        preflight(&listener, &pins.info()).await?;
        respond(
            &listener,
            "200 OK",
            "PUT /v1/accounts/reports?visibility=shared ",
            json!({"outcome":"updated", "account":account}),
        )
        .await
    };
    assert!(matches!(
        exchange(serve, client.put_shared_account("reports", &body)).await?,
        Err(ClientError::ResponseMismatch(_))
    ));
    account["secret"] = json!("confidential-token");
    let serve = respond(
        &listener,
        "200 OK",
        "GET /v1/accounts/reports?visibility=shared ",
        account,
    );
    let error = exchange(serve, client.get_shared_account("reports"))
        .await?
        .err()
        .ok_or("accepted an account containing secret material")?;
    assert!(matches!(error, ClientError::InvalidJson { .. }));
    assert!(!format!("{error} {error:?}").contains("confidential-token"));
    Ok(())
}

#[tokio::test]
async fn execution_detail_rejects_lossy_json_numbers_without_leaking_values() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let body = sample_test(pins);
    let id = ExecutionId::new();
    let template = serde_json::to_string(&sample_result(&body, id))?;
    exchange(preflight(&listener, &pins.info()), client.verify_identity()).await??;
    for lossy in [
        "9007199254740993.0",
        "1e-500",
        "18446744073709551617",
        "-9223372036854775809",
    ] {
        let raw = template.replacen("\"value\":null", &format!("\"value\":{lossy}"), 1);
        let serve = async {
            let (mut socket, _) = listener.accept().await?;
            let request = read_request(&mut socket).await?;
            assert!(request.starts_with(&format!(
                "GET /v1/executions/{id}?wait_ms=0&sensitive=true "
            )));
            reply(
                &mut socket,
                "200 OK",
                "Content-Type: application/json\r\n",
                raw.as_bytes(),
            )
            .await?;
            Ok(())
        };
        let error = exchange(
            serve,
            client.get_execution(
                id,
                &ExecutionQuery {
                    sensitive: true,
                    wait_ms: 0,
                },
            ),
        )
        .await?
        .err()
        .ok_or("accepted lossy JSON number in execution payload")?;
        assert!(matches!(error, ClientError::InvalidJson { .. }), "{error}");
        assert!(!format!("{error} {error:?}").contains(lossy));
    }
    Ok(())
}

#[tokio::test]
async fn invalid_test_parameters_fail_before_contacting_the_hub() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let mut body = sample_test(pins);
    for slug in ["A", "two/parts", "..", "name?test"] {
        assert!(matches!(
            client.test_tool(slug, &body).await,
            Err(ClientError::InvalidPathSegment)
        ));
    }
    body.history_id = HistoryId::new();
    assert!(matches!(
        client.test_tool("stock", &body).await,
        Err(ClientError::HistoryChanged)
    ));
    body.history_id = pins.history;
    body.wait_ms = Some(25_001);
    assert!(matches!(
        client.test_tool("stock", &body).await,
        Err(ClientError::InvalidRequest(_))
    ));
    body.wait_ms = None;
    body.arguments
        .insert("text".into(), json!(" ".repeat(MAX_API_BODY_BYTES)));
    assert!(matches!(
        client.test_tool("stock", &body).await,
        Err(ClientError::InvalidRequest(_))
    ));
    assert!(
        matches!(listener.into_std()?.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
    );
    Ok(())
}

#[tokio::test]
async fn explicit_identity_check_shares_only_a_successful_preflight() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let stale = Pins {
        history: HistoryId::new(),
        ..pins
    };
    let wrong = exchange(
        preflight(&listener, &stale.info()),
        client.verify_identity(),
    )
    .await?;
    assert!(matches!(wrong, Err(ClientError::HistoryChanged)));
    exchange(preflight(&listener, &pins.info()), client.verify_identity()).await??;
    let body = sample_test(pins);
    let serve = respond(
        &listener,
        "200 OK",
        "POST /v1/tools/stock/test ",
        sample_result(&body, ExecutionId::new()),
    );
    let shared = client.clone();
    exchange(serve, async {
        shared.verify_identity().await?;
        shared.test_tool("stock", &body).await
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn lost_test_response_never_repeats_a_post() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let body = sample_test(pins);
    let serve = async {
        preflight(&listener, &pins.info()).await?;
        let (mut stream, _) = listener.accept().await?;
        let request = read_request(&mut stream).await?;
        assert!(request.starts_with("POST /v1/tools/stock/test "));
        pins.assert_pinned(&request)?;
        assert!(request.contains(&body.request_id.to_string()));
        Ok(())
    };
    assert!(
        exchange(serve, client.test_tool("stock", &body))
            .await?
            .is_err_and(|e| e.is_transport())
    );
    assert!(
        matches!(listener.into_std()?.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
    );
    Ok(())
}

#[tokio::test]
async fn execution_responses_are_bound_to_the_request_and_disclosure_choice() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let id = ExecutionId::new();
    let body = sample_test(pins);
    let detail = sample_result(&body, id);
    let serve = async {
        preflight(&listener, &pins.info()).await?;
        respond(
            &listener,
            "200 OK",
            &format!("GET /v1/executions/{id}?wait_ms=0&sensitive=false "),
            detail.clone(),
        )
        .await
    };
    assert!(matches!(
        exchange(serve, client.get_execution(id, &ExecutionQuery::default())).await?,
        Err(ClientError::ResponseMismatch(_))
    ));
    let mut metadata = detail.clone();
    metadata["access"] = json!("withheld");
    metadata
        .as_object_mut()
        .ok_or("missing metadata")?
        .remove("payload");
    let serve = respond(&listener, "200 OK", "GET /v1/executions/", metadata.clone());
    let protected = exchange(serve, client.get_execution(id, &ExecutionQuery::default())).await??;
    assert!(protected.payload.is_none());
    assert_eq!(protected.state, ExecutionState::Succeeded);

    let mut bad_digest = metadata;
    bad_digest["definition_digest"] = json!("not-a-sha256");
    let serve = respond(&listener, "200 OK", "GET /v1/executions/", bad_digest);
    assert!(matches!(
        exchange(serve, client.get_execution(id, &ExecutionQuery::default())).await?,
        Err(ClientError::ResponseMismatch("execution metadata"))
    ));
    let query = ExecutionQuery {
        sensitive: true,
        ..Default::default()
    };
    let get = || respond(&listener, "200 OK", "GET /v1/executions/", detail.clone());
    assert!(matches!(
        exchange(get(), client.get_execution(ExecutionId::new(), &query)).await?,
        Err(ClientError::ResponseMismatch(_))
    ));
    let complete = exchange(get(), client.get_execution(id, &query)).await??;
    assert!(!format!("{complete:?}").contains("private-output"));
    assert_eq!(
        serde_json::to_value(complete.payload)?.get("value"),
        Some(&Value::Null)
    );
    let mut incomplete = detail.clone();
    incomplete["payload"]
        .as_object_mut()
        .ok_or("missing payload")?
        .remove("value");
    let serve = respond(&listener, "200 OK", "GET /v1/executions/", incomplete);
    assert!(matches!(
        exchange(serve, client.get_execution(id, &query)).await?,
        Err(ClientError::ResponseMismatch(_))
    ));

    for (field, wrong) in [
        ("node_id", json!(NodeId::new())),
        ("tool_version", json!(2)),
        ("request_id", json!(RequestId::new())),
        ("caller_principal_id", json!(PrincipalId::new_user())),
        ("definition_digest", json!("b".repeat(64))),
        ("public_name", json!("other-tool")),
        ("state", json!("failed")),
    ] {
        let mut unrelated = detail.clone();
        unrelated[field] = wrong;
        let serve = respond(&listener, "200 OK", "POST /v1/tools/stock/test ", unrelated);
        let error = exchange(serve, client.test_tool("stock", &body))
            .await?
            .err()
            .ok_or("accepted an unrelated test response")?;
        assert!(matches!(error, ClientError::ResponseMismatch(_)), "{field}");
        assert!(!format!("{error} {error:?}").contains("private-output"));
    }

    // Cross-field disclosure, loss_reason, effect_may_have_occurred, and
    // payload/summary kind contradictions must all fail with ResponseMismatch.
    let mut sensitive_withheld = detail.clone();
    sensitive_withheld["access"] = json!("withheld");
    sensitive_withheld
        .as_object_mut()
        .ok_or("missing object")?
        .remove("payload");

    let mut lost_without_reason = detail.clone();
    lost_without_reason["access"] = json!("lost");
    lost_without_reason
        .as_object_mut()
        .ok_or("missing object")?
        .remove("payload");

    let mut reason_without_lost = detail.clone();
    reason_without_lost["summary"]["loss_reason"] = json!("storage_pressure");
    reason_without_lost["summary"]["truncated"] = json!(true);

    let mut no_effect_expired = detail.clone();
    no_effect_expired["state"] = json!("failed");
    no_effect_expired["effect_may_have_occurred"] = json!(false);
    no_effect_expired["error_code"] = json!("node_http_connect_failed");
    no_effect_expired["summary"]["effect_may_have_occurred"] = json!(false);
    no_effect_expired["summary"]["error_code"] = json!("node_http_connect_failed");
    no_effect_expired["summary"]
        .as_object_mut()
        .ok_or("missing summary")?
        .remove("exit_code");
    no_effect_expired["access"] = json!("expired");
    no_effect_expired
        .as_object_mut()
        .ok_or("missing object")?
        .remove("payload");

    let mut http_missing_status = detail.clone();
    http_missing_status["summary"]
        .as_object_mut()
        .ok_or("missing summary")?
        .remove("exit_code");
    http_missing_status["payload"] = json!({"kind": "http", "body": "ok"});

    let mut http_with_exit_code = detail.clone();
    http_with_exit_code["summary"]["http_status"] = json!(200);
    http_with_exit_code["payload"] = json!({"kind": "http", "body": "ok"});

    let mut text_with_http_status = detail.clone();
    text_with_http_status["summary"]
        .as_object_mut()
        .ok_or("missing summary")?
        .remove("exit_code");
    text_with_http_status["summary"]["http_status"] = json!(200);
    text_with_http_status["payload"] =
        json!({"kind": "text_streams", "stdout": "ok", "stderr": ""});

    let mut json_with_http_status = detail.clone();
    json_with_http_status["summary"]
        .as_object_mut()
        .ok_or("missing summary")?
        .remove("exit_code");
    json_with_http_status["summary"]["http_status"] = json!(200);

    let mut succeeded_without_confirmation = detail.clone();
    succeeded_without_confirmation["summary"]
        .as_object_mut()
        .ok_or("missing summary")?
        .remove("exit_code");

    let mut succeeded_none_without_confirmation = succeeded_without_confirmation.clone();
    succeeded_none_without_confirmation["access"] = json!("none");
    succeeded_none_without_confirmation
        .as_object_mut()
        .ok_or("missing object")?
        .remove("payload");

    let mut partial_account = detail.clone();
    partial_account["account_id"] = json!(efferian_protocol::AccountId::new());

    let mut bad_runtime = detail.clone();
    bad_runtime["runtime_ms"] = json!(0);

    let mut bad_budget = detail.clone();
    bad_budget["output_budget"]["stdout_bytes"] = json!(1);

    for (label, bad) in [
        ("sensitive_withheld", sensitive_withheld),
        ("lost_without_reason", lost_without_reason),
        ("reason_without_lost", reason_without_lost),
        ("no_effect_expired", no_effect_expired),
        ("http_missing_status", http_missing_status),
        ("http_with_exit_code", http_with_exit_code),
        ("text_with_http_status", text_with_http_status),
        ("json_with_http_status", json_with_http_status),
        (
            "succeeded_without_confirmation",
            succeeded_without_confirmation,
        ),
        (
            "succeeded_none_without_confirmation",
            succeeded_none_without_confirmation,
        ),
        ("partial_account", partial_account),
        ("bad_runtime", bad_runtime),
        ("bad_budget", bad_budget),
    ] {
        let serve = respond(&listener, "200 OK", "GET /v1/executions/", bad);
        assert!(
            matches!(
                exchange(serve, client.get_execution(id, &query)).await?,
                Err(ClientError::ResponseMismatch(_))
            ),
            "expected ResponseMismatch for {label}"
        );
    }

    // Valid expired and storage-pressure-lost responses still succeed on sensitive reads.
    let mut valid_expired = detail.clone();
    valid_expired["access"] = json!("expired");
    valid_expired
        .as_object_mut()
        .ok_or("missing object")?
        .remove("payload");
    let serve = respond(&listener, "200 OK", "GET /v1/executions/", valid_expired);
    let expired = exchange(serve, client.get_execution(id, &query)).await??;
    assert_eq!(expired.access, efferian_protocol::ResultAccess::Expired);
    assert!(expired.payload.is_none());

    let mut valid_lost = detail.clone();
    valid_lost["access"] = json!("lost");
    valid_lost["summary"]["loss_reason"] = json!("storage_pressure");
    valid_lost["summary"]["truncated"] = json!(true);
    valid_lost
        .as_object_mut()
        .ok_or("missing object")?
        .remove("payload");
    let serve = respond(&listener, "200 OK", "GET /v1/executions/", valid_lost);
    let lost = exchange(serve, client.get_execution(id, &query)).await??;
    assert_eq!(lost.access, efferian_protocol::ResultAccess::Lost);
    assert!(lost.payload.is_none());
    Ok(())
}

#[tokio::test]
async fn maximum_escaped_http_output_fits_the_response_budget() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let id = ExecutionId::new();
    let query = ExecutionQuery {
        sensitive: true,
        ..Default::default()
    };
    // A one-MiB body of NULs expands to six MiB of escaped JSON on the wire.
    let mut large = sample_result(&sample_test(pins), id);
    let limit = efferian_protocol::MAX_OUTPUT_BYTES;
    large["max_output_bytes"] = json!(limit);
    large["output_budget"] = json!({"stdout_bytes":limit,"stderr_bytes":0});
    large["summary"]
        .as_object_mut()
        .ok_or("missing summary")?
        .remove("exit_code");
    large["summary"]["http_status"] = json!(200);
    large["payload"] = json!({"kind":"http", "body":"\0".repeat(limit as usize)});
    let serve = async {
        preflight(&listener, &pins.info()).await?;
        respond(&listener, "200 OK", "GET /v1/executions/", large).await
    };
    let result = exchange(serve, client.get_execution(id, &query)).await??;
    assert!(matches!(
        &result.payload,
        Some(efferian_protocol::StoredResult::Http { body }) if body.len() == limit as usize
    ));
    Ok(())
}

#[tokio::test]
async fn put_tool_validates_expected_outcome_and_version_transitions() -> TestResult {
    use efferian_protocol::{
        IoMode, NodeId, TargetSelector, ToolCandidate, ToolDefinition, ToolExpected, ToolPins,
        ToolPutRequest, ToolSpec,
    };
    use std::collections::BTreeMap;

    let hub_pins = Pins::new();
    let (listener, client) = setup(hub_pins).await?;
    let tool_id = ToolId::new();
    let other_tool_id = ToolId::new();
    let node_id = NodeId::new();
    let v1 = NonZeroU64::new(1).ok_or("v1")?;
    let v2 = NonZeroU64::new(2).ok_or("v2")?;
    let v3 = NonZeroU64::new(3).ok_or("v3")?;
    let candidate = ToolCandidate::Managed {
        definition: ToolDefinition {
            description: Some("put transition test".into()),
            input_schema: Some(json!({ "type": "object" })),
            spec: ToolSpec::Command {
                program: "echo".into(),
                cwd: "/tmp".into(),
                args: Vec::new(),
                io: IoMode::Text,
                env: BTreeMap::new(),
                account_id: None,
                target_selector: TargetSelector::Fixed {
                    node_ids: vec![node_id],
                },
                runtime_ms: 1_000,
                max_output_bytes: 1_024,
            },
            annotations: None,
        },
        example: serde_json::Map::new(),
        account: None,
        pinned_node_ids: None,
    };
    let pins = ToolPins::Managed {
        node_ids: vec![node_id],
        account: None,
    };
    let digest =
        efferian_protocol::canonical_json_sha256(&serde_json::to_value(candidate.definition())?)?;
    let pins_json = json!({ "kind":"managed", "node_ids": [node_id] });

    // Absent -> Created/Unchanged requires version 1 and the matching status.
    for (idx, (outcome, version, status)) in [
        ("updated", 1u64, "200 OK"),
        ("created", 2u64, "201 Created"),
        ("unchanged", 2u64, "200 OK"),
        ("created", 1u64, "200 OK"),
        ("unchanged", 1u64, "201 Created"),
    ]
    .into_iter()
    .enumerate()
    {
        let request = ToolPutRequest {
            candidate: candidate.clone(),
            expected: ToolExpected::Absent,
            proposed_version: v1,
            pins: pins.clone(),
        };
        let body = json!({
            "outcome": outcome,
            "tool_id": tool_id,
            "slug": "demo",
            "tool_version": version,
            "definition_digest": digest,
            "pins": pins_json,
        });
        let serve = async {
            if idx == 0 {
                preflight(&listener, &hub_pins.info()).await?;
            }
            respond(&listener, status, "PUT /v1/tools/demo", body).await
        };
        let Err(err) = exchange(serve, client.put_tool("demo", &request)).await? else {
            return Err("invalid Absent transition must fail".into());
        };
        assert!(
            matches!(err, ClientError::ResponseMismatch(_)),
            "unexpected error for Absent->{outcome}@v{version}: {err:?}"
        );
    }

    // Existing(tool_id, v1) -> mismatched tool_id, Created, Unchanged@v3, or
    // Updated@v1 must all be rejected. A repeat must preserve the proposed version.
    for (resp_id, outcome, version) in [
        (other_tool_id, "updated", 2u64),
        (tool_id, "created", 1u64),
        (tool_id, "unchanged", v3.get()),
        (tool_id, "updated", 1u64),
        (tool_id, "unchanged", 1u64),
    ] {
        let request = ToolPutRequest {
            candidate: candidate.clone(),
            expected: ToolExpected::Existing {
                tool_id,
                last_version: v1,
            },
            pins: pins.clone(),
            proposed_version: v2,
        };
        let body = json!({
            "outcome": outcome,
            "tool_id": resp_id,
            "slug": "demo",
            "tool_version": version,
            "definition_digest": digest,
            "pins": pins_json,
        });
        let serve = respond(&listener, "200 OK", "PUT /v1/tools/demo", body);
        let Err(err) = exchange(serve, client.put_tool("demo", &request)).await? else {
            return Err("invalid Existing transition must fail".into());
        };
        assert!(
            matches!(err, ClientError::ResponseMismatch(_)),
            "unexpected error for Existing->{outcome}@v{version}: {err:?}"
        );
    }

    let ok_req = ToolPutRequest {
        candidate,
        expected: ToolExpected::Existing {
            tool_id,
            last_version: v1,
        },
        pins,
        proposed_version: v2,
    };
    let ok_body = json!({
        "outcome": "updated",
        "tool_id": tool_id,
        "slug": "demo",
        "tool_version": v2,
        "definition_digest": digest,
        "pins": pins_json,
    });
    let ok_serve = respond(&listener, "200 OK", "PUT /v1/tools/demo", ok_body.clone());
    let resp = exchange(ok_serve, client.put_tool("demo", &ok_req)).await??;
    assert_eq!(resp.tool_version, v2);
    let mut repeated = ok_body;
    repeated["outcome"] = json!("unchanged");
    let serve = respond(&listener, "200 OK", "PUT /v1/tools/demo", repeated.clone());
    exchange(serve, client.put_tool("demo", &ok_req)).await??;
    let stale = ToolPutRequest {
        proposed_version: v1,
        ..ok_req
    };
    let serve = respond(&listener, "200 OK", "PUT /v1/tools/demo", repeated);
    assert!(matches!(
        exchange(serve, client.put_tool("demo", &stale)).await?,
        Err(ClientError::ResponseMismatch(_))
    ));
    Ok(())
}

#[tokio::test]
async fn managed_review_recomputes_the_pinned_definition_and_rejects_retargeting() -> TestResult {
    use efferian_client::ToolPlanRequest;
    use efferian_protocol::canonical_json_sha256;

    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let node = NodeId::new();
    let mut definition = json!({
        "description":"Inspect status", "input_schema":{"type":"object"},
        "spec":{"kind":"command","program":"status","cwd":"/srv","args":[],"env":{},
            "io":"text","runtime_ms":1000,"max_output_bytes":1024,
            "target_selector":{"kind":"tag","tag":"assigned"}}
    });
    let body: ToolPlanRequest = serde_json::from_value(json!({
        "candidate":{"kind":"managed","definition":definition,"pinned_node_ids":[node],"example":{}}
    }))?;
    let path = "POST /v1/tools/demo/plan ";
    let mut plan = json!({
        "slug":"demo","expected":{"kind":"absent"},"proposed_version":1,
        "change":"created","runtime_ms":1000,
        "pins":{"kind":"managed","node_ids":[node]},
        "summary":{"kind":"managed","max_output_bytes":1024,
            "output_budget":body.candidate.definition().spec.output_budget()}
    });
    definition["spec"]["target_selector"] = json!({"kind":"fixed","node_ids":[node]});
    plan["definition_digest"] = json!(canonical_json_sha256(&definition)?);
    let serve = async {
        preflight(&listener, &pins.info()).await?;
        respond(&listener, "200 OK", path, plan.clone()).await
    };
    exchange(serve, client.plan_tool("demo", &body)).await??;
    plan["definition_digest"] = json!("c".repeat(64));
    let serve = respond(&listener, "200 OK", path, plan.clone());
    assert!(matches!(
        exchange(serve, client.plan_tool("demo", &body)).await?,
        Err(ClientError::ResponseMismatch(_))
    ));
    let wrong = json!([NodeId::new()]);
    plan["pins"]["node_ids"] = wrong.clone();
    definition["spec"]["target_selector"]["node_ids"] = wrong;
    plan["definition_digest"] = json!(canonical_json_sha256(&definition)?);
    let serve = respond(&listener, "200 OK", path, plan);
    assert!(matches!(
        exchange(serve, client.plan_tool("demo", &body)).await?,
        Err(ClientError::ResponseMismatch(_))
    ));

    // Local pre-network validation rejects invalid plan_tool, put_tool and
    // test_tool payloads before any socket connection is attempted.
    use efferian_client::{ToolCandidate, ToolExpected, ToolPins, ToolPutRequest};
    use efferian_protocol::{AccountKind, AccountPin, UpstreamId};

    let (idle_listener, idle_client) = setup(pins).await?;
    let over_i64 = NonZeroU64::new((i64::MAX as u64) + 1).ok_or("version")?;
    let bad_plan_account = match body.candidate.clone() {
        ToolCandidate::Managed {
            definition,
            pinned_node_ids,
            example,
            ..
        } => ToolCandidate::Managed {
            definition,
            pinned_node_ids,
            example,
            account: Some(AccountPin {
                account_id: AccountId::new(),
                kind: AccountKind::SecretKv,
                secret_version: over_i64,
            }),
        },
        other => other,
    };
    let bad_plan_kind = ToolCandidate::Upstream {
        definition: body.candidate.definition().clone(),
        contract_digest: "a".repeat(64),
        account: None,
    };
    for candidate in [bad_plan_account, bad_plan_kind] {
        assert!(matches!(
            idle_client
                .plan_tool("demo", &ToolPlanRequest { candidate })
                .await,
            Err(ClientError::InvalidRequest(_))
        ));
    }
    let valid_pins = ToolPins::Managed {
        node_ids: vec![node],
        account: None,
    };
    let mut two_nodes = [NodeId::new(), NodeId::new()];
    two_nodes.sort();
    let bad_puts = [
        // proposed_version > i64::MAX
        ToolPutRequest {
            candidate: body.candidate.clone(),
            expected: ToolExpected::Absent,
            pins: valid_pins.clone(),
            proposed_version: over_i64,
        },
        // impossible expected/proposed_version pair
        ToolPutRequest {
            candidate: body.candidate.clone(),
            expected: ToolExpected::Absent,
            pins: valid_pins.clone(),
            proposed_version: NonZeroU64::new(2).ok_or("v2")?,
        },
        // candidate / pins variant mismatch
        ToolPutRequest {
            candidate: body.candidate.clone(),
            expected: ToolExpected::Absent,
            pins: ToolPins::Upstream {
                upstream_id: UpstreamId::new(),
                contract_digest: "a".repeat(64),
                account: None,
            },
            proposed_version: NonZeroU64::MIN,
        },
        // unsorted node_ids in Managed pins
        ToolPutRequest {
            candidate: body.candidate.clone(),
            expected: ToolExpected::Absent,
            pins: ToolPins::Managed {
                node_ids: vec![two_nodes[1], two_nodes[0]],
                account: None,
            },
            proposed_version: NonZeroU64::MIN,
        },
        // pins.account() != candidate.account()
        ToolPutRequest {
            candidate: body.candidate.clone(),
            expected: ToolExpected::Absent,
            pins: ToolPins::Managed {
                node_ids: vec![node],
                account: Some(AccountPin {
                    account_id: AccountId::new(),
                    kind: AccountKind::SecretKv,
                    secret_version: NonZeroU64::MIN,
                }),
            },
            proposed_version: NonZeroU64::MIN,
        },
        // account secret_version > i64::MAX (matched on spec, candidate and pins
        // so `validate_candidate_wire` rejects it rather than account mismatch)
        {
            let over_pin = AccountPin {
                account_id: AccountId::new(),
                kind: AccountKind::SecretKv,
                secret_version: over_i64,
            };
            let mut over_candidate = body.candidate.clone();
            if let ToolCandidate::Managed {
                definition,
                account,
                ..
            } = &mut over_candidate
            {
                definition.spec.set_account_id(Some(over_pin.account_id))?;
                *account = Some(over_pin);
            }
            ToolPutRequest {
                candidate: over_candidate,
                expected: ToolExpected::Absent,
                pins: ToolPins::Managed {
                    node_ids: vec![node],
                    account: Some(over_pin),
                },
                proposed_version: NonZeroU64::MIN,
            }
        },
        // Upstream candidate + pins mismatch on upstream_id (rejected pre-network)
        {
            let up_id = efferian_protocol::UpstreamId::new();
            let digest = "a".repeat(64);
            let up_cand = ToolCandidate::Upstream {
                definition: efferian_protocol::ToolDefinition {
                    description: None,
                    input_schema: None,
                    annotations: None,
                    spec: efferian_protocol::ToolSpec::UpstreamRef {
                        upstream_id: up_id,
                        upstream_tool_name: "ping".into(),
                        account_mode: efferian_protocol::UpstreamAccountMode::None,
                        shared_account_id: None,
                        runtime_ms: 1000,
                    },
                },
                contract_digest: digest.clone(),
                account: None,
            };
            ToolPutRequest {
                candidate: up_cand,
                expected: ToolExpected::Absent,
                pins: ToolPins::Upstream {
                    upstream_id: efferian_protocol::UpstreamId::new(),
                    contract_digest: digest,
                    account: None,
                },
                proposed_version: NonZeroU64::MIN,
            }
        },
        // Upstream candidate + pins mismatch on contract_digest (rejected pre-network)
        {
            let up_id = efferian_protocol::UpstreamId::new();
            let up_cand = ToolCandidate::Upstream {
                definition: efferian_protocol::ToolDefinition {
                    description: None,
                    input_schema: None,
                    annotations: None,
                    spec: efferian_protocol::ToolSpec::UpstreamRef {
                        upstream_id: up_id,
                        upstream_tool_name: "ping".into(),
                        account_mode: efferian_protocol::UpstreamAccountMode::None,
                        shared_account_id: None,
                        runtime_ms: 1000,
                    },
                },
                contract_digest: "a".repeat(64),
                account: None,
            };
            ToolPutRequest {
                candidate: up_cand,
                expected: ToolExpected::Absent,
                pins: ToolPins::Upstream {
                    upstream_id: up_id,
                    contract_digest: "b".repeat(64),
                    account: None,
                },
                proposed_version: NonZeroU64::MIN,
            }
        },
        // Upstream None/CallerBound cannot carry an HttpAuth pin (rejected pre-network)
        {
            let up_id = efferian_protocol::UpstreamId::new();
            let pin = AccountPin {
                account_id: AccountId::new(),
                kind: AccountKind::HttpAuth,
                secret_version: NonZeroU64::MIN,
            };
            ToolPutRequest {
                candidate: ToolCandidate::Upstream {
                    definition: efferian_protocol::ToolDefinition {
                        description: None,
                        input_schema: None,
                        annotations: None,
                        spec: efferian_protocol::ToolSpec::UpstreamRef {
                            upstream_id: up_id,
                            upstream_tool_name: "ping".into(),
                            account_mode: efferian_protocol::UpstreamAccountMode::None,
                            shared_account_id: None,
                            runtime_ms: 1000,
                        },
                    },
                    contract_digest: "a".repeat(64),
                    account: Some(pin),
                },
                expected: ToolExpected::Absent,
                pins: ToolPins::Upstream {
                    upstream_id: up_id,
                    contract_digest: "a".repeat(64),
                    account: Some(pin),
                },
                proposed_version: NonZeroU64::MIN,
            }
        },
        {
            let up_id = efferian_protocol::UpstreamId::new();
            let pin = AccountPin {
                account_id: AccountId::new(),
                kind: AccountKind::HttpAuth,
                secret_version: NonZeroU64::MIN,
            };
            ToolPutRequest {
                candidate: ToolCandidate::Upstream {
                    definition: efferian_protocol::ToolDefinition {
                        description: None,
                        input_schema: None,
                        annotations: None,
                        spec: efferian_protocol::ToolSpec::UpstreamRef {
                            upstream_id: up_id,
                            upstream_tool_name: "ping".into(),
                            account_mode: efferian_protocol::UpstreamAccountMode::CallerBound,
                            shared_account_id: None,
                            runtime_ms: 1000,
                        },
                    },
                    contract_digest: "a".repeat(64),
                    account: Some(pin),
                },
                expected: ToolExpected::Absent,
                pins: ToolPins::Upstream {
                    upstream_id: up_id,
                    contract_digest: "a".repeat(64),
                    account: Some(pin),
                },
                proposed_version: NonZeroU64::MIN,
            }
        },
        // Managed Command cannot carry an SshKey pin (rejected pre-network)
        {
            let bad_pin = AccountPin {
                account_id: AccountId::new(),
                kind: AccountKind::SshKey,
                secret_version: NonZeroU64::MIN,
            };
            let mut wrong_managed = body.candidate.clone();
            if let ToolCandidate::Managed {
                definition,
                account,
                ..
            } = &mut wrong_managed
            {
                definition.spec.set_account_id(Some(bad_pin.account_id))?;
                *account = Some(bad_pin);
            }
            ToolPutRequest {
                candidate: wrong_managed,
                expected: ToolExpected::Absent,
                pins: ToolPins::Managed {
                    node_ids: vec![node],
                    account: Some(bad_pin),
                },
                proposed_version: NonZeroU64::MIN,
            }
        },
        // Managed Command with mismatched spec.account_id vs candidate.account
        {
            let pin = AccountPin {
                account_id: AccountId::new(),
                kind: AccountKind::SecretKv,
                secret_version: NonZeroU64::MIN,
            };
            let mut mismatched = body.candidate.clone();
            if let ToolCandidate::Managed {
                definition,
                account,
                ..
            } = &mut mismatched
            {
                definition.spec.set_account_id(Some(AccountId::new()))?;
                *account = Some(pin);
            }
            ToolPutRequest {
                candidate: mismatched,
                expected: ToolExpected::Absent,
                pins: ToolPins::Managed {
                    node_ids: vec![node],
                    account: Some(pin),
                },
                proposed_version: NonZeroU64::MIN,
            }
        },
        // Upstream SharedAccount requires shared_account_id (rejected pre-network)
        {
            let up_id = efferian_protocol::UpstreamId::new();
            ToolPutRequest {
                candidate: ToolCandidate::Upstream {
                    definition: efferian_protocol::ToolDefinition {
                        description: None,
                        input_schema: None,
                        annotations: None,
                        spec: efferian_protocol::ToolSpec::UpstreamRef {
                            upstream_id: up_id,
                            upstream_tool_name: "ping".into(),
                            account_mode: efferian_protocol::UpstreamAccountMode::SharedAccount,
                            shared_account_id: None,
                            runtime_ms: 1000,
                        },
                    },
                    contract_digest: "a".repeat(64),
                    account: None,
                },
                expected: ToolExpected::Absent,
                pins: ToolPins::Upstream {
                    upstream_id: up_id,
                    contract_digest: "a".repeat(64),
                    account: None,
                },
                proposed_version: NonZeroU64::MIN,
            }
        },
    ];
    for req in &bad_puts {
        assert!(matches!(
            idle_client.put_tool("demo", req).await,
            Err(ClientError::InvalidRequest(_))
        ));
    }
    for req in &bad_puts[bad_puts.len() - 5..] {
        assert!(matches!(
            idle_client
                .plan_tool(
                    "demo",
                    &ToolPlanRequest {
                        candidate: req.candidate.clone(),
                    }
                )
                .await,
            Err(ClientError::InvalidRequest(
                efferian_protocol::ValidationError::InvalidAccount
            ))
        ));
    }
    let valid_test = sample_test(pins);
    let bad_tests = [
        ToolTestRequest {
            tool_version: over_i64,
            ..valid_test.clone()
        },
        ToolTestRequest {
            definition_digest: "not-hex".into(),
            ..valid_test.clone()
        },
        ToolTestRequest {
            account: Some(AccountPin {
                account_id: AccountId::new(),
                kind: AccountKind::SecretKv,
                secret_version: over_i64,
            }),
            ..valid_test
        },
    ];
    for req in &bad_tests {
        assert!(matches!(
            idle_client.test_tool("demo", req).await,
            Err(ClientError::InvalidRequest(_))
        ));
    }
    assert!(
        matches!(idle_listener.into_std()?.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
    );
    Ok(())
}

#[tokio::test]
async fn local_freeze_reports_distinct_public_failures_without_retries() -> TestResult {
    use efferian_client::EnrollmentToken;
    use efferian_protocol::{ExchangeEnrollment, error_codes as code};

    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let reject = async |path: &str, code: &str, retryable: bool| {
        preflight(&listener, &pins.info()).await?;
        let (mut stream, _) = listener.accept().await?;
        let request = read_request(&mut stream).await?;
        assert!(request.starts_with(path));
        pins.assert_pinned(&request)?;
        let problem = ProblemDetails::new(503, code, "Unavailable", retryable, TraceId::new());
        reply(
            &mut stream,
            "503 Service Unavailable",
            "Content-Type: application/problem+json\r\n",
            &serde_json::to_vec(&problem)?,
        )
        .await?;
        Ok(())
    };
    let test = exchange(
        reject("POST /v1/tools/stock/test ", code::ADMISSION_CLOSED, false),
        client.test_tool("stock", &sample_test(pins)),
    )
    .await?
    .err()
    .ok_or("test admitted")?;
    let ticket = EnrollmentToken::new("ticket")?;
    let enrollment = exchange(
        reject("POST /v1/enrollment/exchange ", code::OVERLOADED, true),
        client.exchange_enrollment(&ticket, &ExchangeEnrollment::New),
    )
    .await?
    .err()
    .ok_or("enrollment admitted")?;
    let bridge = exchange(
        reject("GET /v1/bridge/connect ", code::OVERLOADED, true),
        client.bridge_connect(&NodeToken::new("node-token")?),
    )
    .await?
    .err()
    .ok_or("upgrade admitted")?;
    for (error, code, retryable) in [
        (test, code::ADMISSION_CLOSED, false),
        (enrollment, code::OVERLOADED, true),
        (bridge, code::OVERLOADED, true),
    ] {
        assert_eq!(
            error.status(),
            Some(reqwest::StatusCode::SERVICE_UNAVAILABLE)
        );
        assert_eq!(error.diagnostic_code(), Some(code));
        assert_eq!(
            error.problem().ok_or("missing problem")?.retryable,
            retryable
        );
    }
    assert!(
        matches!(listener.into_std()?.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
    );
    Ok(())
}
