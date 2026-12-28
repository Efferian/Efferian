use super::*;

#[tokio::test]
async fn api_repeats_offline_checks_before_writing() -> TestResult {
    let (hub, node) = fixture(Config::default()).await?;
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("../../../../../tests/tool_validation.json"))?;
    for case in cases {
        let before = counts(&hub).await?;
        let mut spec = case["spec"].clone();
        spec["target_selector"] = json!({"kind":"fixed","node_ids":[node]});
        spec["runtime_ms"] = json!(1000);
        spec["max_output_bytes"] = json!(4096);
        let candidate = json!({
            "definition":{"description":"Stock", "input_schema":case["schema"], "spec":spec},
            "example":case["example"],
        });
        let path = format!("/v1/tools/{}", case["name"].as_str().ok_or("missing name")?);
        let plan = hub
            .request_admin(
                Method::POST,
                &format!("{path}/plan"),
                Some(json!({"candidate":candidate})),
            )
            .await?;
        assert_eq!(counts(&hub).await?, before);
        let write = json!({
            "candidate":candidate, "expected":{"kind":"absent"}, "pins":{"node_ids":[node]},
        });
        let stage = hub.request_admin(Method::PUT, &path, Some(write)).await?;
        let mut after = before;
        if let Some(pointer) = case["error"].as_str() {
            for (status, data) in [plan, stage] {
                assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {data}");
                let code = case["code"].as_str().unwrap_or(error_codes::INVALID_INPUT);
                assert_eq!(data["code"], code, "{path}");
                assert_eq!(data["extensions"]["path"], pointer, "{path}");
            }
        } else {
            assert_eq!(plan.0, StatusCode::OK, "{path}: {}", plan.1);
            assert_eq!(stage.0, StatusCode::CREATED, "{path}: {}", stage.1);
            assert_eq!(stage.1["definition_digest"], plan.1["definition_digest"]);
            after[0] += 1;
            after[1] += 1;
        }
        assert_eq!(counts(&hub).await?, after);
    }
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn direct_requests_reject_duplicate_keys_unsupported_kinds_and_missing_mode() -> TestResult {
    let (hub, node) = fixture(Config::default()).await?;
    let before = counts(&hub).await?;
    let candidate = script("exit 0");
    let mut missing = candidate.clone();
    missing["definition"]["spec"]
        .as_object_mut()
        .ok_or("invalid spec")?
        .remove("io");
    let mut upstream = candidate.clone();
    upstream["definition"]["spec"] = json!({
        "kind":"upstream_ref","upstream_id":efferian_protocol::UpstreamId::new(),
        "upstream_tool_name":"report","account_mode":"none","runtime_ms":1000,
    });
    let text = serde_json::to_string(&candidate)?;
    for invalid in [
        text.replace(r#""name":"A1""#, r#""name":"A1","name":"A2""#),
        text.replace(r#""type":"object""#, r#""type":"string","type":"object""#),
        serde_json::to_string(&missing)?,
        serde_json::to_string(&upstream)?,
    ] {
        for (method, path, extra) in [
            (Method::POST, PLAN, String::new()),
            (
                Method::PUT,
                PUT,
                format!(r#","expected":{{"kind":"absent"}},"pins":{{"node_ids":["{node}"]}}"#),
            ),
        ] {
            let raw = format!(r#"{{"candidate":{invalid}{extra}}}"#);
            let (status, data) = hub
                .request_bytes(method, path, &hub.admin_token, raw.into_bytes())
                .await?;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(data["code"], error_codes::INVALID_INPUT);
        }
    }
    assert_eq!(counts(&hub).await?, before);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn planning_enforces_local_policy_and_collisions_without_resolving_dns() -> TestResult {
    for allow in [false, true] {
        let config: Config = toml::from_str(&format!(
            "allowed_egress_cidrs=['127.0.0.1/32','10.0.0.1/32']\nallow_insecure_http_egress={allow}\nmax_runtime_ms=1000"
        ))?;
        let (hub, _) = fixture(config).await?;
        let body = json!({
            "expected":{"kind":"absent"},
            "secret":{"kind":"http_auth","auth":{"kind":"header","name":"X-Key","value":"key-material"}},
        });
        let (status, data) = hub.request_admin(Method::PUT, ACCOUNT, Some(body)).await?;
        assert_eq!(status, StatusCode::CREATED);
        let account_id = &data["account"]["account_id"];
        let mut candidate = json!({
            "definition":{
                "description":"Read stock","input_schema":{"type":"object"},
                "spec":{
                    "kind":"http","method":"GET","base_url":"https://stock.invalid",
                    "account_id":account_id,"path_segments":[],"query":{},"headers":{},
                    "target_selector":{"kind":"tag","tag":"blue"},"runtime_ms":1000,
                    "max_output_bytes":100,
                }
            },
            "example":{},
            "account":{"kind":"http_auth","account_id":account_id,"secret_version":1},
        });
        let before = counts(&hub).await?;
        for (url, permitted) in [
            ("http://127.0.0.1", true),
            ("http://10.0.0.1", allow),
            ("https://10.0.0.2", false),
            ("http://127.0.0.2", false),
            ("http://stock.invalid", allow),
            ("https://stock.invalid", true),
        ] {
            candidate["definition"]["spec"]["base_url"] = json!(url);
            let body = json!({"candidate":candidate});
            let (status, response) = hub.request_admin(Method::POST, PLAN, Some(body)).await?;
            assert_eq!(
                status,
                if permitted {
                    StatusCode::OK
                } else {
                    StatusCode::BAD_REQUEST
                },
                "{url}"
            );
            if !permitted {
                assert_eq!(
                    response["extensions"]["path"],
                    "/candidate/definition/spec/base_url"
                );
            }
            assert!(!response.to_string().contains("key-material"));
        }
        candidate["definition"]["spec"]["headers"]["x-key"] =
            json!({"kind":"literal","value":"value"});
        for pointer in ["headers", "runtime_ms"] {
            let (status, response) = hub
                .request_admin(Method::POST, PLAN, Some(json!({"candidate":candidate})))
                .await?;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(
                response["extensions"]["path"],
                format!("/candidate/definition/spec/{pointer}")
            );
            candidate["definition"]["spec"]["headers"] = json!({});
            candidate["definition"]["spec"]["runtime_ms"] = json!(1001);
        }
        assert_eq!(counts(&hub).await?, before);
        hub.shutdown().await;
    }
    Ok(())
}

#[tokio::test]
async fn api_body_limit_includes_the_request_envelope() -> TestResult {
    use efferian_protocol::MAX_API_BODY_BYTES;

    let (hub, node) = fixture(Config::default()).await?;
    let before = counts(&hub).await?;
    let mut body = json!({"candidate":script("")});
    body["candidate"]["definition"]["spec"]["target_selector"] =
        json!({"kind":"fixed","node_ids":[node]});
    let padding = MAX_API_BODY_BYTES - serde_json::to_vec(&body)?.len();
    for size in [padding - 1, padding, padding + 1] {
        body["candidate"]["definition"]["spec"]["code"] = json!("x".repeat(size));
        let (status, data) = hub
            .request_admin(Method::POST, PLAN, Some(body.clone()))
            .await?;
        if size > padding {
            assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
            assert_eq!(data["code"], error_codes::BODY_TOO_LARGE);
        } else {
            assert_eq!(status, StatusCode::OK, "{data}");
        }
    }
    assert_eq!(counts(&hub).await?, before);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn pins_duplicates_and_incompatible_account_kind_return_400_before_409() -> TestResult {
    use efferian_protocol::{AccountId, NodeId};

    let (hub, node) = fixture(Config::default()).await?;
    let other = NodeId::new();

    // 1. PUT /v1/tools/{slug} validates pins.node_ids bounds and uniqueness as 400.
    let mut candidate = script("print(1)");
    candidate["definition"]["spec"]["target_selector"] = json!({"kind":"fixed","node_ids":[node]});
    for bad_pins in [json!([]), json!([node, node])] {
        let (status, body) = hub
            .request_admin(
                Method::PUT,
                "/v1/tools/pin-check",
                Some(json!({
                    "candidate": candidate,
                    "expected": {"kind": "absent"},
                    "pins": {"node_ids": bad_pins},
                })),
            )
            .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["code"], error_codes::INVALID_INPUT);
        assert_eq!(body["extensions"]["path"], "/pins/node_ids");
    }

    // 2. Duplicate pinned_node_ids fails 400 even when outside a Fixed selector.
    let mut dup_pinned = candidate.clone();
    dup_pinned["pinned_node_ids"] = json!([other, other]);
    let (status, body) = hub
        .request_admin(Method::POST, PLAN, Some(json!({"candidate": dup_pinned})))
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], error_codes::INVALID_INPUT);
    assert_eq!(body["extensions"]["path"], "/candidate/pinned_node_ids");

    // 3. Incompatible candidate.account.kind returns 400 even with stale/absent account.
    let bogus_account = AccountId::new();
    let http_wrong_kind = json!({
        "definition": {
            "description": "HTTP",
            "input_schema": {"type": "object"},
            "spec": {
                "kind": "http",
                "method": "GET",
                "base_url": "https://example.invalid",
                "path_segments": [],
                "query": {},
                "headers": {},
                "account_id": bogus_account,
                "target_selector": {"kind": "fixed", "node_ids": [node]},
                "runtime_ms": 1000,
                "max_output_bytes": 100
            }
        },
        "example": {},
        "account": {"kind": "secret_kv", "account_id": bogus_account, "secret_version": 99}
    });
    let (status, body) = hub
        .request_admin(
            Method::POST,
            PLAN,
            Some(json!({"candidate": http_wrong_kind})),
        )
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], error_codes::INVALID_INPUT);
    assert_eq!(
        body["extensions"]["path"],
        "/candidate/definition/spec/account_id"
    );

    hub.shutdown().await;
    Ok(())
}
