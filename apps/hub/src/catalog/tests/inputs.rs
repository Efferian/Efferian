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
            "kind":"managed",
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
            "candidate":candidate, "expected":{"kind":"absent"}, "proposed_version":1,"pins":{"kind":"managed","node_ids":[node]},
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
                format!(
                    r#","expected":{{"kind":"absent"}},"proposed_version":1,"pins":{{"kind":"managed","node_ids":["{node}"]}}"#
                ),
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
            "target":{"kind":"managed"},
            "secret":{"kind":"http_auth","auth":{"kind":"header","name":"X-Key","value":"key-material"}},
        });
        let (status, data) = hub.request_admin(Method::PUT, ACCOUNT, Some(body)).await?;
        assert_eq!(status, StatusCode::CREATED);
        let account_id = &data["account"]["account_id"];
        let mut candidate = json!({
            "kind":"managed",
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
                    "proposed_version":1,"pins":{"kind":"managed","node_ids": bad_pins},
                })),
            )
            .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["code"], error_codes::INVALID_INPUT);
        assert_eq!(body["extensions"]["path"], "/pins/node_ids");
        assert_eq!(body["detail"], "invalid node_ids");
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
    assert_eq!(body["detail"], "invalid pinned_node_ids");

    // 3. Incompatible candidate.account.kind returns 400 even with stale/absent account.
    let bogus_account = AccountId::new();
    let http_wrong_kind = json!({
        "kind":"managed",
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

#[tokio::test]
async fn validate_example_uses_cpu_offload_without_blocking_schema_compiler() -> TestResult {
    use efferian_protocol::{ToolDefinition, ToolId, ToolKind, compute_input_schema_sha256};
    use std::num::NonZeroU64;
    use std::time::Duration;

    let (hub, node) = fixture(Config::default()).await?;
    let mut bad_example = script("print(1)");
    bad_example["definition"]["spec"]["target_selector"] =
        json!({"kind":"fixed","node_ids":[node]});
    bad_example["definition"]["input_schema"] = json!({
        "type": "object",
        "properties": {"sku": {"type": "string"}},
        "required": ["sku"]
    });
    bad_example["example"] = json!({"sku": 123});

    let mut compiler_probe = script("print(1)");
    compiler_probe["definition"]["spec"]["target_selector"] =
        json!({"kind":"fixed","node_ids":[node]});
    let definition: ToolDefinition = serde_json::from_value(compiler_probe["definition"].clone())?;
    let raw = serde_json::to_string(&definition)?;
    let schema = definition.input_schema.as_ref().ok_or("missing schema")?;
    let schema_digest = compute_input_schema_sha256(schema)?;
    let revision_req = crate::catalog::RevisionCompileRequest {
        tool_id: ToolId::new(),
        version: NonZeroU64::MIN,
        definition_digest: "sha256:probe".into(),
        schema_digest,
        raw,
        expected_kind: ToolKind::Script,
        expected_account: None,
        expected_node: node,
        max_runtime_ms: hub.state.config.max_runtime_ms,
        policy: hub.state.config.egress_policy(),
    };

    // Saturate all `MAX_APP_CPU_OFFLOAD` permits: `/plan` waits on `cpu_offload`
    // for candidate compilation and example validation, while cold revision
    // compilation on `efferian-schema` completes immediately without HOL blocking.
    let held = hub
        .state
        .cpu_offload
        .acquire_many(crate::http::MAX_APP_CPU_OFFLOAD as u32)
        .await?;
    let (status, body) = {
        let plan_fut = hub.request_admin(
            Method::POST,
            "/v1/tools/bad-example/plan",
            Some(json!({"candidate": bad_example})),
        );
        tokio::pin!(plan_fut);
        assert!(
            tokio::time::timeout(Duration::from_millis(30), &mut plan_fut)
                .await
                .is_err(),
            "plan candidate compilation and example validation must wait on AppState::cpu_offload"
        );
        let _ = tokio::time::timeout(
            Duration::from_secs(1),
            hub.state.schemas.compile_revision(revision_req),
        )
        .await??;
        drop(held);
        tokio::time::timeout(Duration::from_secs(3), plan_fut).await??
    };
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], error_codes::INVALID_ARGUMENTS);
    assert_eq!(body["extensions"]["path"], "/candidate/example/sku");
    assert_eq!(body["detail"], "example violates the input schema");

    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn large_rejected_account_and_tool_drops_use_cpu_offload() -> TestResult {
    use crate::storage::StorageClock;
    use axum::response::IntoResponse;
    use efferian_protocol::AccountPutRequest;
    use http::{HeaderMap, HeaderValue, header::AUTHORIZATION};
    use std::time::Duration;

    let (hub, node) = fixture(Config::default()).await?;

    // Mint and revoke a secondary admin token so `put_account`'s `read_snapshot`
    // fails cleanly and must offload dropping `AccountSecretPayload`.
    let (status, minted) = hub
        .request_admin(
            Method::POST,
            "/v1/tokens",
            Some(json!({"principal_id": hub.admin_id, "label": "drop-test"})),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{minted}");
    let revoked_id = minted["token_id"].as_str().ok_or("missing token_id")?;
    let revoked_token = minted["token"].as_str().ok_or("missing token")?;
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {revoked_token}"))?,
    );
    let bearer = crate::vault::auth::ParsedBearer::from_headers(&headers)?;
    let vault = hub.state.vault.clone();
    let now_ms = hub.clock.wall_now_ms();
    let revoked_cred = hub
        .state
        .storage
        .read_snapshot(move |conn| {
            crate::vault::auth::authenticate_api(&vault, conn, bearer, now_ms)
        })
        .await?
        .credential;
    let (status, _) = hub
        .request_admin(
            Method::POST,
            &format!("/v1/tokens/{revoked_id}/revoke"),
            None,
        )
        .await?;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // 1. `put_account` with a large body hint offloads dropping `secret`
    //    on `cpu_offload` when `read_snapshot` rejects the caller.
    let account_req: AccountPutRequest = serde_json::from_value(json!({
        "expected": {"kind": "absent"},
        "target":{"kind":"managed"},
        "secret": {"kind": "secret_kv", "entries": {"k": "v"}}
    }))?;
    let held = hub
        .state
        .cpu_offload
        .acquire_many(crate::http::MAX_APP_CPU_OFFLOAD as u32)
        .await?;
    let account_err = {
        let fut = crate::catalog::put_account(
            &hub.state,
            &revoked_cred,
            "good-slug".to_owned(),
            account_req,
            crate::http::JSON_OFFLOAD_BYTES,
        );
        tokio::pin!(fut);
        assert!(
            tokio::time::timeout(Duration::from_millis(30), &mut fut)
                .await
                .is_err(),
            "large rejected put_account must wait on AppState::cpu_offload to drop secret"
        );
        drop(held);
        tokio::time::timeout(Duration::from_secs(3), fut)
            .await?
            .err()
            .ok_or("revoked token must fail")?
    };
    assert_eq!(
        account_err.into_response().status(),
        StatusCode::UNAUTHORIZED
    );

    // 2. `put_tool` with a large body offloads JSON decoding and dropping
    //    `ToolCandidate` on `cpu_offload` when `pins.node_ids` fails validation.
    let mut candidate = script("print(1)");
    candidate["definition"]["spec"]["target_selector"] =
        json!({"kind": "fixed", "node_ids": [node]});
    let mut put_bytes = serde_json::to_vec(&json!({
        "candidate": candidate,
        "expected": {"kind": "absent"},
        "proposed_version":1,"pins":{"kind":"managed","node_ids": []}
    }))?;
    if put_bytes.len() < crate::http::JSON_OFFLOAD_BYTES {
        put_bytes.resize(crate::http::JSON_OFFLOAD_BYTES, b' ');
    }
    let held = hub
        .state
        .cpu_offload
        .acquire_many(crate::http::MAX_APP_CPU_OFFLOAD as u32)
        .await?;
    let put_err = {
        let pending = hub.state.schemas.try_reserve_candidate_pending()?;
        let fut = crate::catalog::put_tool(
            &hub.state,
            &revoked_cred,
            "good-slug".to_owned(),
            crate::http::CandidateRawJson::from_bytes(&put_bytes, pending),
        );
        tokio::pin!(fut);
        assert!(
            tokio::time::timeout(Duration::from_millis(30), &mut fut)
                .await
                .is_err(),
            "large rejected put_tool must wait on AppState::cpu_offload"
        );
        drop(held);
        tokio::time::timeout(Duration::from_secs(3), fut)
            .await?
            .err()
            .ok_or("empty pins.node_ids must fail")?
    };
    assert_eq!(put_err.into_response().status(), StatusCode::BAD_REQUEST);

    // 3. `plan_tool` reserves a pre-body `candidate_pending` slot BEFORE
    //    buffering or decoding JSON: when all 64 pending slots are saturated
    //    (4 active + 60 queued) AND `cpu_offload` is completely occupied, an
    //    extra HTTP `/plan` fails fast with `503 overloaded` without waiting
    //    to decode JSON.
    let mut held_pending = Vec::new();
    let mut held_compiles = Vec::new();
    for _ in 0..4 {
        held_pending.push(hub.state.schemas.try_reserve_candidate_pending()?);
        held_compiles.push(hub.state.schemas.acquire_candidate_compile_slot().await?);
    }
    let mut waiting = Vec::with_capacity(60);
    for _ in 0..60 {
        held_pending.push(hub.state.schemas.try_reserve_candidate_pending()?);
        let mut fut = Box::pin(hub.state.schemas.acquire_candidate_compile_slot());
        assert!(
            futures_util::poll!(fut.as_mut()).is_pending(),
            "queued candidate compile must wait on candidate_compiles"
        );
        waiting.push(fut);
    }
    let held_cpu = hub
        .state
        .cpu_offload
        .acquire_many(crate::http::MAX_APP_CPU_OFFLOAD as u32)
        .await?;
    let (status, body) = tokio::time::timeout(
        Duration::from_millis(200),
        hub.request_admin(
            Method::POST,
            "/v1/tools/good-slug/plan",
            Some(json!({"pad": "x".repeat(crate::http::JSON_OFFLOAD_BYTES)})),
        ),
    )
    .await??;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["code"], "overloaded");
    drop(held_cpu);
    drop(waiting);
    drop(held_compiles);
    drop(held_pending);

    // 4. `test_tool` reserves a pre-body `test_prepare_pending` slot BEFORE
    //    buffering or decoding JSON: when all 64 pending slots are saturated
    //    (4 active + 60 queued) AND `cpu_offload` is completely occupied, an
    //    extra HTTP `/test` fails fast with `503 overloaded` without waiting
    //    on `cpu_offload` or parsing JSON.
    let mut held_test_pending = Vec::new();
    let mut held_test_preps = Vec::new();
    for _ in 0..4 {
        held_test_pending.push(hub.state.schemas.try_reserve_test_prepare_pending()?);
        held_test_preps.push(hub.state.schemas.acquire_test_prepare_slot().await?);
    }
    let mut waiting_test_preps = Vec::with_capacity(60);
    for _ in 0..60 {
        held_test_pending.push(hub.state.schemas.try_reserve_test_prepare_pending()?);
        let mut fut = Box::pin(hub.state.schemas.acquire_test_prepare_slot());
        assert!(
            futures_util::poll!(fut.as_mut()).is_pending(),
            "queued test prepare must wait on test_prepares"
        );
        waiting_test_preps.push(fut);
    }
    let held_cpu = hub
        .state
        .cpu_offload
        .acquire_many(crate::http::MAX_APP_CPU_OFFLOAD as u32)
        .await?;
    let (status, body) = tokio::time::timeout(
        Duration::from_millis(200),
        hub.request_admin(
            Method::POST,
            "/v1/tools/good-slug/test",
            Some(json!({"pad": "x".repeat(crate::http::JSON_OFFLOAD_BYTES)})),
        ),
    )
    .await??;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["code"], "overloaded");
    drop(held_cpu);
    drop(waiting_test_preps);
    drop(held_test_preps);
    drop(held_test_pending);

    // 5. Rejected non-kind-first tagged enum with a large unknown field fails
    //    immediately at `/expected/extra` without materializing the value AST.
    let huge_unknown = json!({
        "expected": {
            "extra": (0..4000).map(|_| json!({"a": 0})).collect::<Vec<_>>(),
            "kind": "absent"
        },
        "target":{"kind":"managed"},
        "secret": {"kind": "secret_kv", "entries": {"k": "v"}}
    });
    let (status, body) = hub
        .request_admin(
            Method::PUT,
            "/v1/accounts/bad-expected?visibility=shared",
            Some(huge_unknown),
        )
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["extensions"]["path"], "/expected/extra");

    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn union_oom_guard_deterministic_dfa_regex_and_static_validation_detail() -> TestResult {
    let (hub, node) = fixture(Config::default()).await?;

    let make_candidate = |schema: Value, example: Value| {
        let mut c = script("print(1)");
        c["definition"]["spec"]["target_selector"] = json!({"kind":"fixed","node_ids":[node]});
        c["definition"]["input_schema"] = schema;
        c["example"] = example;
        c
    };

    // 1. Safe static `detail` is included on 400 `invalid_input` schema rejections.
    let (status, body) = hub
        .request_admin(
            Method::POST,
            PLAN,
            Some(json!({
                "candidate": make_candidate(
                    json!({"type":"object","properties":{"a":{"type":"array","uniqueItems":true}}}),
                    json!({"a":[]})
                )
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], error_codes::INVALID_INPUT);
    assert_eq!(
        body["extensions"]["path"],
        "/candidate/definition/input_schema/properties/a/uniqueItems"
    );
    assert_eq!(body["detail"], "invalid input schema uniqueItems");

    // 2. DFA-explosion regexes (eager `pattern`, `patternProperties`, deferred `$defs`)
    //    are rejected at compile time with exact paths and static `detail`.
    for (schema, expected_path) in [
        (
            json!({"type":"object","properties":{"s":{"type":"string","pattern":"a[ab]{138}c"}}}),
            "/candidate/definition/input_schema/properties/s/pattern",
        ),
        (
            json!({"type":"object","properties":{"s":{"type":"string","pattern":"^(?:a|b)*a(?:a|b){137}$"}}}),
            "/candidate/definition/input_schema/properties/s/pattern",
        ),
        (
            json!({"type":"object","properties":{"s":{"type":"string","pattern":"^.*a.{9}$"}}}),
            "/candidate/definition/input_schema/properties/s/pattern",
        ),
        (
            json!({"type":"object","properties":{"s":{"type":"string","pattern":"a[ab]{8}c"}}}),
            "/candidate/definition/input_schema/properties/s/pattern",
        ),
        (
            json!({"type":"object","patternProperties":{"a[ab]{138}c":{"type":"integer"}}}),
            "/candidate/definition/input_schema/patternProperties/a[ab]{138}c",
        ),
        (
            json!({"type":"object","$defs":{"u":{"type":"string","pattern":"a[ab]{138}c"}}}),
            "/candidate/definition/input_schema/$defs/u/pattern",
        ),
    ] {
        let (status, body) = hub
            .request_admin(
                Method::POST,
                PLAN,
                Some(json!({"candidate": make_candidate(schema, json!({}))})),
            )
            .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["code"], error_codes::INVALID_INPUT);
        assert_eq!(body["extensions"]["path"], expected_path);
        assert_eq!(body["detail"], "invalid JSON schema");
    }

    // Practical deterministic regexes (`{1,64}`, UUID, ISO-8601, email, semver) pass.
    let (status, body) = hub
        .request_admin(
            Method::POST,
            PLAN,
            Some(json!({
                "candidate": make_candidate(
                    json!({
                        "type": "object",
                        "properties": {
                            "reference": {"type": "string", "pattern": "^[a-zA-Z0-9-]{1,64}$"},
                            "uuid": {"type": "string", "pattern": "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"},
                            "iso": {"type": "string", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$"},
                            "email": {"type": "string", "pattern": "^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}$"}
                        }
                    }),
                    json!({
                        "reference": "ref-123",
                        "uuid": "550e8400-e29b-41d4-a716-446655440000",
                        "iso": "2026-12-28T12:00:00Z",
                        "email": "ops@example.com"
                    })
                )
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::OK, "{body}");

    // 3. Union schemas (`anyOf`/`oneOf`) short-circuit via `is_valid` without
    //    entering `collect_errors` (preventing `NotValidator::original.clone()`
    //    and `ValidationError` OOM amplification).
    let long_desc = "A".repeat(64 * 1024);
    let long_key = "k".repeat(16 * 1024);
    let many_zeros: Vec<Value> = vec![json!(0); 4_000];
    for (schema, example) in [
        (
            json!({
                "type": "object",
                "properties": {
                    "a": {"anyOf": [{"type": "array", "items": {"not": {"description": long_desc}}}]}
                }
            }),
            json!({"a": many_zeros}),
        ),
        (
            json!({
                "type": "object",
                "oneOf": [{"properties": {long_key: {"type": "array", "items": {"type": "string"}}}}]
            }),
            json!({ "k".repeat(16 * 1024): many_zeros }),
        ),
    ] {
        let (status, body) = hub
            .request_admin(
                Method::POST,
                PLAN,
                Some(json!({"candidate": make_candidate(schema, example)})),
            )
            .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["code"], error_codes::INVALID_ARGUMENTS);
        assert_eq!(body["extensions"]["path"], "/candidate/example");
        assert_eq!(body["detail"], "example violates the input schema");
    }

    // 4. Oversized raw regexes, >16 ECMA escapes, inline flags, malformed named
    //    groups, and reverse-DFA / ReverseInner PikeVM fallback patterns fail
    //    `/plan` cleanly.
    for (bad_pat, expected_detail) in [
        (
            format!("[{}]", r"\S".repeat(20_000)),
            "invalid input schema pattern size",
        ),
        (r"\s".repeat(17), "invalid input schema pattern size"),
        (r"\p{L}".repeat(17), "invalid input schema pattern size"),
        ("a".repeat(513), "invalid input schema pattern size"),
        (
            r"(?i:[\x01-\U0010ffff])".into(),
            "invalid input schema pattern",
        ),
        (
            r"^(?<a[>(?i:[\x01-\U0010ffff]))$".into(),
            "invalid input schema pattern",
        ),
        ("[c-y][ab]{16}a[ab]*ZZZZ".into(), "invalid JSON schema"),
        ("c[ab]{14}a[ab]*$".into(), "invalid JSON schema"),
        (
            "[k-y][a-h]{16}[a-d][a-h]*ZZZZ$[k-y]".into(),
            "invalid JSON schema",
        ),
        (
            "[e-y][a-d]{16}[ab][a-d]*ZZZZ[e-y]^".into(),
            "invalid JSON schema",
        ),
    ] {
        let (status, body) = hub
            .request_admin(
                Method::POST,
                PLAN,
                Some(json!({
                    "candidate": make_candidate(
                        json!({"type": "object", "properties": {"s": {"type": "string", "pattern": bad_pat}}}),
                        json!({})
                    )
                })),
            )
            .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["code"], error_codes::INVALID_INPUT);
        assert_eq!(
            body["extensions"]["path"],
            "/candidate/definition/input_schema/properties/s/pattern"
        );
        assert_eq!(body["detail"], expected_detail);
    }

    // 5. Disallowed IPv4/IPv6 egress literals never echo into `ProblemDetails.detail`
    //    on `/plan` or `PUT`.
    for (ip, base_url) in [
        ("192.0.2.58", "https://192.0.2.58"),
        ("10.0.0.2", "http://[::ffff:10.0.0.2]/api"),
        ("2001:db8::1", "https://[2001:db8::1]/api"),
    ] {
        let candidate = json!({
            "kind":"managed",
            "definition": {
                "description": "SSRF check",
                "input_schema": {"type": "object"},
                "spec": {
                    "kind": "http",
                    "method": "GET",
                    "base_url": base_url,
                    "path_segments": [],
                    "query": {},
                    "headers": {},
                    "target_selector": {"kind": "fixed", "node_ids": [node]},
                    "runtime_ms": 1000,
                    "max_output_bytes": 4096
                }
            },
            "example": {}
        });
        for (method, path, payload) in [
            (Method::POST, PLAN, json!({"candidate": candidate.clone()})),
            (
                Method::PUT,
                "/v1/tools/ssrf-ip-detail",
                json!({
                    "candidate": candidate,
                    "expected": {"kind": "absent"},
                    "proposed_version":1,"pins":{"kind":"managed","node_ids": [node]}
                }),
            ),
        ] {
            let (status, body) = hub.request_admin(method, path, Some(payload)).await?;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            assert_eq!(body["code"], error_codes::INVALID_INPUT);
            assert_eq!(
                body["extensions"]["path"],
                "/candidate/definition/spec/base_url"
            );
            assert_eq!(body["detail"], "egress is disallowed to this IP address");
            assert!(!body.to_string().contains(ip), "IP leaked in {body}");
        }
    }

    // 6. Strict JSON nesting >= 69 inside `example`, `input_schema`, or
    //    `spec.body.value` (both `kind`-first and `value`-first, including
    //    depth 130 beyond serde_json's recursion limit) keeps the exact
    //    depth-64 pointer (matching CLI), and sibling errors are never hijacked.
    let deep_68 = format!("{}{}", "[".repeat(68), "]".repeat(68));
    let expected_depth_64 = format!("/candidate/example/a{}", "/0".repeat(63));
    let raw_plan_body = format!(
        r#"{{"candidate":{{"kind":"managed","definition":{{"description":"Deep","input_schema":{{"type":"object"}},"spec":{{"kind":"command","program":"echo","cwd":"/work","args":[],"io":"text","env":{{}},"target_selector":{{"kind":"fixed","node_ids":["{node}"]}},"runtime_ms":1000,"max_output_bytes":4096}}}},"example":{{"a":{deep_68}}}}}}}"#
    );
    let (status, body) = hub
        .request_bytes(
            Method::POST,
            PLAN,
            &hub.admin_token,
            raw_plan_body.into_bytes(),
        )
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], error_codes::INVALID_INPUT);
    assert_eq!(body["extensions"]["path"], expected_depth_64);

    let expected_body_value_64 =
        format!("/candidate/definition/spec/body/value{}", "/0".repeat(64));
    for depth in [69usize, 130usize] {
        let nested = format!("{}{}", "[".repeat(depth), "]".repeat(depth));
        let kind_first = format!(r#"{{"kind":"literal_json","value":{nested}}}"#);
        let value_first = format!(r#"{{"value":{nested},"kind":"literal_json"}}"#);
        for body_json in [&kind_first, &value_first] {
            let candidate_json = format!(
                r#"{{"kind":"managed","definition":{{"description":"Deep body","input_schema":{{"type":"object"}},"spec":{{"kind":"http","method":"POST","base_url":"https://example.com","path_segments":[],"query":{{}},"headers":{{}},"body":{body_json},"target_selector":{{"kind":"fixed","node_ids":["{node}"]}},"runtime_ms":1000,"max_output_bytes":4096}}}},"example":{{}}}}"#
            );
            let plan_raw = format!(r#"{{"candidate":{candidate_json}}}"#);
            let put_raw = format!(
                r#"{{"candidate":{candidate_json},"expected":{{"kind":"absent"}},"proposed_version":1,"pins":{{"kind":"managed","node_ids":["{node}"]}}}}"#
            );
            for (method, path, raw) in [
                (Method::POST, PLAN, plan_raw),
                (Method::PUT, "/v1/tools/deep-body-val", put_raw),
            ] {
                let (status, body) = hub
                    .request_bytes(method, path, &hub.admin_token, raw.into_bytes())
                    .await?;
                assert_eq!(status, StatusCode::BAD_REQUEST, "depth={depth}: {body}");
                assert_eq!(body["code"], error_codes::INVALID_INPUT);
                assert_eq!(
                    body["extensions"]["path"], expected_body_value_64,
                    "depth={depth}: {body}"
                );
            }
        }
    }

    // Sibling error `/request_id` is not hijacked by a deeper sibling `/arguments`.
    let deep_80 = format!("{}{}", "[".repeat(80), "]".repeat(80));
    let test_raw = format!(r#"{{"request_id":123,"arguments":{{"a":{deep_80}}}}}"#);
    let (status, body) = hub
        .request_bytes(
            Method::POST,
            "/v1/tools/deep-sibling/test",
            &hub.admin_token,
            test_raw.into_bytes(),
        )
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], error_codes::INVALID_INPUT);
    assert_eq!(body["extensions"]["path"], "/request_id");

    // Truncated >128B key primary error must not hijack unrelated sibling errors.
    let long_key = "z".repeat(129);
    let trunc_sibling_raw =
        format!(r#"{{"{long_key}":1,"request_id":123,"arguments":{{"a":{deep_80}}}}}"#);
    let (status, body) = hub
        .request_bytes(
            Method::POST,
            "/v1/tools/trunc-sibling/test",
            &hub.admin_token,
            trunc_sibling_raw.into_bytes(),
        )
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], error_codes::INVALID_INPUT);
    assert_eq!(body["extensions"]["path"], "");

    // Non-object arrays at envelope object positions reject directly at the
    // envelope pointer without descending into array elements.
    let deep_66 = format!("{}{}", "[".repeat(66), "]".repeat(66));
    for raw_non_obj in [
        r#"{"candidate":[{"a":1,"a":2}]}"#.to_owned(),
        format!(r#"{{"candidate":{deep_66}}}"#),
    ] {
        let (status, body) = hub
            .request_bytes(
                Method::POST,
                PLAN,
                &hub.admin_token,
                raw_non_obj.into_bytes(),
            )
            .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["code"], error_codes::INVALID_INPUT);
        assert_eq!(body["extensions"]["path"], "/candidate");
    }

    // Non-kind-first `body.value` with an earlier sibling error before depth-130
    // nesting matches kind-first and never leaks >depth-64 pointers.
    let nested_130 = format!("{}{}", "[".repeat(130), "]".repeat(130));
    let nested_69 = format!("{}{}", "[".repeat(69), "]".repeat(69));
    let exp_a_depth_64 = format!("/candidate/definition/spec/body/value/a{}", "/0".repeat(63));
    for (body_json, expected_path) in [
        (
            format!(
                r#"{{"value":{{"a":{{"d":1,"d":2}},"deep":{nested_130}}},"kind":"literal_json"}}"#
            ),
            "/candidate/definition/spec/body/value/a".to_owned(),
        ),
        (
            format!(
                r#"{{"value":{{"a":{nested_69},"b":{{"{long_key}":{nested_130}}}}},"kind":"literal_json"}}"#
            ),
            exp_a_depth_64.clone(),
        ),
    ] {
        let raw = format!(
            r#"{{"candidate":{{"kind":"managed","definition":{{"description":"Deep sibling","input_schema":{{"type":"object"}},"spec":{{"kind":"http","method":"POST","base_url":"https://example.com","path_segments":[],"query":{{}},"headers":{{}},"body":{body_json},"target_selector":{{"kind":"fixed","node_ids":["{node}"]}},"runtime_ms":1000,"max_output_bytes":4096}}}},"example":{{}}}}}}"#
        );
        let (status, body) = hub
            .request_bytes(Method::POST, PLAN, &hub.admin_token, raw.into_bytes())
            .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["code"], error_codes::INVALID_INPUT);
        assert_eq!(body["extensions"]["path"], expected_path);
    }

    // 6b. Truncated (EOF) and syntax-error non-kind-first payloads (including
    //     partial/full container closes and shallow sibling tails) clamp at
    //     depth 64 and preserve earlier sibling strict-JSON priority.
    let open_100 = "[".repeat(100);
    let partial_65 = format!("{}{}", "[".repeat(65), "]".repeat(5));
    let full_100 = format!("{}{}", "[".repeat(100), "]".repeat(100));
    let exp_val_depth_64 = format!("/candidate/definition/spec/body/value{}", "/0".repeat(64));
    for (body_prefix, expected_path) in [
        (
            format!(r#"{{"value":{open_100}"#),
            exp_val_depth_64.as_str(),
        ),
        (
            format!(r#"{{"value":{partial_65}"#),
            exp_val_depth_64.as_str(),
        ),
        (
            format!(r#"{{"value":{full_100},"kind":"literal_json""#),
            exp_val_depth_64.as_str(),
        ),
        (
            format!(r#"{{"value":{partial_65}}}"#),
            exp_val_depth_64.as_str(),
        ),
        (
            format!(r#"{{"value":{{"a":{{"d":1,"d":2}},"b":{open_100}"#),
            "/candidate/definition/spec/body/value/a",
        ),
        (
            r#"{"value":{"a":{"d":1,"d":2},"b":["#.to_owned(),
            "/candidate/definition/spec/body/value/a",
        ),
        (
            r#"{"value":{"a":{"d":1,"d":2},"b":1e500},"kind":"literal_json"}"#.to_owned(),
            "/candidate/definition/spec/body/value/a",
        ),
        (
            format!(r#"{{"value":{{"a":{nested_69},"b":{{"{long_key}":{open_100}"#),
            exp_a_depth_64.as_str(),
        ),
        (
            format!(r#"{{"value":{{"a":{nested_69},"b":["#,),
            exp_a_depth_64.as_str(),
        ),
    ] {
        let raw = format!(
            r#"{{"candidate":{{"kind":"managed","definition":{{"description":"EOF deep","input_schema":{{"type":"object"}},"spec":{{"kind":"http","method":"POST","base_url":"https://example.com","path_segments":[],"query":{{}},"headers":{{}},"body":{body_prefix}"#
        );
        let (status, body) = hub
            .request_bytes(Method::POST, PLAN, &hub.admin_token, raw.into_bytes())
            .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["code"], error_codes::INVALID_INPUT);
        assert_eq!(body["extensions"]["path"], expected_path);
    }

    // 6c. Non-object scalar (`null`) at an envelope position (`spec.body`)
    //     rejects at `/candidate/definition/spec/body` even when `spec.kind`
    //     appears later alongside a duplicate header entry.
    let raw_scalar_body = format!(
        r#"{{"candidate":{{"kind":"managed","definition":{{"description":"Scalar body","input_schema":{{"type":"object"}},"spec":{{"method":"POST","base_url":"https://example.com","path_segments":[],"query":{{}},"body":null,"headers":{{"a":{{"kind":"literal","value":"1"}},"a":{{"kind":"literal","value":"2"}}}},"target_selector":{{"kind":"fixed","node_ids":["{node}"]}},"runtime_ms":1000,"max_output_bytes":4096,"kind":"http"}}}},"example":{{}}}}}}"#
    );
    let (status, body) = hub
        .request_bytes(
            Method::POST,
            PLAN,
            &hub.admin_token,
            raw_scalar_body.into_bytes(),
        )
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], error_codes::INVALID_INPUT);
    assert_eq!(
        body["extensions"]["path"],
        "/candidate/definition/spec/body"
    );

    // 7. Example binding errors (`http-path-parent`, `argv-nul`) attach safe
    //    static `ProblemDetails.detail`.
    let (status, body) = hub
        .request_admin(
            Method::POST,
            PLAN,
            Some(json!({
                "candidate": {
                    "kind":"managed",
                    "definition": {
                        "description": "HTTP path parent",
                        "input_schema": {
                            "type": "object",
                            "properties": {"sku": {"type": "string"}},
                            "required": ["sku"]
                        },
                        "spec": {
                            "kind": "http",
                            "method": "GET",
                            "base_url": "https://example.com",
                            "path_segments": [{"kind": "arg", "name": "sku"}],
                            "query": {},
                            "headers": {},
                            "target_selector": {"kind": "fixed", "node_ids": [node]},
                            "runtime_ms": 1000,
                            "max_output_bytes": 4096
                        }
                    },
                    "example": {"sku": ".."}
                }
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], error_codes::INVALID_ARGUMENTS);
    assert_eq!(
        body["extensions"]["path"],
        "/candidate/definition/spec/path_segments/0"
    );
    assert_eq!(body["detail"], "invalid HTTP path segment");

    let (status, body) = hub
        .request_admin(
            Method::POST,
            PLAN,
            Some(json!({
                "candidate": {
                    "kind":"managed",
                    "definition": {
                        "description": "Command argv NUL",
                        "input_schema": {
                            "type": "object",
                            "properties": {"arg": {"type": "string"}},
                            "required": ["arg"]
                        },
                        "spec": {
                            "kind": "command",
                            "program": "echo",
                            "cwd": "/work",
                            "args": [{"kind": "arg", "name": "arg"}],
                            "io": "text",
                            "env": {},
                            "target_selector": {"kind": "fixed", "node_ids": [node]},
                            "runtime_ms": 1000,
                            "max_output_bytes": 4096
                        }
                    },
                    "example": {"arg": "bad\u{0000}value"}
                }
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], error_codes::INVALID_ARGUMENTS);
    assert_eq!(
        body["extensions"]["path"],
        "/candidate/definition/spec/args/0"
    );
    assert_eq!(body["detail"], "invalid process argument");

    // Exact `multipleOf` wiring on >2^53 integers and lossy scientific-notation
    // integer rejection (`const` vs `multipleOf` consistency).
    let (status, body) = hub
        .request_admin(
            Method::POST,
            PLAN,
            Some(json!({
                "candidate": {
                    "kind":"managed",
                    "definition": {
                        "description": "Exact multipleOf",
                        "input_schema": {
                            "type": "object",
                            "required": ["n"],
                            "properties": {"n": {"multipleOf": 9007199254740993u64}}
                        },
                        "spec": {
                            "kind": "command",
                            "program": "echo",
                            "cwd": "/work",
                            "args": [],
                            "io": "text",
                            "env": {},
                            "target_selector": {"kind": "fixed", "node_ids": [node]},
                            "runtime_ms": 1000,
                            "max_output_bytes": 4096
                        }
                    },
                    "example": {"n": 9007199254740992u64}
                }
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], error_codes::INVALID_ARGUMENTS);
    assert_eq!(body["extensions"]["path"], "/candidate/example/n");

    let (status, body) = hub
        .request_admin(
            Method::POST,
            PLAN,
            Some(json!({
                "candidate": {
                    "kind":"managed",
                    "definition": {
                        "description": "Exact multipleOf ok",
                        "input_schema": {
                            "type": "object",
                            "required": ["n"],
                            "properties": {"n": {"multipleOf": 9007199254740993u64}}
                        },
                        "spec": {
                            "kind": "command",
                            "program": "echo",
                            "cwd": "/work",
                            "args": [],
                            "io": "text",
                            "env": {},
                            "target_selector": {"kind": "fixed", "node_ids": [node]},
                            "runtime_ms": 1000,
                            "max_output_bytes": 4096
                        }
                    },
                    "example": {"n": 9007199254740993u64}
                }
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::OK, "{body}");

    let lossy_raw = format!(
        r#"{{"candidate":{{"kind":"managed","definition":{{"description":"Lossy split","input_schema":{{"type":"object","required":["x"],"properties":{{"x":{{"const":1000000000000000128,"multipleOf":1000000000000000100}}}}}},"spec":{{"kind":"command","program":"echo","cwd":"/work","args":[],"io":"text","env":{{}},"target_selector":{{"kind":"fixed","node_ids":["{node}"]}},"runtime_ms":1000,"max_output_bytes":4096}}}},"example":{{"x":1.0000000000000001e18}}}}}}"#
    );
    let (status, body) = hub
        .request_bytes(Method::POST, PLAN, &hub.admin_token, lossy_raw.into_bytes())
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], error_codes::INVALID_INPUT);
    assert_eq!(body["extensions"]["path"], "/candidate/example/x");

    let neg_lossy_raw = format!(
        r#"{{"candidate":{{"kind":"managed","definition":{{"description":"Neg lossy split","input_schema":{{"type":"object","required":["x"],"properties":{{"x":{{"const":-9223372036854775808,"multipleOf":1000}}}}}},"spec":{{"kind":"command","program":"echo","cwd":"/work","args":[],"io":"text","env":{{}},"target_selector":{{"kind":"fixed","node_ids":["{node}"]}},"runtime_ms":1000,"max_output_bytes":4096}}}},"example":{{"x":-9.223372036854776e18}}}}}}"#
    );
    let (status, body) = hub
        .request_bytes(
            Method::POST,
            PLAN,
            &hub.admin_token,
            neg_lossy_raw.into_bytes(),
        )
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], error_codes::INVALID_INPUT);
    assert_eq!(body["extensions"]["path"], "/candidate/example/x");

    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn queued_bulkhead_callers_wake_immediately_on_hub_shutdown() -> TestResult {
    use std::time::Duration;

    let (hub, _) = fixture(Config::default()).await?;
    let mut held_candidates = Vec::new();
    let mut held_tests = Vec::new();
    let mut held_admin_decodes = Vec::new();
    for _ in 0..4 {
        held_candidates.push(hub.state.schemas.acquire_candidate_compile_slot().await?);
        held_tests.push(hub.state.schemas.acquire_test_prepare_slot().await?);
    }
    for _ in 0..crate::http::MAX_LARGE_JSON_DECODES {
        held_admin_decodes.push(hub.state.admin_large_json_decodes.acquire_active().await?);
    }

    {
        let plan_fut = hub.request_admin(Method::POST, PLAN, Some(json!({})));
        let test_fut = hub.request_admin(Method::POST, "/v1/tools/example/test", Some(json!({})));
        let large_tok = format!(
            r#"{{"principal_id":"{}","label":"wake"}}{}"#,
            hub.admin_id,
            " ".repeat(crate::http::JSON_OFFLOAD_BYTES)
        );
        let tok_fut = hub.request_bytes(
            Method::POST,
            "/v1/tokens",
            &hub.admin_token,
            large_tok.into_bytes(),
        );
        tokio::pin!(plan_fut, test_fut, tok_fut);

        assert!(
            tokio::time::timeout(Duration::from_millis(30), &mut plan_fut)
                .await
                .is_err(),
            "plan caller must queue behind active candidate_compiles slots"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(30), &mut test_fut)
                .await
                .is_err(),
            "test caller must queue behind active test_prepares slots"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(30), &mut tok_fut)
                .await
                .is_err(),
            "large ApiJson caller must queue behind active admin_large_json_decodes slots"
        );

        hub.state.stop();

        let (plan_status, plan_body) =
            tokio::time::timeout(Duration::from_millis(200), plan_fut).await??;
        assert_eq!(plan_status, StatusCode::SERVICE_UNAVAILABLE, "{plan_body}");
        assert_eq!(plan_body["code"], error_codes::OVERLOADED);
        assert_eq!(plan_body["retryable"], true);

        let (test_status, test_body) =
            tokio::time::timeout(Duration::from_millis(200), test_fut).await??;
        assert_eq!(test_status, StatusCode::SERVICE_UNAVAILABLE, "{test_body}");
        assert_eq!(test_body["code"], error_codes::ADMISSION_CLOSED);
        assert_eq!(test_body["retryable"], false);

        let (tok_status, tok_body) =
            tokio::time::timeout(Duration::from_millis(200), tok_fut).await??;
        assert_eq!(tok_status, StatusCode::SERVICE_UNAVAILABLE, "{tok_body}");
        assert_eq!(tok_body["code"], error_codes::OVERLOADED);
        assert_eq!(tok_body["retryable"], true);
    }

    drop(held_admin_decodes);
    drop(held_tests);
    drop(held_candidates);
    hub.shutdown().await;
    Ok(())
}
