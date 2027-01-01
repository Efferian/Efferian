use std::convert::Infallible;

use efferian_protocol::{
    DiscoveredUpstreamTool, RequestId, ToolKind, ToolRevisionDefinition, UpstreamId,
    canonical_json_bytes, sha256_hex,
};
use rusqlite::params;

use super::*;
use crate::storage::WriteTxError;

fn method(name: &str) -> DiscoveredUpstreamTool {
    DiscoveredUpstreamTool {
        name: name.into(),
        description: Some(format!("Provider {name}")),
        input_schema: json!({"type":"object"}),
        output_schema: Some(json!({"type":"object"})),
        annotations: Some(json!({"title":"Provider", "x-label":"example"})),
    }
}

async fn register(hub: &TestHub) -> TestResult<UpstreamId> {
    let (status, response) = hub
        .request_admin(
            Method::PUT,
            "/v1/upstreams/ci",
            Some(json!({
                "expected":{"kind":"absent"},
                "registration_mode":"streamable_http",
                "url":"https://provider.invalid/mcp",
                "context_approved":false
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{response}");
    Ok(serde_json::from_value(
        response["upstream"]["upstream_id"].clone(),
    )?)
}

/// Install an observation directly on the writer to put it in the same
/// batch as a pending stage and independently control which method changed.
async fn observe(hub: &TestHub, methods: &[DiscoveredUpstreamTool]) -> TestResult {
    let raw = String::from_utf8(canonical_json_bytes(&json!(methods))?)?;
    hub.state
        .storage
        .execute_work(raw.len(), move |tx| {
            tx.conn().execute(
                "UPDATE upstreams SET discovered_at_ms=?1, discovery_revision=discovery_revision+1,
               discovered_tools_json=?2 WHERE slug='ci'",
                params![tx.now_ms(), raw],
            )?;
            tx.reload_catalog_usage()?;
            Ok::<_, WriteTxError<Infallible>>(())
        })
        .await?;
    Ok(())
}

fn candidate(id: UpstreamId, tool: &DiscoveredUpstreamTool) -> TestResult<Value> {
    Ok(json!({
        "kind":"upstream",
        "definition": {
            "description":"Local description",
            "annotations":{"title":"Local title"},
            "spec":{"kind":"upstream_ref","upstream_id":id,
                "upstream_tool_name":tool.name,"account_mode":"none","runtime_ms":1000}
        },
        "contract_digest":tool.contract_digest()?
    }))
}

fn initial_stage(id: UpstreamId, candidate: &Value) -> Value {
    json!({
        "candidate":candidate,"expected":{"kind":"absent"},"proposed_version":1,
        "pins":{"kind":"upstream","upstream_id":id,"contract_digest": candidate["contract_digest"]}
    })
}

#[tokio::test]
async fn selecting_a_cached_method_waits_for_cpu_and_can_be_cancelled() -> TestResult {
    use std::{future::poll_fn, pin::pin, task::Poll, time::Duration};

    let hub = TestHub::start("select-cpu", Config::default(), 1000).await?;
    let id = register(&hub).await?;
    let mut jobs = method("jobs");
    let stale = candidate(id, &jobs)?;
    jobs.input_schema["const"] = json!(vec!["x"; 32768]);
    let selected = candidate(id, &jobs)?;
    observe(&hub, &[jobs]).await?;
    let before = counts(&hub).await?;
    let cpu = &hub.state.cpu_offload;
    for (verb, path, body) in [
        (Method::POST, PLAN, json!({"candidate":stale})),
        (Method::POST, PLAN, json!({"candidate":selected})),
        (Method::PUT, PUT, initial_stage(id, &selected)),
    ] {
        // Even a stale digest needs the cached tree. A small request must
        // queue for CPU before it can discover the mismatch.
        assert!(serde_json::to_vec(&body)?.len() < crate::http::JSON_OFFLOAD_BYTES);
        let slots = cpu.forget_permits(cpu.available_permits());
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut request = pin!(hub.request_admin(verb, path, Some(body)));
            poll_fn(|cx| {
                assert!(
                    request.as_mut().poll(cx).is_pending(),
                    "selected before CPU admission"
                );
                cpu.add_permits(1);
                match cpu.forget_permits(1) {
                    0 => Poll::Ready(()),
                    _ => Poll::Pending,
                }
            })
            .await;
            // Drop the queued request before it can start a blocking job.
        })
        .await?;
        assert_eq!(cpu.available_permits(), 1);
        cpu.add_permits(slots - 1);
    }
    assert_conflict(
        hub.request_admin(Method::POST, PLAN, Some(json!({"candidate":stale})))
            .await?,
    );
    assert_eq!(counts(&hub).await?, before);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn selected_contract_is_rechecked_after_discovery_in_the_same_batch() -> TestResult {
    let request_id = RequestId::new();
    let hub = TestHub::start(
        "upstream-stage",
        Config::default(),
        request_id.timestamp_ms(),
    )
    .await?;
    let node = enroll(&hub, "worker", "blue").await?;
    let id = register(&hub).await?;
    let mut jobs = method("jobs");
    let mut other = method("other");
    observe(&hub, &[jobs.clone(), other.clone()]).await?;
    let original = candidate(id, &jobs)?;
    let first = plan(&hub, &original).await?;
    assert_eq!(
        first["summary"],
        json!({
            "kind":"upstream","tool_name":"jobs","account_mode":"none","context_approved":false
        })
    );
    assert!(first["pins"].get("node_ids").is_none());
    let request = stage_request(&original, &first);
    other.output_schema = None;
    let page = [jobs.clone(), other.clone()];
    let (status, created) = after_mutation(&hub, put(&hub, &request), observe(&hub, &page)).await?;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(first["definition_digest"], created["definition_digest"]);
    let read = hub.state.storage.read_snapshot(|conn| {
        conn.query_row("SELECT definition_json, upstream_id, contract_digest, account_id, input_schema_sha256
            FROM tool_revisions WHERE version=1", [], |row| Ok((
                row.get::<_,String>(0)?, row.get::<_,String>(1)?, row.get::<_,String>(2)?,
                row.get::<_,Option<String>>(3)?, row.get::<_,String>(4)?
            ))).map_err(StorageError::from)
    }).await?;
    assert_eq!(sha256_hex(read.0.as_bytes()), created["definition_digest"]);
    let frozen = ToolRevisionDefinition::decode(read.0.as_bytes(), ToolKind::UpstreamRef)?;
    assert_eq!(frozen.upstream(), Some(&jobs));
    assert_eq!(
        frozen.definition().description.as_deref(),
        Some("Local description")
    );
    assert_eq!(read.1, id.to_string());
    assert_eq!(read.2, jobs.contract_digest()?);
    assert_eq!(read.3, None);
    assert_eq!(read.4, frozen.input_schema_sha256());

    let before = counts(&hub).await?;
    let test = json!({
        "hub_id":hub.state.storage.hub_id(),"history_id":hub.state.storage.history_id(),
        "caller_principal_id":hub.admin_id,"request_id":request_id,
        "tool_id":created["tool_id"],"tool_version":1,"definition_digest":created["definition_digest"],
        "node_id":node,"arguments":{},"wait_ms":0
    });
    assert_conflict(
        hub.request_admin(Method::POST, "/v1/tools/summary/test", Some(test))
            .await?,
    );
    assert_eq!(counts(&hub).await?, before);

    jobs.output_schema = Some(json!({"type":"object","minProperties":1}));
    let page = [jobs.clone(), other.clone()];
    assert_conflict(after_mutation(&hub, put(&hub, &request), observe(&hub, &page)).await?);
    assert_conflict(put(&hub, &request).await?);
    assert_conflict(
        hub.request_admin(Method::POST, PLAN, Some(json!({"candidate":original})))
            .await?,
    );
    assert_eq!(counts(&hub).await?, before);
    for expected in [2, 3] {
        let changed = candidate(id, &jobs)?;
        let report = plan(&hub, &changed).await?;
        assert_eq!(report["proposed_version"], expected);
        let (status, response) = put(&hub, &stage_request(&changed, &report)).await?;
        assert_eq!(status, StatusCode::OK, "{response}");
        assert_eq!(response["tool_version"], expected);
        assert_ne!(response["definition_digest"], created["definition_digest"]);
        jobs.description = Some("New provider description".to_owned());
        observe(&hub, std::slice::from_ref(&jobs)).await?;
    }

    let latest = candidate(id, &jobs)?;
    let replay = stage_request(&latest, &plan(&hub, &latest).await?);
    assert_conflict(after_mutation(&hub, put(&hub, &replay), observe(&hub, &[other])).await?);
    let mut after = before;
    after[1] += 2;
    assert_eq!(counts(&hub).await?, after);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn both_selected_schemas_are_compiled_and_only_the_chosen_method_can_fail() -> TestResult {
    let hub = TestHub::start("upstream-schemas", Config::default(), 1000).await?;
    let id = register(&hub).await?;
    let healthy = method("healthy");
    let before = counts(&hub).await?;
    for (field, invalid) in [
        ("output_schema", json!({"type":"string"})),
        (
            "output_schema",
            json!({"type":"object","minProperties":"bad"}),
        ),
        (
            "output_schema",
            json!({"type":"object","properties":{"a":{"type":"string","pattern":"["}}}),
        ),
        (
            "input_schema",
            json!({"type":"object","minProperties":"bad"}),
        ),
        (
            "input_schema",
            json!({"type":"object","properties":{
                "provider.invalid":{"$ref":"https://provider.invalid/schema"}
            }}),
        ),
    ] {
        let mut bad = method("bad");
        if field == "input_schema" {
            bad.input_schema = invalid;
        } else {
            bad.output_schema = Some(invalid);
        }
        observe(&hub, &[healthy.clone(), bad.clone()]).await?;
        let invalid = candidate(id, &bad)?;
        for (status, problem) in [
            hub.request_admin(Method::POST, PLAN, Some(json!({"candidate":invalid})))
                .await?,
            put(&hub, &initial_stage(id, &invalid)).await?,
        ] {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
            assert_eq!(problem["code"], error_codes::INVALID_INPUT);
            let path = problem["extensions"]["path"]
                .as_str()
                .ok_or("missing field path")?;
            assert_eq!(path, format!("/candidate/definition/{field}"), "{problem}");
            assert!(!problem.to_string().contains("provider.invalid"));
            if field == "output_schema" {
                assert!(!problem.to_string().contains("input schema"), "{problem}");
            }
        }
        assert_eq!(
            plan(&hub, &candidate(id, &healthy)?).await?["change"],
            "created"
        );
    }
    assert_eq!(counts(&hub).await?, before);
    let valid = candidate(id, &healthy)?;
    assert_eq!(
        put(&hub, &initial_stage(id, &valid)).await?.0,
        StatusCode::CREATED
    );
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn caller_bound_needs_no_node_or_static_account_and_respects_both_deadlines() -> TestResult {
    for (configured, limit) in [(500, 500), (400_000, 300_000)] {
        let config: Config = toml::from_str(&format!("max_runtime_ms={configured}"))?;
        let hub = TestHub::start("upstream-runtime", config, 1000).await?;
        let id = register(&hub).await?;
        let tool = method("jobs");
        observe(&hub, std::slice::from_ref(&tool)).await?;
        let mut source = candidate(id, &tool)?;
        source["definition"]["spec"]["account_mode"] = json!("caller_bound");
        source["definition"]["spec"]["runtime_ms"] = json!(limit + 1);
        for (status, error) in [
            hub.request_admin(Method::POST, PLAN, Some(json!({"candidate":source})))
                .await?,
            put(&hub, &initial_stage(id, &source)).await?,
        ] {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
            assert_eq!(error["code"], error_codes::INVALID_INPUT);
        }
        source["definition"]["spec"]["runtime_ms"] = json!(limit);
        let preview = plan(&hub, &source).await?;
        assert_eq!(preview["runtime_ms"], limit);
        assert_eq!(preview["summary"]["account_mode"], "caller_bound");
        assert!(preview["pins"].get("account").is_none());
        let request = stage_request(&source, &preview);
        let mut wrong = request.clone();
        wrong["pins"]["upstream_id"] = json!(UpstreamId::new());
        assert_conflict(put(&hub, &wrong).await?);
        wrong = request.clone();
        wrong["pins"]["contract_digest"] = json!("0".repeat(64));
        assert_conflict(put(&hub, &wrong).await?);
        wrong = request.clone();
        wrong["pins"]["account"] = json!({
            "account_id":efferian_protocol::AccountId::new(),"secret_version":1,"kind":"ssh_key"
        });
        assert_eq!(put(&hub, &wrong).await?.0, StatusCode::BAD_REQUEST);
        assert_eq!(counts(&hub).await?[0..3], [0, 0, 0]);
        let (status, created) = put(&hub, &request).await?;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        assert_eq!(created["pins"], preview["pins"]);
        assert_eq!(counts(&hub).await?[0..3], [1, 1, 0]);
        hub.shutdown().await;
    }
    Ok(())
}

#[tokio::test]
async fn stage_rejects_reclaimed_unchanged_version_for_both_targets() -> TestResult {
    for upstream in [false, true] {
        let (hub, _) = fixture(Config::default()).await?;
        let source = if upstream {
            let id = register(&hub).await?;
            let jobs = method("jobs");
            observe(&hub, std::slice::from_ref(&jobs)).await?;
            candidate(id, &jobs)?
        } else {
            script("printf ok")
        };

        let request = stage_request(&source, &plan(&hub, &source).await?);
        for (parent, field) in [
            ("", "proposed_version"),
            ("/pins", "kind"),
            ("/candidate", "kind"),
        ] {
            let mut obsolete = request.clone();
            obsolete
                .pointer_mut(parent)
                .and_then(Value::as_object_mut)
                .ok_or("missing parent")?
                .remove(field);
            let (status, error) = put(&hub, &obsolete).await?;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
            assert_eq!(error["code"], error_codes::INVALID_INPUT);
        }
        let mut wrong = request.clone();
        wrong["proposed_version"] = json!(2);
        assert_conflict(put(&hub, &wrong).await?);
        assert_eq!(counts(&hub).await?[0..2], [0, 0]);

        let (status, first) = put(&hub, &request).await?;
        assert_eq!(status, StatusCode::CREATED, "{first}");
        let expiry = 1_000 + 86_400_000;
        hub.clock.set(expiry - 1);
        hub.state.storage.collect_catalog(expiry - 1).await?;
        let inspected = plan(&hub, &source).await?;
        assert_eq!(inspected["change"], "unchanged");
        let replay = stage_request(&source, &inspected);
        assert_eq!(put(&hub, &replay).await?.1["outcome"], "unchanged");
        hub.clock.set(expiry);
        hub.state.storage.collect_catalog(expiry).await?;
        assert_eq!(counts(&hub).await?[0..2], [1, 0]);
        assert_conflict(put(&hub, &request).await?);
        assert_conflict(put(&hub, &replay).await?);
        assert_eq!(counts(&hub).await?[0..2], [1, 0]);

        let replacement = plan(&hub, &source).await?;
        assert_eq!(replacement["change"], "updated");
        assert_eq!(replacement["proposed_version"], 2);
        let stage = stage_request(&source, &replacement);
        for outcome in ["updated", "unchanged"] {
            let (status, second) = put(&hub, &stage).await?;
            assert_eq!(status, StatusCode::OK, "{second}");
            assert_eq!(second["tool_id"], first["tool_id"]);
            assert_eq!(second["tool_version"], 2);
            assert_eq!(second["outcome"], outcome);
        }
        // Equal content at N+1 cannot satisfy a lost unchanged response for N.
        assert_conflict(put(&hub, &replay).await?);
        assert_eq!(counts(&hub).await?[0..2], [1, 1]);
        hub.shutdown().await;
    }
    Ok(())
}

#[tokio::test]
async fn only_matching_upstream_credentials_are_accepted_and_versions_are_not_frozen() -> TestResult
{
    let (hub, node) = fixture(Config::default()).await?;
    let id = register(&hub).await?;
    let tool = method("jobs");
    observe(&hub, std::slice::from_ref(&tool)).await?;
    let mut credential = json!({
        "expected":{"kind":"absent"},
        "target":{"kind":"upstream","upstream_id":id},
        "secret":{"kind":"http_auth","auth":{"kind":"bearer","token":"provider-marker"}}
    });
    let (status, response) = hub
        .request_admin(Method::PUT, ACCOUNT, Some(credential.clone()))
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{response}");
    let account = &response["account"]["account_id"];
    let pin = json!({"account_id":account,"secret_version":1,"kind":"http_auth"});
    let mut source = candidate(id, &tool)?;
    source["account"] = pin.clone();
    for mode in ["none", "caller_bound", "shared_account"] {
        source["definition"]["spec"]["account_mode"] = json!(mode);
        let (status, error) = hub
            .request_admin(Method::POST, PLAN, Some(json!({"candidate":source})))
            .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    }
    source["definition"]["spec"]["shared_account_id"] = account.clone();
    let mut wrong_kind = source.clone();
    wrong_kind["account"]["kind"] = json!("secret_kv");
    let (status, error) = hub
        .request_admin(Method::POST, PLAN, Some(json!({"candidate":wrong_kind})))
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert_eq!(error["code"], error_codes::INVALID_INPUT);
    assert_eq!(error["extensions"]["path"], "/candidate/account");
    let report = plan(&hub, &source).await?;
    let request = stage_request(&source, &report);
    let managed = json!({
        "kind":"managed","account":pin,"example":{},
        "definition":{"description":"Managed HTTP","input_schema":{"type":"object"},
           "spec":{"kind":"http","method":"GET","base_url":"https://provider.invalid/mcp",
               "path_segments":[],"query":{},"headers":{},"account_id":account,
               "target_selector":{"kind":"fixed","node_ids":[node]},
               "runtime_ms":1000,"max_output_bytes":100}}
    });
    assert_conflict(
        hub.request_admin(Method::POST, PLAN, Some(json!({"candidate":managed})))
            .await?,
    );
    assert_conflict(
        put(
            &hub,
            &json!({
                "candidate":managed,"expected":{"kind":"absent"},"proposed_version":1,
                "pins":{"kind":"managed","account":pin,"node_ids":[node]}
            }),
        )
        .await?,
    );

    // A caller cannot replay a valid candidate after a concurrent rotation.
    credential["expected"] = json!({"kind":"existing","account_id":account,"secret_version":1});
    credential["secret"]["auth"]["token"] = json!("next-provider-marker");
    let rotate = hub.request_admin(Method::PUT, ACCOUNT, Some(credential));
    assert_conflict(after_mutation(&hub, put(&hub, &request), rotate).await?);
    assert_eq!(counts(&hub).await?[0..2], [0, 0]);
    source["account"]["secret_version"] = json!(2);
    let rotated = plan(&hub, &source).await?;
    assert_eq!(rotated["definition_digest"], report["definition_digest"]);
    let (status, saved) = put(&hub, &stage_request(&source, &rotated)).await?;
    assert_eq!(status, StatusCode::CREATED, "{saved}");
    assert_eq!(saved["pins"]["account"]["secret_version"], 2);
    assert!(!saved.to_string().contains("provider-marker"));
    let stored = hub
        .state
        .storage
        .read_snapshot(|conn| {
            conn.query_row(
                "SELECT account_id,definition_json FROM tool_revisions",
                [],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .map_err(StorageError::from)
        })
        .await?;
    assert_eq!(&stored.0, account);
    assert!(!stored.1.contains("provider-marker"));
    assert!(!stored.1.contains("secret_version"));
    assert_conflict(put(&hub, &request).await?);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn publication_rechecks_only_the_selected_method_after_a_concurrent_refresh() -> TestResult {
    use super::publication::{composition, publish, review, staged};

    let (hub, _) = fixture(Config::default()).await?;
    let id = register(&hub).await?;
    let jobs = method("jobs");
    let other = method("other");
    observe(&hub, std::slice::from_ref(&jobs)).await?;
    let tool = staged(&hub, &candidate(id, &jobs)?).await?;
    let mut source = composition(&tool, &["report"]);
    source["dependencies"]["selected_upstreams"] = json!([{
        "upstream_id":id, "contract_digest":jobs.contract_digest()?,
    }]);
    let (status, response) = hub
        .request_admin(
            Method::PUT,
            "/v1/upstreams/ci",
            Some(json!({
                "expected":{"kind":"existing", "upstream_id":id, "config_version":1},
                "registration_mode":"streamable_http", "url":"https://provider.invalid/mcp",
                "context_approved":true,
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::OK, "{response}");
    let first = review(&hub, &source).await?;
    let refreshed = [jobs.clone(), other.clone()];
    let (status, result) =
        after_mutation(&hub, publish(&hub, &first), observe(&hub, &refreshed)).await?;
    assert_eq!(status, StatusCode::CREATED, "{result}");
    let before = counts(&hub).await?;
    let mut changed = jobs;
    changed.output_schema = Some(json!({"type":"object","properties":{"total":{"type":"number"}}}));
    let refresh = [changed, other];
    assert_conflict(after_mutation(&hub, publish(&hub, &first), observe(&hub, &refresh)).await?);
    assert_eq!(counts(&hub).await?, before);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn upstream_candidate_returns_400_with_exact_pointers_before_409_and_fences_approval()
-> TestResult {
    use efferian_protocol::{AccountId, NodeId};

    use super::publication::{composition, publish, review, staged};

    let mut config = Config::default();
    config.max_runtime_ms = 1_000;
    let (hub, _) = fixture(config).await?;
    let missing_id = UpstreamId::new();
    let missing_node = NodeId::new();

    // 1. Structural and hub-policy authoring errors on BOTH ToolCandidate::Upstream
    //    and ToolCandidate::Managed must return 400 with exact JSON pointers BEFORE
    //    checking DB target/upstream/account existence (409).
    for (bad_candidate, expected_path) in [
        (
            json!({
                "kind": "upstream",
                "contract_digest": "a".repeat(64),
                "definition": {
                    "description": "   ",
                    "spec": {
                        "kind": "upstream_ref",
                        "upstream_id": missing_id,
                        "upstream_tool_name": "jobs",
                        "account_mode": "none",
                        "runtime_ms": 1000,
                    }
                }
            }),
            "/candidate/definition/description",
        ),
        (
            json!({
                "kind": "upstream",
                "contract_digest": "a".repeat(64),
                "definition": {
                    "spec": {
                        "kind": "upstream_ref",
                        "upstream_id": missing_id,
                        "upstream_tool_name": "jobs",
                        "account_mode": "none",
                        "runtime_ms": 0,
                    }
                }
            }),
            "/candidate/definition/spec/runtime_ms",
        ),
        (
            json!({
                "kind": "upstream",
                "contract_digest": "a".repeat(64),
                "definition": {
                    "spec": {
                        "kind": "upstream_ref",
                        "upstream_id": missing_id,
                        "upstream_tool_name": "jobs",
                        "account_mode": "none",
                        "shared_account_id": AccountId::new(),
                        "runtime_ms": 1000,
                    }
                }
            }),
            "/candidate/definition/spec/shared_account_id",
        ),
        (
            json!({
                "kind": "managed",
                "definition": {
                    "description": "Too slow",
                    "input_schema": {"type": "object"},
                    "spec": {
                        "kind": "command", "program": "/bin/echo", "cwd": "/work", "io": "text",
                        "args": [], "env": {},
                        "target_selector": {"kind": "fixed", "node_ids": [missing_node]},
                        "runtime_ms": 1500, "max_output_bytes": 1024,
                    }
                },
                "example": {},
            }),
            "/candidate/definition/spec/runtime_ms",
        ),
        (
            json!({
                "kind": "managed",
                "definition": {
                    "description": "Loopback blocked",
                    "input_schema": {"type": "object"},
                    "spec": {
                        "kind": "http", "method": "GET", "base_url": "http://127.0.0.1/api",
                        "path_segments": [], "query": {}, "headers": {},
                        "target_selector": {"kind": "fixed", "node_ids": [missing_node]},
                        "runtime_ms": 1000, "max_output_bytes": 1024,
                    }
                },
                "example": {},
            }),
            "/candidate/definition/spec/base_url",
        ),
    ] {
        let (status, problem) = hub
            .request_admin(
                Method::POST,
                PLAN,
                Some(json!({"candidate": bad_candidate})),
            )
            .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
        assert_eq!(problem["code"], error_codes::INVALID_INPUT);
        assert_eq!(problem["extensions"]["path"], expected_path, "{problem}");
    }

    // 2. context_approved=false blocks BOTH profile plan AND direct publish with 409.
    let id = register(&hub).await?;
    let jobs = method("jobs");
    observe(&hub, std::slice::from_ref(&jobs)).await?;
    let source = candidate(id, &jobs)?;
    let tool = staged(&hub, &source).await?;
    let mut comp = composition(&tool, &["jobs"]);
    comp["dependencies"]["selected_upstreams"] = json!([{
        "upstream_id": id,
        "contract_digest": jobs.contract_digest()?,
    }]);
    assert_conflict(
        hub.request_admin(
            Method::POST,
            "/v1/profiles/reports/plan",
            Some(comp.clone()),
        )
        .await?,
    );
    // Approve long enough to obtain a valid Publication, then revoke approval and direct-publish.
    let (status, _) = hub
        .request_admin(
            Method::PUT,
            "/v1/upstreams/ci",
            Some(json!({
                "expected": {"kind": "existing", "upstream_id": id, "config_version": 1},
                "registration_mode": "streamable_http",
                "url": "https://provider.invalid/mcp",
                "context_approved": true,
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::OK);
    let approved_plan = review(&hub, &comp).await?;
    let (status, _) = hub
        .request_admin(
            Method::PUT,
            "/v1/upstreams/ci",
            Some(json!({
                "expected": {"kind": "existing", "upstream_id": id, "config_version": 2},
                "registration_mode": "streamable_http",
                "url": "https://provider.invalid/mcp",
                "context_approved": false,
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::OK);
    // Bump access_revision in the publication to isolate the context_approved check itself.
    let mut unapproved_pub = approved_plan.clone();
    unapproved_pub["publication"]["access_revision"] = json!(
        unapproved_pub["publication"]["access_revision"]
            .as_u64()
            .ok_or("access_revision")?
            + 1
    );
    assert_conflict(publish(&hub, &unapproved_pub).await?);
    hub.shutdown().await;
    Ok(())
}
