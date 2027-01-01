use std::time::Duration;

use efferian_protocol::{EditionId, ExecutionId, GrantId, ProfileId, RequestId, ToolId};
use tokio::sync::{mpsc, oneshot};

use super::*;
use crate::node_bridge::NodeLiveStatus;
use crate::test_support::send_json;

fn command_definition(target_selector: Value) -> Value {
    json!({
        "description": "Check node reachability",
        "input_schema": {"type": "object"},
        "spec": {
            "kind": "command",
            "program": "/bin/true",
            "io": "text",
            "args": [],
            "cwd": "/tmp",
            "env": {},
            "runtime_ms": 1_000,
            "max_output_bytes": 1_024,
            "target_selector": target_selector,
        }
    })
}

fn assert_resource_in_use((status, problem): (StatusCode, Value)) {
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(problem["code"], error_codes::RESOURCE_IN_USE);
}

async fn enroll(hub: &Fixture, name: &str) -> TestResult<NodeId> {
    let ticket = hub.mint(&hub.hub.admin_token, name).await?;
    let (status, reply) = hub.exchange(&ticket).await?;
    assert_eq!(status, StatusCode::OK);
    response_node(&reply)
}

#[tokio::test]
async fn delete_rechecks_grants_before_writing_and_cascades_reenrollment_tickets() -> TestResult {
    let hub = Fixture::new(Config::default()).await?;
    let node = enroll(&hub, "worker").await?;
    assert_resource_in_use(hub.delete(node).await?);
    assert_eq!(
        hub.revoke(node, &hub.hub.admin_token).await?.0,
        StatusCode::NO_CONTENT
    );
    let revision = hub.revision().await?;
    let (ticket, _) = hub.rotate(node, 10_000).await?;

    let bridge = Arc::clone(&hub.hub.bridge);
    let response = hub
        .change_after_read(hub.delete(node), move |_| {
            bridge.sessions().insert(node, 0);
            Ok(())
        })
        .await?;
    assert_resource_in_use(response);
    assert_resource_in_use(hub.delete(node).await?);
    hub.hub.bridge.sessions().remove(&node);

    let admin = hub.hub.admin_id;
    let profile = ProfileId::new();
    let grant = GrantId::new();
    let response = hub.change_after_read(hub.delete(node), move |conn| {
        conn.execute(
            "INSERT INTO profiles
                 (profile_id, slug, last_edition_id, last_version, disabled_at_ms, created_at_ms, updated_at_ms)
             VALUES (?1, 'disabled', ?2, 1, 1, 1, 1)",
            params![profile.to_string(), EditionId::new().to_string()],
        )?;
        conn.execute(
            "INSERT INTO grants
                 (grant_id, principal_id, profile_id, follow, node_id, capability, created_by, created_at_ms)
             VALUES (?1, ?2, ?3, 1, ?4, 'invoke', ?2, 1)",
            params![grant.to_string(), admin.to_string(), profile.to_string(), node.to_string()],
        )?;
        Ok(())
    }).await?;
    assert_resource_in_use(response);
    assert_resource_in_use(hub.delete(node).await?);
    assert_eq!(hub.revision().await?, revision);

    hub.write(move |conn| {
        assert_eq!(
            conn.execute(
                "DELETE FROM grants WHERE grant_id = ?1",
                [grant.to_string()]
            )?,
            1
        );
        Ok(())
    })
    .await?;
    assert_eq!(hub.delete(node).await?.0, StatusCode::NO_CONTENT);
    assert_eq!(hub.revision().await?, revision + 1);
    assert_eq!(
        hub.read(node, &hub.hub.admin_token).await?.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        hub.exchange_rotation(&ticket, node).await?.0,
        StatusCode::UNAUTHORIZED
    );
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn delete_rechecks_live_mode_and_authority_on_the_writer() -> TestResult {
    let hub = Fixture::new(Config::default()).await?;
    let node = enroll(&hub, "worker").await?;
    assert_eq!(
        hub.revoke(node, &hub.hub.admin_token).await?.0,
        StatusCode::NO_CONTENT
    );
    let before = hub.revision().await?;
    let (status, problem) = hub
        .change_after_read(hub.delete(node), |conn| {
            conn.execute("UPDATE hub_meta SET mode = 'recovery' WHERE id = 1", [])?;
            Ok(())
        })
        .await?;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(problem["code"], error_codes::ADMISSION_CLOSED);
    hub.write(|conn| {
        conn.execute("UPDATE hub_meta SET mode = 'live' WHERE id = 1", [])?;
        Ok(())
    })
    .await?;
    let (status, problem) = hub
        .change_after_read(hub.delete(node), |conn| {
            conn.execute("UPDATE auth_tokens SET withhold_sensitive = 1", [])?;
            Ok(())
        })
        .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(problem["code"], error_codes::TOKEN_NARROWED);
    assert_eq!(hub.revision().await?, before);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn delete_checks_every_retained_revision_and_keeps_terminal_execution_targets() -> TestResult
{
    let hub = Fixture::new(Config::default()).await?;
    let node = enroll(&hub, "worker").await?;
    let other = enroll(&hub, "other").await?;
    assert_eq!(
        hub.revoke(node, &hub.hub.admin_token).await?.0,
        StatusCode::NO_CONTENT
    );
    let tool = ToolId::new();
    let admin = hub.hub.admin_id;
    let previous = command_definition(json!({"kind":"fixed","node_ids":[node]})).to_string();
    let current = command_definition(json!({"kind":"fixed","node_ids":[other]})).to_string();
    hub.write(move |conn| {
        conn.execute(
            "INSERT INTO tools (tool_id, slug, kind, created_by, last_version, disabled_at_ms,
                                created_at_ms, updated_at_ms)
             VALUES (?1, 'check', 'command', ?2, 2, 1, 1, 1)",
            params![tool.to_string(), admin.to_string()],
        )?;
        conn.execute(
            "INSERT INTO tool_revisions (tool_id, version, definition_digest, input_schema_sha256,
                                         created_at_ms, stage_expires_at_ms, definition_json)
             VALUES (?1, 1, 'first', 'schema', 1, 50000, ?2),
                    (?1, 2, 'second', 'schema', 2, 50000, ?3)",
            params![tool.to_string(), previous, current],
        )?;
        Ok(())
    })
    .await?;
    assert_resource_in_use(hub.delete(node).await?);
    for invalid in [
        "{".to_owned(),
        command_definition(json!({"kind":"tag","tag":"sandbox"})).to_string(),
        command_definition(json!({"kind":"fixed","node_ids":[]})).to_string(),
    ] {
        hub.write(move |conn| {
            conn.execute(
                "UPDATE tool_revisions SET definition_json = ?1 WHERE version = 1",
                [invalid],
            )?;
            Ok(())
        })
        .await?;
        assert_resource_in_use(hub.delete(node).await?);
    }
    hub.write(move |conn| {
        conn.execute("DELETE FROM tool_revisions WHERE version = 1", [])?;
        conn.execute(
            "INSERT INTO executions
                 (execution_id, invoke_kind, origin_history_id, request_id, request_digest,
                  caller_principal_id, caller_token_id, tool_id, tool_version, public_name,
                  executor_kind, node_id, node_session_epoch, state, deadline_at_ms,
                  created_at_ms, result_expires_at_ms, expires_at_ms)
             SELECT ?1, 'tool_test', h.history_id, ?2, 'digest', t.principal_id, t.token_id,
                    ?3, 2, 'check', 'node', ?4, 1, 'running', 20000, 1, 30000, 40000
             FROM hub_meta h JOIN auth_tokens t ON t.principal_id = ?5",
            params![
                ExecutionId::new().to_string(),
                RequestId::new().to_string(),
                tool.to_string(),
                node.to_string(),
                admin.to_string()
            ],
        )?;
        Ok(())
    })
    .await?;
    assert_resource_in_use(hub.delete(node).await?);
    hub.write(|conn| {
        conn.execute(
            "UPDATE executions SET state = 'succeeded', finished_at_ms = 9",
            [],
        )?;
        Ok(())
    })
    .await?;
    assert_resource_in_use(hub.delete(node).await?);
    hub.write(|conn| {
        conn.execute("DELETE FROM executions", [])?;
        Ok(())
    })
    .await?;
    assert_eq!(hub.delete(node).await?.0, StatusCode::NO_CONTENT);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn delete_scans_a_populated_catalog_only_in_the_read_pool() -> TestResult {
    let hub = Fixture::new(Config::default()).await?;
    let free = enroll(&hub, "free").await?;
    let retained = enroll(&hub, "retained").await?;
    let other = enroll(&hub, "other").await?;
    let admin = hub.hub.admin_id;
    let earlier = command_definition(json!({"kind":"fixed","node_ids":[other]}));
    let last = command_definition(json!({"kind":"fixed","node_ids":[retained]}));
    hub.write(move |conn| {
        let tool = ToolId::new().to_string();
        conn.execute(
            "INSERT INTO tools (tool_id, slug, kind, created_by, last_version,
                                created_at_ms, updated_at_ms)
             VALUES (?1, 'check', 'command', ?2, 1024, 1, 1)",
            params![tool, admin.to_string()],
        )?;
        let inserted = conn.execute(
            "WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seq WHERE n<1024)
             INSERT INTO tool_revisions (tool_id, version, definition_digest, input_schema_sha256,
                                         created_at_ms, stage_expires_at_ms, definition_json)
             SELECT ?1, n, 'digest', 'schema', 1, 50000,
                    CASE WHEN n = 1024 THEN ?3 ELSE ?2 END FROM seq",
            params![tool, earlier.to_string(), last.to_string()],
        )?;
        assert_eq!(inserted, 1024);

        // Only the writer sees this shadow view. A second catalog scan there
        // would see a malformed revision and incorrectly reject the free node.
        conn.execute_batch("CREATE TEMP VIEW tool_revisions AS SELECT '{' AS definition_json")?;
        Ok(())
    })
    .await?;
    for id in [free, retained] {
        assert_eq!(
            hub.revoke(id, &hub.hub.admin_token).await?.0,
            StatusCode::NO_CONTENT
        );
    }
    assert_eq!(hub.delete(free).await?.0, StatusCode::NO_CONTENT);
    assert_resource_in_use(hub.delete(retained).await?);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn delete_retries_stale_snapshots_but_bounds_catalog_scans() -> TestResult {
    let hub = Fixture::new(Config::default()).await?;
    let node = enroll(&hub, "worker").await?;
    assert_eq!(
        hub.revoke(node, &hub.hub.admin_token).await?.0,
        StatusCode::NO_CONTENT
    );
    let before = hub.revision().await?;
    let change = |conn: &Connection| crate::storage::bump_access_revision(conn, 10_000).map(|_| ());
    let (status, problem) = {
        let storage = &hub.hub.state.storage;
        let mut delete = std::pin::pin!(hub.delete(node));
        for _ in 0..3 {
            let (release, paused) = pause_writer(storage).await?;
            let mut write = std::pin::pin!(hub.write(change));
            assert!(futures_util::poll!(write.as_mut()).is_pending());
            tokio::select! {
                _ = &mut delete => return Err("delete did not recheck after invalidation".into()),
                ready = wait_for_queue(storage, 2) => ready?,
            }
            release.send(()).map_err(|()| "writer dropped the pause")?;
            paused.await?;
            write.await?;
        }
        delete.await?
    };
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(problem["code"], error_codes::OVERLOADED);
    assert_eq!(problem["retryable"], true);
    assert_eq!(hub.revision().await?, before + 3);

    // One unrelated change allows the next snapshot to succeed.
    let (status, _) = hub.change_after_read(hub.delete(node), change).await?;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(hub.revision().await?, before + 5);
    hub.shutdown().await;
    Ok(())
}

// Pause one read snapshot after it observed a revoked registration. Other
// requests keep using the normal bridge and real writer.
struct ReadBarrier(mpsc::Sender<oneshot::Sender<()>>);

impl NodeDispatcher for ReadBarrier {
    fn live_status(&self, _: NodeId) -> NodeLiveStatus {
        let (resume, paused) = oneshot::channel();
        if self.0.try_send(resume).is_ok() {
            let _ = paused.blocking_recv();
        }
        NodeLiveStatus::Offline
    }

    fn online_nodes_count(&self) -> usize {
        0
    }

    fn close_session(&self, _: NodeId, _: u64, _: BridgeCloseReason) {}
}

#[tokio::test]
async fn reenroll_stage_and_revoke_at_same_timestamp_invalidates_delete() -> TestResult {
    let hub = Fixture::new(Config::default()).await?;
    let node = enroll(&hub, "worker").await?;
    let token = &hub.hub.admin_token;
    assert_eq!(hub.revoke(node, token).await?.0, StatusCode::NO_CONTENT);
    let (ticket, _) = hub.rotate(node, 10_000).await?;
    let before = hub.revision().await?;
    let (pause, mut barrier) = mpsc::channel(1);
    let mut state = hub.hub.state.clone();
    state.bridge = Arc::new(ReadBarrier(pause));
    let router = crate::http::router(state.clone(), 8080)?;
    let path = format!("/v1/nodes/{node}");
    let response = tokio::time::timeout(Duration::from_secs(10), async {
        let mut delete = std::pin::pin!(send_json(
            &state,
            &router,
            Method::DELETE,
            &path,
            token,
            None,
        ));
        let resume = tokio::select! {
            _ = &mut delete => return Err("delete skipped the read snapshot".into()),
            resume = barrier.recv() => resume.ok_or("read snapshot stopped")?,
        };
        drop(barrier);
        assert_eq!(
            hub.exchange_rotation(&ticket, node).await?.0,
            StatusCode::OK
        );
        let candidate = json!({
            "kind":"managed",
            "definition": command_definition(json!({"kind":"fixed","node_ids":[node]})),
            "example": {}
        });
        let (status, plan) = hub
            .hub
            .request_admin(
                Method::POST,
                "/v1/tools/rebound/plan",
                Some(json!({"candidate":candidate})),
            )
            .await?;
        assert_eq!(status, StatusCode::OK, "{plan}");
        let (status, staged) = hub
            .hub
            .request_admin(
                Method::PUT,
                "/v1/tools/rebound",
                Some(json!({
                    "candidate":candidate,
                    "expected":plan["expected"],
                    "proposed_version":plan["proposed_version"], "pins":plan["pins"],
                })),
            )
            .await?;
        assert_eq!(status, StatusCode::CREATED, "{staged}");
        assert_eq!(hub.revoke(node, token).await?.0, StatusCode::NO_CONTENT);
        resume.send(()).map_err(|()| "read snapshot disappeared")?;
        delete.await
    })
    .await??;

    assert_resource_in_use(response);
    assert_eq!(hub.revision().await?, before + 2);
    let (status, info) = hub.read(node, token).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(info["revoked_at_ms"], 10_000);
    assert_resource_in_use(hub.delete(node).await?);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn delete_allows_upstream_ref_revisions_and_fails_closed_on_stringified_selector()
-> TestResult {
    let hub = Fixture::new(Config::default()).await?;
    let free = enroll(&hub, "free").await?;
    let other = enroll(&hub, "other").await?;
    let admin = hub.hub.admin_id;
    let upstream_tool = ToolId::new().to_string();
    let upstream_id_typed = efferian_protocol::UpstreamId::new();
    let upstream_id = upstream_id_typed.to_string();
    let discovered = efferian_protocol::DiscoveredUpstreamTool {
        name: "ping".into(),
        description: Some("External upstream tool".into()),
        input_schema: json!({"type": "object"}),
        output_schema: Some(json!({"type": "object"})),
        annotations: None,
    };
    let frozen_upstream = efferian_protocol::ToolDefinition {
        description: Some("Local description".into()),
        input_schema: None,
        annotations: None,
        spec: efferian_protocol::ToolSpec::UpstreamRef {
            upstream_id: upstream_id_typed,
            upstream_tool_name: "ping".into(),
            account_mode: efferian_protocol::UpstreamAccountMode::None,
            shared_account_id: None,
            runtime_ms: 1_000,
        },
    }
    .freeze_revision(
        Some((upstream_id_typed, &discovered)),
        300_000,
        300_000,
        &efferian_protocol::EgressPolicy::default(),
    )
    .map_err(|issue| issue.error)?;
    let frozen_json = String::from_utf8(frozen_upstream.canonical_bytes()?)?;
    let frozen_digest = frozen_upstream.definition_digest()?;
    let contract_digest = discovered.contract_digest()?;
    hub.write(move |conn| {
        conn.execute(
            "INSERT INTO upstreams (upstream_id, slug, url, registration_mode, created_at_ms, updated_at_ms)
             VALUES (?1, 'ext', 'https://example.com/mcp', 'streamable_http', 1, 1)",
            params![upstream_id],
        )?;
        conn.execute(
            "INSERT INTO tools (tool_id, slug, kind, created_by, last_version, created_at_ms, updated_at_ms)
             VALUES (?1, 'ext-ping', 'upstream_ref', ?2, 1, 1, 1)",
            params![upstream_tool, admin.to_string()],
        )?;
        conn.execute(
            "INSERT INTO tool_revisions (tool_id, version, definition_digest, input_schema_sha256,
                                         upstream_id, contract_digest, created_at_ms, stage_expires_at_ms, definition_json)
             VALUES (?1, 1, ?2, ?3, ?4, ?5, 1, 50000, ?6)",
            params![
                upstream_tool,
                frozen_digest,
                frozen_upstream.input_schema_sha256(),
                upstream_id,
                contract_digest,
                frozen_json
            ],
        )?;
        Ok(())
    })
    .await?;

    assert_eq!(
        hub.revoke(free, &hub.hub.admin_token).await?.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(hub.delete(free).await?.0, StatusCode::NO_CONTENT);

    // A corrupted stringified JSON `target_selector` (JSON string rather than
    // object) must NOT be unquoted by SQLite and must fail closed with 409.
    let bad_tool = ToolId::new().to_string();
    let stringified = json!({
        "description": "Corrupt",
        "spec": {
            "kind": "command",
            "target_selector": json!({"kind": "fixed", "node_ids": [NodeId::new()]}).to_string()
        }
    });
    let bad_tool_delete = bad_tool.clone();
    hub.write(move |conn| {
        conn.execute(
            "INSERT INTO tools (tool_id, slug, kind, created_by, last_version, created_at_ms, updated_at_ms)
             VALUES (?1, 'corrupt', 'command', ?2, 1, 1, 1)",
            params![bad_tool, admin.to_string()],
        )?;
        conn.execute(
            "INSERT INTO tool_revisions (tool_id, version, definition_digest, input_schema_sha256,
                                         created_at_ms, stage_expires_at_ms, definition_json)
             VALUES (?1, 1, 'digest', 'schema', 1, 50000, ?2)",
            params![bad_tool, stringified.to_string()],
        )?;
        Ok(())
    })
    .await?;
    assert_eq!(
        hub.revoke(other, &hub.hub.admin_token).await?.0,
        StatusCode::NO_CONTENT
    );
    assert_resource_in_use(hub.delete(other).await?);

    // Corrupted revisions (numeric `spec.kind` even alongside another node's
    // valid selector, duplicate `target_selector` or `spec` hiding the target
    // node in the second key, and invalid UTF-8 bytes in `definition_json`)
    // must all fail closed with 409 `resource_in_use`, never 204 or 500.
    let unrelated = NodeId::new();
    let corrupt_payloads: Vec<Vec<u8>> = vec![
        json!({
            "description": "Corrupt kind with valid other selector",
            "spec": {
                "kind": 123,
                "target_selector": {"kind": "fixed", "node_ids": [unrelated]}
            }
        })
        .to_string()
        .into_bytes(),
        format!(
            r#"{{"spec":{{"kind":"command","target_selector":{{"kind":"fixed","node_ids":["{unrelated}"]}},"target_selector":{{"kind":"fixed","node_ids":["{other}"]}}}}}}"#
        )
        .into_bytes(),
        format!(
            r#"{{"spec":{{"kind":"command","target_selector":{{"kind":"fixed","node_ids":["{unrelated}"]}}}},"spec":{{"kind":"command","target_selector":{{"kind":"fixed","node_ids":["{other}"]}}}}}}"#
        )
        .into_bytes(),
        b"{\"spec\":{\"kind\":\"\xff\",\"target_selector\":{\"kind\":\"fixed\",\"node_ids\":[]}}}"
            .to_vec(),
    ];
    for (idx, payload) in corrupt_payloads.into_iter().enumerate() {
        let tool_id = bad_tool_delete.clone();
        hub.write(move |conn| {
            conn.execute(
                "UPDATE tool_revisions SET definition_json = CAST(?1 AS TEXT) WHERE tool_id = ?2",
                params![payload, tool_id],
            )?;
            Ok(())
        })
        .await?;
        let resp = hub.delete(other).await?;
        assert_eq!(
            resp.0,
            StatusCode::CONFLICT,
            "corrupt revision case {idx} must return 409, got {:?}",
            resp
        );
        assert_resource_in_use(resp);
    }
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn delete_paginates_by_bytes_rejects_oversized_and_retries_mid_scan_drift() -> TestResult {
    let hub = Fixture::new(Config::default()).await?;
    let target = enroll(&hub, "target-node").await?;
    let other = enroll(&hub, "other-node").await?;
    let admin = hub.hub.admin_id;
    let pad = "p".repeat(200 * 1024);

    // 1. Insert 4 x ~200 KiB revisions (800 KiB total > 512 KiB PAGE_BYTES),
    //    with the boundary 3rd row (i == 2, where 600 KiB > 512 KiB triggers
    //    the page break) referencing `target`, proving boundary rows are never
    //    skipped across PAGE_BYTES page breaks.
    let tool_ids: Vec<String> = (0..4).map(|_| ToolId::new().to_string()).collect();
    let tids = tool_ids.clone();
    hub.write(move |conn| {
        for (i, tid) in tids.iter().enumerate() {
            let node = if i == 2 { target } else { other };
            let def = json!({
                "description": pad,
                "spec": {
                    "kind": "command",
                    "target_selector": {"kind": "fixed", "node_ids": [node]},
                }
            });
            conn.execute(
                "INSERT INTO tools (tool_id, slug, kind, created_by, last_version, created_at_ms, updated_at_ms)
                 VALUES (?1, ?2, 'command', ?3, 1, 1, 1)",
                params![tid, format!("big-ref-{i}"), admin.to_string()],
            )?;
            conn.execute(
                "INSERT INTO tool_revisions (tool_id, version, definition_digest, input_schema_sha256,
                                             created_at_ms, stage_expires_at_ms, definition_json)
                 VALUES (?1, 1, 'digest', 'schema', 1, 50000, ?2)",
                params![tid, def.to_string()],
            )?;
        }
        Ok(())
    })
    .await?;
    assert_eq!(
        hub.revoke(target, &hub.hub.admin_token).await?.0,
        StatusCode::NO_CONTENT
    );
    assert_resource_in_use(hub.delete(target).await?);

    // 2. Oversized `definition_json` (> MAX_TOOL_DEFINITION_BYTES) must return
    //    NULL from SQL guard and fail closed with 409 `resource_in_use`.
    let oversized_tid = tool_ids[2].clone();
    hub.write(move |conn| {
        let huge = json!({
            "description": "x".repeat(efferian_protocol::MAX_TOOL_DEFINITION_BYTES + 128),
            "spec": {
                "kind": "command",
                "target_selector": {"kind": "fixed", "node_ids": [other]},
            }
        });
        conn.execute(
            "UPDATE tool_revisions SET definition_json = ?1 WHERE tool_id = ?2",
            params![huge.to_string(), oversized_tid],
        )?;
        Ok(())
    })
    .await?;
    assert_resource_in_use(hub.delete(target).await?);

    // 3. Replace the boundary 3rd revision with a valid 200 KiB revision targeting
    //    `other`, then trigger mid-pagination `access_revision` drift while
    //    `delete_node` holds `catalog_reads` and waits on `cpu_offload` for page 1;
    //    it must retry, return 204, and release `catalog_reads`.
    let valid_tid = tool_ids[2].clone();
    hub.write(move |conn| {
        let valid = json!({
            "description": "y".repeat(200 * 1024),
            "spec": {
                "kind": "command",
                "target_selector": {"kind": "fixed", "node_ids": [other]},
            }
        });
        conn.execute(
            "UPDATE tool_revisions SET definition_json = ?1 WHERE tool_id = ?2",
            params![valid.to_string(), valid_tid],
        )?;
        Ok(())
    })
    .await?;

    let initial_reads = hub.hub.state.catalog_reads.available_permits();
    let cpu_total = hub.hub.state.cpu_offload.available_permits();
    let cpu_held = std::sync::Arc::clone(&hub.hub.state.cpu_offload)
        .acquire_many_owned(cpu_total as u32)
        .await?;
    let mut del_fut = Box::pin(hub.delete(target));
    tokio::select! {
        res = &mut del_fut => return Err(format!("delete finished early: {res:?}").into()),
        res = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while hub.hub.state.cpu_offload_waiters() < 1 {
                tokio::task::yield_now().await;
            }
        }) => res?,
    }
    assert_eq!(
        hub.hub.state.catalog_reads.available_permits(),
        initial_reads - 1
    );
    hub.hub
        .state
        .storage
        .execute_work(64, |tx| {
            tx.bump_access_revision()?;
            Ok::<_, crate::storage::WriteTxError<crate::http::ApiError>>(())
        })
        .await?;
    drop(cpu_held);
    let (status, body) = del_fut.await?;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert_eq!(
        hub.hub.state.catalog_reads.available_permits(),
        initial_reads
    );

    hub.shutdown().await;
    Ok(())
}
