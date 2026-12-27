use efferian_protocol::{EditionId, ExecutionId, GrantId, ProfileId, RequestId, ToolId};

use super::*;

fn command_definition(target_selector: Value) -> String {
    json!({
        "description": "Check node reachability",
        "input_schema": {"type": "object"},
        "spec": {
            "kind": "command",
            "program": "/bin/true",
            "args": [],
            "cwd": "/tmp",
            "env": {},
            "runtime_ms": 1_000,
            "max_output_bytes": 1_024,
            "target_selector": target_selector,
        }
    })
    .to_string()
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

    hub.hub.bridge.sessions().insert(node, 0);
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
    let previous = command_definition(json!({"kind":"fixed","node_ids":[node]}));
    let current = command_definition(json!({"kind":"fixed","node_ids":[other]}));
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
        command_definition(json!({"kind":"tag","tag":"sandbox"})),
        command_definition(json!({"kind":"fixed","node_ids":[]})),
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
