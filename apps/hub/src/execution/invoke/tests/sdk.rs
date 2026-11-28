mod apply;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use efferian_client::{
    AccountBindingPut, AccountPut, AccountScope, ApiToken, Cancellation, ClientError,
    DiscoverSelection, ExecutionReadQuery, GrantOutcome, HubClient, Invocation, MintEnrollment,
    MintReenrollment, MintToken, Outcome, PrincipalPut, PrincipalRef, ProfileInvokeRequest,
    ProfilePut, PutGrant, PutUpstream, ResultAccess,
};
use efferian_protocol::{
    AccountId, AccountSecretPayload, Capability, DiscoveredUpstreamTool, DiscoveryMode, EventKind,
    EventStreamFrame, ExecuteResPayload, ExecutionMode, ExecutionState, GrantScope, HttpAuthSecret,
    HubId, PrincipalId, PrincipalKind, ProfileToolBinding, RequestId, SecretString, StoredResult,
    TerminalExecutionState, ToolDefinition, ToolSpec, UpstreamAccountMode, UpstreamId, error_codes,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::{managed_fixture, publish, put_tool};
use crate::config::Config;
use crate::execution::results::apply_node_result;
use crate::storage::{ReceiptOutcome, StorageError};
use crate::test_support::{TestHub, TestResult};
use crate::upstream_dispatch::{
    DiscoverUpstream, DispatchFuture, InvokeUpstream, UpstreamCancellation, UpstreamDispatchError,
    UpstreamDispatcher,
};

const TEST_TIMEOUT: Duration = Duration::from_secs(5);

struct SdkFixture {
    hub: TestHub,
    url: String,
    admin: HubClient,
    stop: oneshot::Sender<()>,
    serving: JoinHandle<std::io::Result<()>>,
}

impl SdkFixture {
    async fn serve(hub: TestHub) -> TestResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let url = format!("http://{addr}");
        let admin = HubClient::builder(&url)
            .hub_id(*hub.state.storage.hub_id())
            .build()?
            .with_api_token(ApiToken::new(hub.admin_token.clone())?);
        let router = crate::http::router(hub.state.clone(), addr.port())?;
        let (stop, shutdown) = oneshot::channel();
        let serving = tokio::spawn(crate::http_transport::serve(listener, router, 64, async {
            let _ = shutdown.await;
        }));
        Ok(Self {
            hub,
            url,
            admin,
            stop,
            serving,
        })
    }

    async fn shutdown(self) -> TestResult {
        self.hub.state.execution.stop();
        let _ = self.stop.send(());
        timeout(TEST_TIMEOUT, self.serving).await???;
        self.hub.shutdown().await;
        Ok(())
    }
}

fn mint(principal_id: PrincipalId) -> MintToken {
    MintToken {
        principal_id,
        label: "sdk-fixture".to_owned(),
        max_capability: None,
        allowed_profiles: None,
        allowed_nodes: None,
        withhold_sensitive: None,
        expires_at_ms: None,
    }
}

fn check_problem(error: ClientError, status: u16, code: &str) -> TestResult {
    assert_eq!(error.status().map(|status| status.as_u16()), Some(status));
    let problem = error.problem().ok_or("expected typed Hub ProblemDetails")?;
    assert_eq!(problem.status, status);
    assert_eq!(problem.code, code);
    Ok(())
}

#[tokio::test]
async fn sdk_orchestrator_can_provision_and_retire_a_scoped_agent_and_node() -> TestResult {
    let now = RequestId::new().timestamp_ms();
    let hub = TestHub::start("sdk-orchestrator", Config::default(), now).await?;
    let fixture = SdkFixture::serve(hub).await?;
    let admin = &fixture.admin;
    let hub_id = *fixture.hub.state.storage.hub_id();
    assert_eq!(admin.info().await?.hub_id, hub_id);
    let wrong_pin = HubClient::builder(&fixture.url)
        .hub_id(HubId::new())
        .build()?;
    let error = wrong_pin
        .info()
        .await
        .err()
        .ok_or("unexpected info success with a different pin")?;
    check_problem(error, 409, error_codes::HUB_IDENTITY_MISMATCH)?;

    let profile = admin
        .put_profile(
            "builds",
            &ProfilePut {
                discovery_mode: DiscoveryMode::Full,
                bindings: Vec::new(),
            },
        )
        .await?
        .profile
        .summary
        .profile_id;
    let manager = admin
        .put_principal(
            "manager",
            &PrincipalPut {
                kind: Some(PrincipalKind::Service),
                is_orchestrator: Some(true),
                allowed_node_tags: Some(vec!["build".to_owned()]),
                ..Default::default()
            },
        )
        .await?
        .principal
        .principal_id;
    admin
        .put_grant(&PutGrant {
            principal_id: manager,
            scope: GrantScope::Profile(profile),
            capability: Capability::Invoke,
        })
        .await?;
    let orchestrator = admin.with_api_token(admin.mint_token(&mint(manager)).await?.token);
    assert_eq!(orchestrator.me().await?.principal.principal_id, manager);

    let error = orchestrator
        .mint_enrollment(&MintEnrollment {
            target_node_name: "outside-fleet".to_owned(),
            tags: Some(vec!["outside".to_owned()]),
            ttl_ms: Some(30_000),
        })
        .await
        .err()
        .ok_or("enrollment allowed a tag outside the service's fleet")?;
    check_problem(error, 403, error_codes::NODE_TAG_NOT_ALLOWED)?;
    let foreign_ticket = admin
        .mint_enrollment(&MintEnrollment {
            target_node_name: "foreign-node".to_owned(),
            tags: Some(vec!["build".to_owned()]),
            ttl_ms: Some(30_000),
        })
        .await?;
    let foreign = admin
        .exchange_enrollment(&foreign_ticket.enrollment_token)
        .await?;
    let error = orchestrator
        .get_node(foreign.node_id)
        .await
        .err()
        .ok_or("orchestrator read a node from another fleet")?;
    check_problem(error, 403, error_codes::FORBIDDEN)?;
    // Revoke first so a different authorization path cannot hide the
    // ownership check behind the requirement to revoke before deleting.
    admin.revoke_node(foreign.node_id).await?;
    let error = orchestrator
        .delete_node(foreign.node_id)
        .await
        .err()
        .ok_or("orchestrator deleted a revoked node from another fleet")?;
    check_problem(error, 403, error_codes::FORBIDDEN)?;
    assert!(
        admin
            .get_node(foreign.node_id)
            .await?
            .revoked_at_ms
            .is_some()
    );

    let issued = orchestrator
        .mint_enrollment(&MintEnrollment {
            target_node_name: "build-node".to_owned(),
            tags: Some(vec!["build".to_owned()]),
            ttl_ms: Some(30_000),
        })
        .await?;
    let node = orchestrator
        .exchange_enrollment(&issued.enrollment_token)
        .await?;
    assert_eq!(node.hub_id, hub_id);
    let error = orchestrator
        .exchange_enrollment(&issued.enrollment_token)
        .await
        .err()
        .ok_or("enrollment ticket was reusable")?;
    check_problem(error, 401, error_codes::UNAUTHENTICATED)?;
    let summary = orchestrator.get_node(node.node_id).await?;
    assert_eq!(summary.managed_by_principal_id, Some(manager));
    assert_eq!(summary.tags, ["build"]);

    let error = orchestrator
        .mint_reenrollment(node.node_id, &MintReenrollment { ttl_ms: None })
        .await
        .err()
        .ok_or("operator-only enrollment rotation was granted to a service")?;
    check_problem(error, 403, error_codes::ADMIN_HUMAN_REQUIRED)?;
    let ticket = admin
        .mint_reenrollment(node.node_id, &MintReenrollment { ttl_ms: None })
        .await?;
    let rotated = orchestrator
        .exchange_enrollment(&ticket.enrollment_token)
        .await?;
    assert_eq!(rotated.node_id, node.node_id);
    let error = orchestrator
        .bridge_connect(&node.node_token)
        .await
        .err()
        .ok_or("bridge accepted revoked node credential")?;
    check_problem(error, 401, error_codes::UNAUTHENTICATED)?;
    let error = orchestrator
        .bridge_connect(&rotated.node_token)
        .await
        .err()
        .ok_or("offline bridge accepted a connection")?;
    check_problem(error, 503, error_codes::OVERLOADED)?;

    let agent = orchestrator
        .put_principal("transient-agent", &PrincipalPut::default())
        .await?
        .principal;
    assert_eq!(agent.managed_by_principal_id, Some(manager));
    assert_eq!(agent.owner_principal_id, None);
    assert_eq!(agent.kind, PrincipalKind::Agent);
    let grant = orchestrator
        .put_grant(&PutGrant {
            principal_id: agent.principal_id,
            scope: GrantScope::Profile(profile),
            capability: Capability::Invoke,
        })
        .await?;
    assert_eq!(grant.outcome, GrantOutcome::Created);

    let issued = orchestrator
        .mint_token(&MintToken {
            max_capability: Some(Capability::Invoke),
            allowed_profiles: Some(vec![profile]),
            allowed_nodes: Some(vec![node.node_id]),
            withhold_sensitive: Some(true),
            expires_at_ms: Some(now + 60_000),
            ..mint(agent.principal_id)
        })
        .await?;
    let client = admin.with_api_token(issued.token);
    let identity = client.me().await?;
    assert_eq!(identity.principal.principal_id, agent.principal_id);
    assert_eq!(identity.token_scope.token_id, issued.token_id);
    assert_eq!(identity.token_scope.expires_at_ms, Some(now + 60_000));
    assert!(identity.token_scope.withhold_sensitive);
    assert!(
        identity
            .token_scope
            .allowed_nodes
            .is_some_and(|ids| ids.into_iter().eq([node.node_id]))
    );

    orchestrator.revoke_token(issued.token_id).await?;
    let error = client
        .me()
        .await
        .err()
        .ok_or("delegated token remained active after revocation")?;
    check_problem(error, 401, error_codes::UNAUTHENTICATED)?;
    orchestrator.delete_grant(grant.grant.grant_id).await?;
    orchestrator.disable_principal(agent.principal_id).await?;
    orchestrator.revoke_node(node.node_id).await?;
    orchestrator.delete_node(node.node_id).await?;
    let error = admin
        .get_node(node.node_id)
        .await
        .err()
        .ok_or("owned node remained after deletion")?;
    check_problem(error, 404, error_codes::NOT_FOUND)?;
    fixture.shutdown().await
}

#[derive(Default)]
struct CallerCredentials {
    invocations: Mutex<Vec<(AccountId, HttpAuthSecret)>>,
    discoveries: Mutex<Vec<(UpstreamId, Option<AccountId>)>>,
}

impl UpstreamDispatcher for CallerCredentials {
    fn discover(
        &self,
        request: DiscoverUpstream,
    ) -> DispatchFuture<'_, Result<Vec<DiscoveredUpstreamTool>, UpstreamDispatchError>> {
        Box::pin(async move {
            self.discoveries
                .lock()
                .map_err(|_| UpstreamDispatchError::Unavailable)?
                .push((
                    request.upstream_id,
                    request.auth.map(|auth| auth.account_id),
                ));
            if request.url.ends_with("/empty") {
                return Ok(Vec::new());
            }
            Ok(vec![DiscoveredUpstreamTool {
                upstream_id: request.upstream_id,
                tool_name: "echo".to_owned(),
                description: None,
                input_schema: json!({"type": "object"}),
                annotations: None,
            }])
        })
    }

    fn invoke(
        &self,
        request: InvokeUpstream,
        _: UpstreamCancellation,
    ) -> DispatchFuture<'_, Result<Bytes, UpstreamDispatchError>> {
        Box::pin(async move {
            let auth = request.auth.ok_or(UpstreamDispatchError::AuthFailed)?;
            self.invocations
                .lock()
                .map_err(|_| UpstreamDispatchError::Unavailable)?
                .push((auth.account_id, auth.secret));
            Ok(Bytes::from_static(
                br#"{"content":[],"structuredContent":null,"isError":true}"#,
            ))
        })
    }
}

fn account(upstream_id: UpstreamId, secret: &str) -> AccountPut {
    AccountPut {
        upstream_id: Some(upstream_id),
        secret: AccountSecretPayload::HttpAuth {
            auth: HttpAuthSecret::Bearer {
                token: SecretString::new(secret),
            },
        },
    }
}

async fn member(
    admin: &HubClient,
    name: &str,
    scope: GrantScope,
) -> TestResult<(PrincipalId, HubClient)> {
    let principal = admin
        .put_principal(
            name,
            &PrincipalPut {
                kind: Some(PrincipalKind::Member),
                ..Default::default()
            },
        )
        .await?
        .principal
        .principal_id;
    admin
        .put_grant(&PutGrant {
            principal_id: principal,
            scope,
            capability: Capability::Invoke,
        })
        .await?;
    let token = admin.mint_token(&mint(principal)).await?.token;
    Ok((principal, admin.with_api_token(token)))
}

fn invoke(public_name: &str, wait_ms: u32) -> ProfileInvokeRequest {
    ProfileInvokeRequest {
        public_name: public_name.to_owned(),
        arguments: None,
        target: None,
        request_id: Some(RequestId::new()),
        wait_ms: Some(wait_ms),
    }
}

#[tokio::test]
async fn sdk_member_credentials_remain_isolated_and_upserts_do_not_create_revisions() -> TestResult
{
    let remote = Arc::new(CallerCredentials::default());
    let hub = TestHub::start_with_dispatchers(
        "sdk-member",
        Config::default(),
        RequestId::new().timestamp_ms(),
        None,
        remote.clone(),
    )
    .await?;
    let fixture = SdkFixture::serve(hub).await?;
    let admin = &fixture.admin;
    let upstream = admin
        .put_upstream(
            "remote",
            &PutUpstream {
                url: "https://example.com/mcp".to_owned(),
                headers: None,
            },
        )
        .await?;
    assert_eq!(upstream.outcome, Outcome::Created);
    let upstream_id = upstream.upstream.upstream_id;
    let discovery = admin
        .discover_upstream("remote", &DiscoverSelection::Bound {})
        .await?;
    assert_eq!(discovery.discovered_tool_count, 1);

    let tool = ToolDefinition {
        description: None,
        input_schema: None,
        annotations: None,
        spec: ToolSpec::UpstreamRef {
            upstream_id,
            upstream_tool_name: "echo".to_owned(),
            account_mode: UpstreamAccountMode::CallerBound,
            shared_account_id: None,
            runtime_ms: 60_000,
        },
    };
    let created = admin.put_tool("echo", &tool).await?;
    assert_eq!(created.outcome, Outcome::Created);
    let profile = ProfilePut {
        discovery_mode: DiscoveryMode::Full,
        bindings: vec![ProfileToolBinding {
            public_name: "echo".to_owned(),
            description_override: None,
            tool_id: created.tool.summary.tool_id,
            tool_version: created.tool.summary.current_version,
            fixed_node_id: None,
            curated_featured: false,
            execution_mode: ExecutionMode::Auto,
            inline_wait_ms: None,
        }],
    };
    assert_eq!(
        admin.put_profile("calls", &profile).await?.outcome,
        Outcome::Created
    );
    let published = admin.publish_profile("calls").await?;
    assert_eq!(published.outcome, Outcome::Created);
    let scope = GrantScope::Profile(published.edition.profile_id);

    let (alice_principal, alice) = member(admin, "alice", scope).await?;
    let (bob_principal, bob) = member(admin, "bob", scope).await?;
    let mut account_ids = Vec::new();
    for (client, principal, secret) in [
        (&alice, alice_principal, "fixture-alice"),
        (&bob, bob_principal, "fixture-bob"),
    ] {
        let identity = client.me().await?;
        assert_eq!(identity.principal.principal_id, principal);
        let [upstream] = identity.caller_bound_upstreams.as_slice() else {
            return Err("expected one caller-bound upstream".into());
        };
        assert_eq!(upstream.slug, "remote");
        assert_eq!(upstream.upstream_id, upstream_id);
        let slug = upstream.upstream_id.to_string();
        let scope = AccountScope::default();
        let input = account(upstream.upstream_id, secret);
        let first = client.put_account(&slug, &scope, &input).await?;
        assert_eq!(first.outcome, Outcome::Created);
        assert_eq!(first.account.owner_principal_id, principal);
        let duplicate = client.put_account(&slug, &scope, &input).await?;
        assert_eq!(duplicate.outcome, Outcome::Unchanged);
        assert_eq!(duplicate.account.secret_version, 1);
        let id = first.account.account_id;
        account_ids.push(id);
        let request = AccountBindingPut::ById { account_id: id };
        let binding = client
            .put_account_binding(PrincipalRef::Me, "remote", &request)
            .await?;
        assert_eq!(binding.outcome, Outcome::Created);
        assert_eq!(binding.binding.account_id, id);

        let call = client
            .invoke_profile("calls", &invoke("echo", 5_000))
            .await?;
        let Invocation::Finished(finished) = call else {
            return Err("expected terminal upstream execution".into());
        };
        assert_eq!(finished.fields.state, ExecutionState::Succeeded);
        assert_eq!(finished.result_access, ResultAccess::Available);
        match finished.result.as_ref() {
            Some(StoredResult::UpstreamMcp { result }) => {
                assert_eq!(result.is_error, Some(true));
                assert_eq!(result.structured_content, Some(Value::Null));
            }
            _ => return Err("missing MCP result".into()),
        }
        let restricted = admin
            .mint_token(&MintToken {
                withhold_sensitive: Some(true),
                ..mint(principal)
            })
            .await?;
        let view = client
            .with_api_token(restricted.token)
            .get_execution(
                finished.fields.execution_id,
                &ExecutionReadQuery {
                    wait_ms: None,
                    sensitive: Some(true),
                },
            )
            .await?;
        assert_eq!(view.result_access, ResultAccess::Denied);
        assert!(view.result.is_none());
    }
    assert_ne!(account_ids[0], account_ids[1]);
    for id in [account_ids[0], AccountId::new()] {
        let error = bob
            .put_account_binding(
                PrincipalRef::Me,
                "remote",
                &AccountBindingPut::ById { account_id: id },
            )
            .await
            .err()
            .ok_or("foreign or missing account could be bound")?;
        check_problem(error, 403, error_codes::FORBIDDEN)?;
    }

    let before = catalog_versions(&fixture.hub).await?;
    assert_eq!(before, (1, 1, vec![1, 1]));
    assert_eq!(
        admin.put_tool("echo", &tool).await?.outcome,
        Outcome::Unchanged
    );
    assert_eq!(
        admin.put_profile("calls", &profile).await?.outcome,
        Outcome::Unchanged
    );
    assert_eq!(
        admin.publish_profile("calls").await?.outcome,
        Outcome::Unchanged
    );
    assert_eq!(catalog_versions(&fixture.hub).await?, before);

    bob.delete_account_binding(PrincipalRef::Me, "remote")
        .await?;
    bob.delete_account(&upstream_id.to_string(), &AccountScope::default())
        .await?;
    let error = bob
        .invoke_profile("calls", &invoke("echo", 5_000))
        .await
        .err()
        .ok_or("an unbound caller could still invoke the upstream")?;
    assert_eq!(
        error
            .problem()
            .and_then(|problem| problem.extensions.get("upstream_slug")),
        Some(&json!("remote"))
    );
    check_problem(error, 403, error_codes::ACCOUNT_NOT_BOUND)?;
    assert!(matches!(
        alice
            .invoke_profile("calls", &invoke("echo", 5_000))
            .await?,
        Invocation::Finished(_)
    ));
    {
        let received = remote
            .invocations
            .lock()
            .map_err(|_| "poisoned credential log")?;
        let expected = [
            (account_ids[0], "fixture-alice"),
            (account_ids[1], "fixture-bob"),
            (account_ids[0], "fixture-alice"),
        ];
        assert_eq!(received.len(), expected.len());
        for ((actual_id, auth), (expected_id, token)) in received.iter().zip(expected) {
            assert_eq!(*actual_id, expected_id);
            assert!(auth.ct_eq(&HttpAuthSecret::Bearer {
                token: SecretString::new(token)
            }));
        }
    }
    fixture.shutdown().await
}

async fn catalog_versions(hub: &TestHub) -> TestResult<(usize, usize, Vec<u64>)> {
    Ok(hub
        .state
        .storage
        .read_snapshot(|conn| {
            let tool_revisions =
                conn.query_row("SELECT COUNT(*) FROM tool_revisions", [], |row| row.get(0))?;
            let profile_editions =
                conn.query_row("SELECT COUNT(*) FROM profile_editions", [], |row| {
                    row.get(0)
                })?;
            let versions = conn
                .prepare("SELECT secret_version FROM accounts ORDER BY account_id")?
                .query_map([], |row| row.get(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, StorageError>((tool_revisions, profile_editions, versions))
        })
        .await?)
}

#[tokio::test]
async fn sdk_managed_execution_distinguishes_pending_cancel_and_terminal_result() -> TestResult {
    let now = RequestId::new().timestamp_ms();
    let (hub, _, node, _) = managed_fixture(now).await?;
    let tool = put_tool(
        &hub,
        json!({
            "description": "Managed HTTP fixture",
            "input_schema": {"type": "object", "properties": {"text": {"type": "string"}}},
            "spec": {
                "kind": "http", "method": "GET", "base_url": "https://example.com",
                "path_segments": [{"kind": "arg", "name": "text"}], "query": {},
                "headers": {}, "target_selector": {"kind": "fixed", "node_ids": [node]},
                "runtime_ms": 60_000, "max_output_bytes": 1024,
            }
        }),
        http::StatusCode::OK,
    )
    .await?;
    publish(&hub, tool, "echo", 2, "async", None).await?;
    let fixture = SdkFixture::serve(hub).await?;
    let client = &fixture.admin;
    let mut call = invoke("echo", 0);
    call.arguments = Some([("text".to_owned(), json!("one"))].into_iter().collect());
    let Invocation::Accepted(accepted) = client.invoke_profile("demo", &call).await? else {
        return Err("expected a pending managed execution".into());
    };
    let id = accepted.fields.execution_id;
    let pending = client
        .get_execution(
            id,
            &ExecutionReadQuery {
                wait_ms: Some(1),
                sensitive: Some(true),
            },
        )
        .await?;
    assert!(!pending.fields.state.is_terminal());
    assert_eq!(pending.result_access, ResultAccess::Unavailable);
    assert!(pending.result.is_none());
    let Cancellation::Accepted(cancelled) = client.cancel_execution(id).await? else {
        return Err("expected cancellation pending the Node receipt".into());
    };
    assert_eq!(cancelled.fields.execution_id, id);
    assert_eq!(cancelled.fields.cancel_requested_at_ms, Some(now));

    let state = &fixture.hub.state;
    let outcome = apply_node_result(
        &state.storage,
        &state.vault,
        node,
        1,
        ExecuteResPayload {
            execution_id: id,
            state: TerminalExecutionState::Succeeded,
            effect_may_have_occurred: true,
            exit_code: None,
            http_status: Some(200),
            error_code: None,
            error_message: None,
            stdout_b64: Some("b2s=".to_owned()),
            stderr_b64: None,
            truncated: false,
            output_discarded_reason: None,
            finished_at_ms: now,
        },
    )
    .await?;
    assert_eq!(outcome, ReceiptOutcome::AppliedTerminal);
    let Invocation::Finished(finished) = client.invoke_profile("demo", &call).await? else {
        return Err("expected a terminal replay even with wait_ms = 0".into());
    };
    assert_eq!(finished.fields.execution_id, id);
    assert_eq!(finished.fields.state, ExecutionState::Succeeded);
    assert_eq!(finished.result_access, ResultAccess::Available);
    assert_eq!(
        finished.result,
        Some(StoredResult::Managed {
            stdout: "ok".to_owned(),
            stderr: String::new(),
            exit_code: None,
            http_status: Some(200),
        })
    );
    let Cancellation::Finished(cancelled) = client.cancel_execution(id).await? else {
        return Err("expected terminal cancellation response".into());
    };
    assert_eq!(cancelled.fields.state, ExecutionState::Succeeded);
    assert_eq!(cancelled.summary.http_status, Some(200));
    call.arguments = Some([("text".to_owned(), json!("two"))].into_iter().collect());
    let error = client
        .invoke_profile("demo", &call)
        .await
        .err()
        .ok_or("replay with different arguments unexpectedly succeeded")?;
    check_problem(error, 409, error_codes::REQUEST_ID_CONFLICT)?;
    fixture.shutdown().await
}

#[tokio::test]
async fn sdk_events_keep_the_raw_cursor_across_filtered_pages_and_pruning() -> TestResult {
    let hub = TestHub::start(
        "sdk-events",
        Config::default(),
        RequestId::new().timestamp_ms(),
    )
    .await?;
    let fixture = SdkFixture::serve(hub).await?;
    let client = &fixture.admin;
    for slug in ["first", "second", "third"] {
        client
            .put_profile(
                slug,
                &ProfilePut {
                    discovery_mode: DiscoveryMode::Full,
                    bindings: Vec::new(),
                },
            )
            .await?;
        client.publish_profile(slug).await?;
    }
    let initial = client.events(Some(0), Some(1), &[]).await?;
    let [first] = initial.items.as_slice() else {
        return Err("expected the first published profile event".into());
    };
    assert_eq!(first.kind(), EventKind::ProfilePublished);
    let filtered = client
        .events(Some(initial.next_seq), Some(1), &[EventKind::NodeRevoked])
        .await?;
    assert!(filtered.items.is_empty());
    assert!(filtered.has_more);
    assert_eq!(filtered.next_seq, initial.next_seq + 1);

    let mut stream = client
        .stream_events(Some(filtered.next_seq), &[EventKind::ProfilePublished])
        .await?;
    let Some(EventStreamFrame::Event { event }) =
        timeout(TEST_TIMEOUT, stream.next_frame()).await??
    else {
        return Err("expected a typed NDJSON event".into());
    };
    assert_eq!(event.seq, filtered.next_seq + 1);
    client
        .put_profile(
            "fourth",
            &ProfilePut {
                discovery_mode: DiscoveryMode::Full,
                bindings: Vec::new(),
            },
        )
        .await?;
    client.publish_profile("fourth").await?;
    let Some(EventStreamFrame::Event { event: live }) =
        timeout(TEST_TIMEOUT, stream.next_frame()).await??
    else {
        return Err("expected a live NDJSON event".into());
    };
    assert_eq!(live.seq, event.seq + 1);
    drop(stream);

    let pruned = filtered.next_seq;
    fixture
        .hub
        .write(move |conn| {
            conn.execute("DELETE FROM events WHERE seq <= ?1", [pruned])?;
            conn.execute(
                "UPDATE hub_meta SET events_pruned_through_seq = ?1 WHERE id = 1",
                [pruned],
            )?;
            Ok(())
        })
        .await?;
    let error = client
        .stream_events(Some(initial.next_seq), &[])
        .await
        .err()
        .ok_or("stream accepted a pruned positive cursor")?;
    let problem = error.problem().ok_or("expected a typed resync problem")?;
    assert_eq!(
        problem.extensions.get("oldest_available_seq"),
        Some(&json!(pruned + 1))
    );
    assert_eq!(problem.extensions.get("latest_seq"), Some(&json!(live.seq)));
    check_problem(error, 410, error_codes::RESYNC_REQUIRED)?;
    let retained = client.events(Some(0), None, &[]).await?;
    assert_eq!(retained.items, [event, live]);
    fixture.shutdown().await
}
