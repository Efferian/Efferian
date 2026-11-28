use std::error::Error;

use efferian_client::{
    AccountBindingQuery, AccountListQuery, AccountScope, Cancellation, DiscoverSelection,
    EnrollmentToken, ExecutionQuery, ExecutionReadQuery, GrantOutcome, HubClient, Invocation,
    MintEnrollment, MintReenrollment, NodeToken, OpenApiResponse, Outcome, PageQuery, ParentField,
    PrincipalPut, PrincipalRef, ProfileToolQuery, SubjectPageQuery, ToolTestRequest,
};
use efferian_protocol::{
    AccountVisibility, EventKind, EventStreamFrame, ExecutionState, PrincipalKind, StoredResult,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

#[path = "contract/fixtures.rs"]
mod fixtures;
#[path = "contract/harness.rs"]
mod harness;

use fixtures::*;
use harness::{Contract, Expected};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const PAGE_QUERY: &[(&str, &str)] = &[("limit", "7"), ("cursor", CURSOR)];
const ACCOUNT_QUERY: &[(&str, &str)] = &[("visibility", "private"), ("owner", USER)];

fn page() -> PageQuery {
    PageQuery {
        limit: Some(7),
        cursor: Some(CURSOR.into()),
    }
}

fn expected_slug() -> Expected<'static> {
    Expected::default().path("slug", SLUG)
}

fn dto<T: DeserializeOwned>(body: &Value) -> TestResult<T> {
    Ok(serde_json::from_value(body.clone())?)
}

// The expected operation ID and request are kept independent from the SDK call.
macro_rules! check {
    ($contract:expr, $id:literal, $status:literal, $request:expr, $call:expr $(,)?) => {
        $contract.exchange($id, $status, $request, $call).await??
    };
}

#[tokio::test]
async fn sdk_exchanges_all_62_openapi_operations() -> TestResult {
    let (mut contract, client) = Contract::start().await?;
    system(&mut contract, &client).await?;
    nodes(&mut contract, &client).await?;
    accounts(&mut contract, &client).await?;
    principals(&mut contract, &client).await?;
    grants_and_tokens(&mut contract, &client).await?;
    profiles(&mut contract, &client).await?;
    tools(&mut contract, &client).await?;
    upstreams(&mut contract, &client).await?;
    executions(&mut contract, &client).await?;
    events(&mut contract, &client).await?;
    contract.assert_complete();
    Ok(())
}

async fn system(contract: &mut Contract, client: &HubClient) -> TestResult {
    let health = check!(
        contract,
        "get_v1_health",
        200,
        Expected::default(),
        client.health()
    );
    assert_eq!(health.status, "ok");
    let info = check!(
        contract,
        "get_v1_info",
        200,
        Expected::default(),
        client.info()
    );
    assert_eq!(info.hub_id.to_string(), HUB);
    let identity = check!(contract, "get_v1_me", 200, Expected::default(), client.me());
    assert_eq!(identity.principal.principal_id.to_string(), AGENT);
    check!(
        contract,
        "get_v1_admin_status",
        200,
        Expected::default(),
        client.admin_status()
    );
    let response = check!(
        contract,
        "get_v1_openapi_json",
        200,
        Expected::default(),
        client.openapi(None)
    );
    let OpenApiResponse::Document { etag, document } = response else {
        return Err("unconditional OpenAPI GET must return the document".into());
    };
    assert_eq!(etag.as_deref(), Some(ETAG));
    assert_eq!(document["openapi"], "3.1.0");
    Ok(())
}

async fn nodes(contract: &mut Contract, client: &HubClient) -> TestResult {
    let node_id = NODE.parse()?;
    let expected_node = || Expected::default().path("id", NODE);
    let page = check!(
        contract,
        "get_v1_nodes",
        200,
        Expected::default().query(PAGE_QUERY),
        client.list_nodes(&page())
    );
    assert_eq!(page.next_cursor.as_deref(), Some(CURSOR));
    let node = check!(
        contract,
        "get_v1_nodes_by_id",
        200,
        expected_node(),
        client.get_node(node_id)
    );
    assert_eq!(node.node_id, node_id);
    check!(
        contract,
        "post_v1_nodes_by_id_revoke",
        204,
        expected_node(),
        client.revoke_node(node_id)
    );
    check!(
        contract,
        "delete_v1_nodes_by_id",
        204,
        expected_node(),
        client.delete_node(node_id)
    );

    let mint = MintEnrollment {
        target_node_name: SLUG.into(),
        tags: None,
        ttl_ms: Some(15_000),
    };
    let enrollment = check!(
        contract,
        "post_v1_enrollment_tokens",
        201,
        Expected::default().body(json!({"target_node_name": SLUG, "ttl_ms": 15000})),
        client.mint_enrollment(&mint)
    );
    assert_eq!(enrollment.enrollment_id.to_string(), ENROLLMENT);
    assert_eq!(
        enrollment.enrollment_token.expose_secret(),
        ENROLLMENT_TOKEN
    );
    let reenrollment = check!(
        contract,
        "post_v1_nodes_by_id_reenroll_tokens",
        201,
        expected_node().body(json!({})),
        client.mint_reenrollment(node_id, &MintReenrollment::default())
    );
    assert_eq!(
        reenrollment.enrollment_token.expose_secret(),
        ENROLLMENT_TOKEN
    );
    let enrollment_token = EnrollmentToken::new(ENROLLMENT_TOKEN)?;
    let exchanged = check!(
        contract,
        "post_v1_enrollment_exchange",
        200,
        Expected::default().body(json!({})),
        client.exchange_enrollment(&enrollment_token)
    );
    assert_eq!(exchanged.node_id, node_id);
    assert_eq!(exchanged.node_token.expose_secret(), NODE_TOKEN);
    let node_token = NodeToken::new(NODE_TOKEN)?;
    check!(
        contract,
        "get_v1_bridge_connect",
        101,
        Expected::default(),
        client.bridge_connect(&node_token)
    );
    Ok(())
}

async fn accounts(contract: &mut Contract, client: &HubClient) -> TestResult {
    let account_scope = AccountScope {
        visibility: Some(AccountVisibility::Private),
        owner: Some(USER.parse()?),
    };
    let list_query = AccountListQuery {
        scope: account_scope,
        page: page(),
    };
    let filters = [PAGE_QUERY, ACCOUNT_QUERY].concat();
    check!(
        contract,
        "get_v1_accounts",
        200,
        Expected::default().query(&filters),
        client.list_accounts(&list_query)
    );
    let expected_account = || expected_slug().query(ACCOUNT_QUERY);
    check!(
        contract,
        "get_v1_accounts_by_slug",
        200,
        expected_account(),
        client.get_account(SLUG, &account_scope)
    );
    let body = account_put();
    let result = check!(
        contract,
        "put_v1_accounts_by_slug",
        201,
        expected_account().body(body.clone()),
        client.put_account(SLUG, &account_scope, &dto(&body)?)
    );
    assert_eq!(result.account.account_id.to_string(), ACCOUNT);
    assert_eq!(result.outcome, Outcome::Created);
    check!(
        contract,
        "delete_v1_accounts_by_slug",
        204,
        expected_account(),
        client.delete_account(SLUG, &account_scope)
    );

    let binding_filter = AccountBindingQuery {
        principal_id: Some(USER.parse()?),
        upstream_id: Some(UPSTREAM.parse()?),
        page: page(),
    };
    let filters = [
        PAGE_QUERY,
        &[("principal_id", USER), ("upstream_id", UPSTREAM)],
    ]
    .concat();
    check!(
        contract,
        "get_v1_account_bindings",
        200,
        Expected::default().query(&filters),
        client.list_account_bindings(&binding_filter)
    );
    let expected_binding = |principal| {
        Expected::default()
            .path("principal_id_or_me", principal)
            .path("upstream_slug", SLUG)
    };
    let body = binding_put();
    check!(
        contract,
        "put_v1_account_bindings_by_principal_id_or_me_by_upstream_slug",
        201,
        expected_binding("me").body(body.clone()),
        client.put_account_binding(PrincipalRef::Me, SLUG, &dto(&body)?)
    );
    check!(
        contract,
        "delete_v1_account_bindings_by_principal_id_or_me_by_upstream_slug",
        204,
        expected_binding(USER),
        client.delete_account_binding(PrincipalRef::Id(USER.parse()?), SLUG)
    );
    Ok(())
}

async fn principals(contract: &mut Contract, client: &HubClient) -> TestResult {
    check!(
        contract,
        "get_v1_principals",
        200,
        Expected::default().query(PAGE_QUERY),
        client.list_principals(&page())
    );
    let name = || Expected::default().path("principal_ref", NAME);
    let id = || Expected::default().path("id", AGENT);
    check!(
        contract,
        "get_v1_principals_by_principal_ref",
        200,
        name(),
        client.get_principal(NAME)
    );
    let response = check!(
        contract,
        "put_v1_principals_by_principal_ref",
        201,
        name().body(json!({})),
        client.put_principal(NAME, &PrincipalPut::default())
    );
    assert_eq!(response.principal.kind, PrincipalKind::Agent);
    check!(
        contract,
        "post_v1_principals_by_id_disable",
        204,
        id(),
        client.disable_principal(AGENT.parse()?)
    );
    check!(
        contract,
        "post_v1_principals_by_id_enable",
        204,
        id(),
        client.enable_principal(AGENT.parse()?)
    );
    check!(
        contract,
        "delete_v1_principals_by_principal_ref",
        204,
        Expected::default().path("principal_ref", AGENT),
        client.delete_principal(AGENT.parse()?)
    );
    Ok(())
}

async fn grants_and_tokens(contract: &mut Contract, client: &HubClient) -> TestResult {
    let subjects = SubjectPageQuery {
        principal_id: Some(AGENT.parse()?),
        page: page(),
    };
    let filters = [PAGE_QUERY, &[("principal_id", AGENT)]].concat();
    check!(
        contract,
        "get_v1_grants",
        200,
        Expected::default().query(&filters),
        client.list_grants(&subjects)
    );
    let body = grant_put();
    let grant = check!(
        contract,
        "put_v1_grants",
        201,
        Expected::default().body(body.clone()),
        client.put_grant(&dto(&body)?)
    );
    assert_eq!(grant.outcome, GrantOutcome::Created);
    check!(
        contract,
        "delete_v1_grants_by_id",
        204,
        Expected::default().path("id", GRANT),
        client.delete_grant(GRANT.parse()?)
    );

    check!(
        contract,
        "get_v1_tokens",
        200,
        Expected::default().query(&filters),
        client.list_tokens(&subjects)
    );
    let body = mint_token();
    let minted = check!(
        contract,
        "post_v1_tokens",
        201,
        Expected::default().body(body.clone()),
        client.mint_token(&dto(&body)?)
    );
    assert_eq!(minted.token_id.to_string(), TOKEN);
    assert_eq!(minted.token.expose_secret(), API_TOKEN);
    check!(
        contract,
        "post_v1_tokens_by_id_revoke",
        204,
        Expected::default().path("id", TOKEN),
        client.revoke_token(TOKEN.parse()?)
    );
    Ok(())
}

async fn profiles(contract: &mut Contract, client: &HubClient) -> TestResult {
    check!(
        contract,
        "get_v1_profiles",
        200,
        Expected::default().query(PAGE_QUERY),
        client.list_profiles(&page())
    );
    check!(
        contract,
        "get_v1_profiles_by_slug",
        200,
        expected_slug(),
        client.get_profile(SLUG)
    );
    let body = profile_put();
    check!(
        contract,
        "put_v1_profiles_by_slug",
        201,
        expected_slug().body(body.clone()),
        client.put_profile(SLUG, &dto(&body)?)
    );
    check!(
        contract,
        "delete_v1_profiles_by_slug",
        204,
        expected_slug(),
        client.delete_profile(SLUG)
    );
    check!(
        contract,
        "post_v1_profiles_by_slug_disable",
        204,
        expected_slug(),
        client.disable_profile(SLUG)
    );
    check!(
        contract,
        "post_v1_profiles_by_slug_enable",
        204,
        expected_slug(),
        client.enable_profile(SLUG)
    );
    check!(
        contract,
        "post_v1_profiles_by_slug_publish",
        201,
        expected_slug(),
        client.publish_profile(SLUG)
    );
    check!(
        contract,
        "post_v1_profiles_by_slug_versions_by_version_disable",
        204,
        expected_slug().path("version", "2"),
        client.disable_profile_version(SLUG, 2)
    );

    let query = ProfileToolQuery {
        q: Some("text+space /".into()),
        page: page(),
    };
    let filters = [PAGE_QUERY, &[("q", "text+space /")]].concat();
    check!(
        contract,
        "get_v1_profiles_by_slug_tools",
        200,
        expected_slug().query(&filters),
        client.list_profile_tools(SLUG, &query)
    );
    let published = check!(
        contract,
        "get_v1_profiles_by_slug_tools_by_public_name",
        200,
        expected_slug().path("public_name", PUBLIC_NAME),
        client.get_profile_tool(SLUG, PUBLIC_NAME)
    );
    assert_eq!(published.fixed_node_id, Some(NODE.parse()?));
    assert_eq!(published.input_schema["type"], "object");

    let body = json!({"public_name": PUBLIC_NAME, "target": SLUG, "request_id": REQUEST});
    let terminal = check!(
        contract,
        "post_v1_profiles_by_slug_invoke",
        200,
        expected_slug().body(body.clone()),
        client.invoke_profile(SLUG, &dto(&body)?)
    );
    let Invocation::Finished(detail) = terminal else {
        return Err("status 200 should decode a finished invocation".into());
    };
    assert_detail(&detail.summary.error_message, detail.result);
    Ok(())
}

async fn tools(contract: &mut Contract, client: &HubClient) -> TestResult {
    check!(
        contract,
        "get_v1_tools",
        200,
        Expected::default().query(PAGE_QUERY),
        client.list_tools(&page())
    );
    check!(
        contract,
        "get_v1_tools_by_slug",
        200,
        expected_slug(),
        client.get_tool(SLUG)
    );
    let body = tool_definition();
    check!(
        contract,
        "put_v1_tools_by_slug",
        201,
        expected_slug().body(body.clone()),
        client.put_tool(SLUG, &dto(&body)?)
    );
    check!(
        contract,
        "delete_v1_tools_by_slug",
        204,
        expected_slug(),
        client.delete_tool(SLUG)
    );
    check!(
        contract,
        "post_v1_tools_by_slug_disable",
        204,
        expected_slug(),
        client.disable_tool(SLUG)
    );
    check!(
        contract,
        "post_v1_tools_by_slug_enable",
        204,
        expected_slug(),
        client.enable_tool(SLUG)
    );
    let active = check!(
        contract,
        "post_v1_tools_by_slug_test",
        202,
        expected_slug().query(&[("version", "2")]).body(json!({})),
        client.test_tool(SLUG, Some(2), &ToolTestRequest::default())
    );
    assert!(
        matches!(active, Invocation::Accepted(metadata) if metadata.fields.state == ExecutionState::Accepted)
    );
    Ok(())
}

async fn upstreams(contract: &mut Contract, client: &HubClient) -> TestResult {
    check!(
        contract,
        "get_v1_upstreams",
        200,
        Expected::default().query(PAGE_QUERY),
        client.list_upstreams(&page())
    );
    check!(
        contract,
        "get_v1_upstreams_by_slug",
        200,
        expected_slug(),
        client.get_upstream(SLUG)
    );
    let body = upstream_put();
    check!(
        contract,
        "put_v1_upstreams_by_slug",
        201,
        expected_slug().body(body.clone()),
        client.put_upstream(SLUG, &dto(&body)?)
    );
    check!(
        contract,
        "delete_v1_upstreams_by_slug",
        204,
        expected_slug(),
        client.delete_upstream(SLUG)
    );
    check!(
        contract,
        "post_v1_upstreams_by_slug_disable",
        204,
        expected_slug(),
        client.disable_upstream(SLUG)
    );
    check!(
        contract,
        "post_v1_upstreams_by_slug_enable",
        204,
        expected_slug(),
        client.enable_upstream(SLUG)
    );
    let discovered = check!(
        contract,
        "post_v1_upstreams_by_slug_discover",
        200,
        expected_slug().body(json!({})),
        client.discover_upstream(SLUG, &dto(&json!({}))?)
    );
    assert_eq!(discovered.discovered_tool_count, 1);
    Ok(())
}

async fn executions(contract: &mut Contract, client: &HubClient) -> TestResult {
    let query = ExecutionQuery {
        state: Some(ExecutionState::Succeeded),
        principal_id: Some(USER.parse()?),
        profile_id: Some(PROFILE.parse()?),
        node_id: Some(NODE.parse()?),
        tool_id: Some(TOOL.parse()?),
        page: page(),
    };
    let filters = [
        PAGE_QUERY,
        &[
            ("state", "succeeded"),
            ("principal_id", USER),
            ("profile_id", PROFILE),
            ("node_id", NODE),
            ("tool_id", TOOL),
        ],
    ]
    .concat();
    let listed = check!(
        contract,
        "get_v1_executions",
        200,
        Expected::default().query(&filters),
        client.list_executions(&query)
    );
    let metadata = listed.items.first().ok_or("missing execution fixture")?;
    assert!(
        serde_json::to_value(&metadata.summary)?
            .get("error_message")
            .is_none()
    );
    assert_eq!(metadata.summary.http_status, Some(207));

    let expected_execution = || Expected::default().path("id", EXECUTION);
    let query = ExecutionReadQuery {
        wait_ms: Some(20_000),
        sensitive: Some(true),
    };
    let execution_id = EXECUTION.parse()?;
    let detail = check!(
        contract,
        "get_v1_executions_by_id",
        200,
        expected_execution().query(&[("wait_ms", "20000"), ("sensitive", "true")]),
        client.get_execution(execution_id, &query)
    );
    assert_detail(&detail.summary.error_message, detail.result);
    let cancellation = check!(
        contract,
        "post_v1_executions_by_id_cancel",
        202,
        expected_execution(),
        client.cancel_execution(execution_id)
    );
    assert!(matches!(cancellation, Cancellation::Accepted(_)));
    Ok(())
}

fn assert_detail(message: &Option<String>, result: Option<StoredResult>) {
    assert_eq!(message.as_deref(), Some("retained operator detail"));
    assert!(matches!(
        result,
        Some(StoredResult::Managed {
            http_status: Some(207),
            ..
        })
    ));
}

async fn events(contract: &mut Contract, client: &HubClient) -> TestResult {
    let kinds = [EventKind::ProfilePublished, EventKind::NodeConnected];
    let filters = [
        ("after", "2"),
        ("limit", "50"),
        ("kinds", "profile.published,node.connected"),
    ];
    let events = check!(
        contract,
        "get_v1_events",
        200,
        Expected::default().query(&filters),
        client.events(Some(2), Some(50), &kinds)
    );
    assert_eq!(events.next_seq, 9);
    assert_eq!(serde_json::to_value(events.items)?, json!([event()]));
    let filters = [
        ("after", "2"),
        ("kinds", "profile.published,node.connected"),
    ];
    let mut stream = check!(
        contract,
        "get_v1_events_stream",
        200,
        Expected::default().query(&filters),
        client.stream_events(Some(2), &kinds)
    );
    assert!(matches!(
        stream.next_frame().await?,
        Some(EventStreamFrame::Ping {})
    ));
    let frame = stream
        .next_frame()
        .await?
        .ok_or("stream fixture omitted the event frame")?;
    assert_eq!(
        serde_json::to_value(frame)?,
        json!({"type": "event", "event": event()})
    );
    Ok(())
}

#[tokio::test]
async fn alternate_statuses_and_optional_wire_fields() -> TestResult {
    let (mut contract, client) = Contract::start().await?;
    let response = check!(
        contract,
        "get_v1_openapi_json",
        304,
        Expected::default().header("if-none-match", ETAG),
        client.openapi(Some(ETAG))
    );
    assert!(
        matches!(response, OpenApiResponse::NotModified { etag } if etag.as_deref() == Some(ETAG))
    );

    let patch_body =
        json!({"kind": "agent", "owner_principal_id": null, "managed_by_principal_id": USER});
    let patch: PrincipalPut = dto(&patch_body)?;
    assert_eq!(patch.owner_principal_id, ParentField::Null);
    assert_eq!(
        patch.managed_by_principal_id,
        ParentField::Value(USER.parse()?)
    );
    assert!(serde_json::from_value::<PrincipalPut>(json!({"kind": null})).is_err());
    let patched = check!(
        contract,
        "put_v1_principals_by_principal_ref",
        200,
        Expected::default()
            .path("principal_ref", NAME)
            .body(patch_body),
        client.put_principal(NAME, &patch)
    );
    assert_eq!(patched.outcome, Outcome::Unchanged);

    let body = json!({"account_slug": SLUG, "visibility": "shared"});
    assert!(
        serde_json::from_value::<DiscoverSelection>(json!({"account_slug": SLUG, "owner": USER}))
            .is_err()
    );
    check!(
        contract,
        "post_v1_upstreams_by_slug_discover",
        200,
        expected_slug().body(body.clone()),
        client.discover_upstream(SLUG, &dto(&body)?)
    );
    let body = grant_put();
    let grant = check!(
        contract,
        "put_v1_grants",
        200,
        Expected::default().body(body.clone()),
        client.put_grant(&dto(&body)?)
    );
    assert_eq!(grant.outcome, GrantOutcome::Unchanged);
    assert!(serde_json::from_value::<GrantOutcome>(json!("updated")).is_err());

    let body = json!({"public_name": PUBLIC_NAME, "arguments": {"label": "fixture"}, "wait_ms": 0});
    let invocation = check!(
        contract,
        "post_v1_profiles_by_slug_invoke",
        202,
        expected_slug().body(body.clone()),
        client.invoke_profile(SLUG, &dto(&body)?)
    );
    assert!(matches!(invocation, Invocation::Accepted(_)));
    let cancellation = check!(
        contract,
        "post_v1_executions_by_id_cancel",
        200,
        Expected::default().path("id", EXECUTION),
        client.cancel_execution(EXECUTION.parse()?)
    );
    assert!(matches!(cancellation, Cancellation::Finished(_)));
    check!(
        contract,
        "get_v1_events",
        200,
        Expected::default().query(&[("after", "0")]),
        client.events(Some(0), None, &[])
    );

    let result = contract
        .exchange("get_v1_me", 409, Expected::default(), client.me())
        .await?;
    let Err(error) = result else {
        return Err("Hub problem was accepted as success".into());
    };
    assert_eq!(error.status().map(|status| status.as_u16()), Some(409));
    let details = error.problem().ok_or("Hub problem did not decode")?;
    let mut expected = problem(409);
    expected
        .as_object_mut()
        .ok_or("problem fixture must be an object")?
        .remove("future_extension");
    assert_eq!(serde_json::to_value(details)?, expected);
    Ok(())
}
