use std::error::Error;

use efferian_client::{
    EnrollmentToken, HubClient, MintEnrollment, MintReenrollment, NodeToken, OpenApiResponse,
    Outcome, PageQuery, ParentField, PrincipalPut, SubjectPageQuery,
};
use efferian_protocol::{EventStreamFrame, ExchangeEnrollment, HubMode, PrincipalKind};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

#[path = "contract/fixtures.rs"]
mod fixtures;
#[path = "contract/harness.rs"]
mod harness;

use fixtures::*;
use harness::{Contract, Expected};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn page(cursor: &str) -> PageQuery {
    PageQuery {
        limit: Some(7),
        cursor: Some(cursor.to_owned()),
    }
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

#[path = "contract/publication.rs"]
mod publication;
#[path = "contract/tools.rs"]
mod tools;

#[tokio::test]
async fn sdk_exchanges_all_openapi_operations() -> TestResult {
    let (mut contract, client) = Contract::start().await?;
    system(&mut contract, &client).await?;
    nodes(&mut contract, &client).await?;
    principals(&mut contract, &client).await?;
    tokens(&mut contract, &client).await?;
    events(&mut contract, &client).await?;
    tools::exercise(&mut contract, &client).await?;
    publication::exercise(&mut contract, &client).await?;
    contract.assert_complete()?;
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
    assert_eq!(info.history_id.to_string(), HISTORY);
    assert_eq!(info.contract_version, 2);
    let identity = check!(contract, "get_v1_me", 200, Expected::default(), client.me());
    assert_eq!(identity.principal.principal_id.to_string(), AGENT);
    assert_eq!(identity.token_scope.limits, Some(vec![]));
    let status = check!(
        contract,
        "get_v1_admin_status",
        200,
        Expected::default(),
        client.admin_status()
    );
    assert_eq!(status.hub_id, info.hub_id);
    assert_eq!(status.history_id, info.history_id);
    assert_eq!(status.mode, HubMode::Live);
    assert_eq!(status.access_revision, 5);
    assert_eq!(status.history_floor_seq, 0);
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
    let cursor = page_cursor("nodes")?;
    let node_id = NODE.parse()?;
    let expected_node = || Expected::default().path("id", NODE);
    let page = check!(
        contract,
        "get_v1_nodes",
        200,
        Expected::default().query(&[("limit", "7"), ("cursor", &cursor)]),
        client.list_nodes(&page(&cursor))
    );
    assert_eq!(page.next_cursor.as_deref(), Some(cursor.as_str()));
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
        expected_node().preflight(),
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
        Expected::default().preflight().body(json!({"kind": "new"})),
        client.exchange_enrollment(&enrollment_token, &ExchangeEnrollment::New)
    );
    assert_eq!(exchanged.node_id, node_id);
    assert_eq!(exchanged.node_token.expose_secret(), NODE_TOKEN);
    let node_token = NodeToken::new(NODE_TOKEN)?;
    check!(
        contract,
        "get_v1_bridge_connect",
        101,
        Expected::default().preflight(),
        client.bridge_connect(&node_token)
    );
    Ok(())
}

async fn principals(contract: &mut Contract, client: &HubClient) -> TestResult {
    let cursor = page_cursor("principals")?;
    check!(
        contract,
        "get_v1_principals",
        200,
        Expected::default().query(&[("limit", "7"), ("cursor", &cursor)]),
        client.list_principals(&page(&cursor))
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

async fn tokens(contract: &mut Contract, client: &HubClient) -> TestResult {
    let cursor = page_cursor("tokens")?;
    let subjects = SubjectPageQuery {
        principal_id: Some(AGENT.parse()?),
        page: page(&cursor),
    };
    let filters = [
        ("limit", "7"),
        ("cursor", cursor.as_str()),
        ("principal_id", AGENT),
    ];
    let listed = check!(
        contract,
        "get_v1_tokens",
        200,
        Expected::default().query(&filters),
        client.list_tokens(&subjects)
    );
    assert_eq!(listed.items[0].limits, Some(vec![]));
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

async fn events(contract: &mut Contract, client: &HubClient) -> TestResult {
    let cursor = event_cursor(2)?;
    let filters = [
        ("after", cursor.as_str()),
        ("limit", "50"),
        ("kinds", "auth.revoked,node.connected"),
    ];
    let events = check!(
        contract,
        "get_v1_events",
        200,
        Expected::default().query(&filters),
        client.events(Some(&cursor), Some(50), &KINDS)
    );
    assert_eq!(events.next_cursor, event_cursor(7)?);
    assert_eq!(events.head_cursor, event_cursor(9)?);
    assert_eq!(events.access_revision, 5);
    assert_eq!(serde_json::to_value(events.items)?, json!([event()]));
    let filters = [
        ("after", cursor.as_str()),
        ("kinds", "auth.revoked,node.connected"),
    ];
    let mut stream = check!(
        contract,
        "get_v1_events_stream",
        200,
        Expected::default().query(&filters),
        client.stream_events(Some(&cursor), &KINDS)
    );
    assert!(matches!(
        stream.next_frame().await?,
        Some(EventStreamFrame::Ping)
    ));
    let frame = stream
        .next_frame()
        .await?
        .ok_or("stream fixture omitted the event frame")?;
    assert_eq!(
        serde_json::to_value(frame)?,
        json!({"type": "event", "event": event(), "next_cursor": event_cursor(7)?})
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
            .preflight()
            .body(patch_body),
        client.put_principal(NAME, &patch)
    );
    assert_eq!(patched.outcome, Outcome::Unchanged);

    let intent = ExchangeEnrollment::Rotate {
        expected_node_id: NODE.parse()?,
    };
    let exchanged = check!(
        contract,
        "post_v1_enrollment_exchange",
        200,
        Expected::default()
            .preflight()
            .body(json!({"kind": "rotate", "expected_node_id": NODE})),
        client.exchange_enrollment(&EnrollmentToken::new(ENROLLMENT_TOKEN)?, &intent)
    );
    assert_eq!(exchanged.node_id.to_string(), NODE);
    let body = json!({"principal_id": AGENT, "label": "automation"});
    let minted = check!(
        contract,
        "post_v1_tokens",
        201,
        Expected::default().body(body.clone()),
        client.mint_token(&dto(&body)?)
    );
    assert_eq!(minted.token_id.to_string(), TOKEN);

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

#[test]
fn token_scope_preserves_an_empty_filter_and_rejects_obsolete_selectors() -> TestResult {
    use efferian_client::{CurrentTokenScope, MintToken, TokenMetadata};

    let mut scope = response("OwnIdentity", 200)?["token_scope"].clone();
    let mut metadata = response("TokenMetadata", 200)?;
    let mut request = mint_token();
    for limits in [json!([]), Value::Null] {
        let expected = limits.is_array().then(Vec::new);
        scope["limits"] = limits.clone();
        metadata["limits"] = limits.clone();
        request["limits"] = limits;
        assert_eq!(dto::<CurrentTokenScope>(&scope)?.limits, expected);
        assert_eq!(dto::<TokenMetadata>(&metadata)?.limits, expected);
        assert_eq!(dto::<MintToken>(&request)?.limits, expected);
    }
    for field in ["allowed_nodes", "allowed_profiles"] {
        let mut old = scope.clone();
        old[field] = json!([]);
        assert!(dto::<CurrentTokenScope>(&old).is_err());
        let mut old = metadata.clone();
        old[field] = json!([]);
        assert!(dto::<TokenMetadata>(&old).is_err());
        let mut old = request.clone();
        old[field] = json!([]);
        assert!(dto::<MintToken>(&old).is_err());
    }
    Ok(())
}

#[test]
fn client_dto_reexports_complete_public_closure_and_bounds_access_revision() -> TestResult {
    // Verify a consumer using ONLY `efferian_client::*` can reference every
    // public field, credential, event, and error type without `efferian_protocol`.
    use efferian_client::{
        ActorId, AdminStatus, BodyTruncationReason, EnvBinding, Event, EventId, EventsPage,
        ExecutionEventPayload, HttpBodyBinding, HttpMethod, OutputBudget, ProblemDetails,
        ResultLossReason, SecretString, SshKeyError, SsrfError, ToolValidationError, TraceId,
        ValidationError,
    };

    let _secret = SecretString::new("token");
    let _method = HttpMethod::Get;
    let _env = EnvBinding::Literal { value: "x".into() };
    let _body = HttpBodyBinding::LiteralText { value: "x".into() };
    let _actor = ActorId::Principal(efferian_client::PrincipalId::new_user());
    let _event_id = EventId::new();
    let _trace_id = TraceId::new();
    let _problem = ProblemDetails::new(400, "invalid_input", "Bad Request", false, _trace_id);
    let _val_err = ValidationError::RuntimeLimit;
    fn _accepts_closure(
        _: (
            &OutputBudget,
            &BodyTruncationReason,
            &ResultLossReason,
            &Event,
            &ExecutionEventPayload,
            &SshKeyError,
            &SsrfError,
            &ToolValidationError,
        ),
    ) {
    }

    // AdminStatus.access_revision, AdminStatus.gc_error_count, and EventsPage.access_revision
    // reject values exceeding i64::MAX.
    let mut status = response("AdminStatus", 200)?;
    status["access_revision"] = json!(u64::MAX);
    assert!(dto::<AdminStatus>(&status).is_err());

    let mut status = response("AdminStatus", 200)?;
    status["gc_error_count"] = json!(u64::MAX);
    assert!(dto::<AdminStatus>(&status).is_err());

    let mut page = response("EventsPage", 200)?;
    page["access_revision"] = json!(u64::MAX);
    assert!(dto::<EventsPage>(&page).is_err());
    Ok(())
}
