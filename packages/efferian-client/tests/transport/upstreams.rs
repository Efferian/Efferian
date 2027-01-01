use efferian_client::{
    AccountPutRequest, ToolPlanRequest, ToolPutRequest, UpstreamDiscoverRequest, UpstreamPutRequest,
};
use efferian_protocol::{AccountId, MAX_JSON_DEPTH, UpstreamId, canonical_json_sha256};

use super::{
    history::{exchange, preflight, respond, setup},
    *,
};

const ADDRESS: &str = "https://api.example/mcp";
const GET: &str = "GET /v1/upstreams/reports ";
const PUT: &str = "PUT /v1/upstreams/reports ";
const DISCOVER: &str = "POST /v1/upstreams/reports/discover ";

fn registration(id: UpstreamId) -> TestResult<UpstreamPutRequest> {
    Ok(serde_json::from_value(json!({
        "expected":{"kind":"existing","upstream_id":id,"config_version":1},
        "url":format!("{ADDRESS}?branch=hidden-branch"),"headers":{"X-Scope":"header-marker"},
        "registration_mode":"streamable_http", "context_approved":true
    }))?)
}

fn upstream(id: UpstreamId) -> TestResult<Value> {
    Ok(json!({
        "slug":"reports", "upstream_id":id, "config_version":2,
        "registration_mode":"streamable_http", "context_approved":true, "available":true,
        "address":ADDRESS, "destination_digest":registration(id)?.destination_digest()?
    }))
}

#[tokio::test]
async fn upstream_updates_reject_mismatched_metadata_without_echoing_configuration() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let id = UpstreamId::new();
    let body = registration(id)?;
    let response = json!({"outcome":"updated","upstream":upstream(id)?});
    let serve = async {
        preflight(&listener, &pins.info()).await?;
        respond(&listener, "200 OK", PUT, response.clone()).await
    };
    exchange(serve, client.put_upstream("reports", &body)).await??;
    for (field, wrong) in [
        ("config_version", json!(1)),
        ("config_version", json!(3)),
        ("slug", json!("other")),
        ("upstream_id", json!(UpstreamId::new())),
        ("destination_digest", json!("a".repeat(64))),
        ("address", json!(body.url)),
        ("address", json!("https://api.example/different")),
        ("headers", json!(body.headers)),
        ("context_approved", json!(false)),
        ("available", json!(false)),
    ] {
        let mut bad = response.clone();
        bad["upstream"][field] = wrong;
        let serve = respond(&listener, "200 OK", PUT, bad);
        let err = exchange(serve, client.put_upstream("reports", &body))
            .await?
            .err()
            .ok_or("accepted unrelated metadata")?;
        let output = format!("{body:?} {err} {err:?}");
        assert!(!output.contains("hidden-branch") && !output.contains("header-marker"));
    }
    let serve = respond(&listener, "201 Created", PUT, response);
    assert!(matches!(
        exchange(serve, client.put_upstream("reports", &body)).await?,
        Err(ClientError::ResponseMismatch(_))
    ));
    // UpstreamExpected::Absent allows Created or Unchanged only at version 1
    // and never accepts version > 1 or Outcome::Updated.
    let mut absent_body = body;
    absent_body.expected = efferian_client::UpstreamExpected::Absent;
    for (status, outcome, version) in [
        ("200 OK", "unchanged", 2u64),
        ("200 OK", "updated", 1u64),
        ("200 OK", "updated", 2u64),
        ("201 Created", "created", 2u64),
    ] {
        let mut bad = json!({"outcome": outcome, "upstream": upstream(id)?});
        bad["upstream"]["config_version"] = json!(version);
        let serve = respond(&listener, status, PUT, bad);
        assert!(
            matches!(
                exchange(serve, client.put_upstream("reports", &absent_body)).await?,
                Err(ClientError::ResponseMismatch("upstream write outcome"))
            ),
            "{outcome}@v{version}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn discovered_contracts_retain_their_full_schema_depth_and_identity() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let id = UpstreamId::new();
    let request: UpstreamDiscoverRequest = serde_json::from_value(json!({
        "upstream_id":id,"config_version":2,"account":{"kind":"http_auth",
            "account_id":AccountId::new(),"secret_version":1}
    }))?;
    let mut schema = json!(1);
    for _ in 0..MAX_JSON_DEPTH {
        schema = json!({"nested":schema});
    }
    let tool = json!({"name":"daily","input_schema":schema,"output_schema":schema,
        "annotations":{"readOnlyHint":true,"custom":"retained"}});
    let digest = canonical_json_sha256(&tool)?;
    let response = json!({"upstream":upstream(id)?,"discovered_at_ms":7,
        "tools":[{"tool":tool,"contract_digest":digest}]});
    let serve = async {
        preflight(&listener, &pins.info()).await?;
        respond(&listener, "200 OK", DISCOVER, response.clone()).await
    };
    let detail = exchange(serve, client.discover_upstream("reports", &request)).await??;
    assert_eq!(detail.tools[0].contract_digest, digest);
    let serve = respond(&listener, "200 OK", GET, response.clone());
    assert_eq!(
        exchange(serve, client.get_upstream("reports")).await??,
        detail
    );

    for (field, wrong) in [
        ("/upstream/config_version", json!(1)),
        ("/upstream/upstream_id", json!(UpstreamId::new())),
        ("/upstream/available", json!(false)),
        ("/discovered_at_ms", Value::Null),
        ("/tools/0/tool/output_schema", json!({"type":"object"})),
        ("/tools/0/tool/annotations", json!({"readOnlyHint":true})),
        ("/tools/0/contract_digest", json!("b".repeat(64))),
        (
            "/tools",
            json!([response["tools"][0], response["tools"][0]]),
        ),
    ] {
        let mut bad = response.clone();
        *bad.pointer_mut(field).ok_or("missing fixture field")? = wrong;
        let serve = respond(&listener, "200 OK", DISCOVER, bad);
        assert!(
            matches!(
                exchange(serve, client.discover_upstream("reports", &request)).await?,
                Err(ClientError::ResponseMismatch(_))
            ),
            "{field}"
        );
    }
    let mut deep = response;
    deep["tools"][0]["tool"]["output_schema"] = json!({"extra":schema});
    deep["tools"][0]["contract_digest"] = json!(canonical_json_sha256(&deep["tools"][0]["tool"])?);
    let serve = respond(&listener, "200 OK", GET, deep);
    assert!(matches!(
        exchange(serve, client.get_upstream("reports")).await?,
        Err(ClientError::InvalidJson { .. })
    ));
    Ok(())
}

#[tokio::test]
async fn upstream_plan_checks_the_chosen_contract_account_and_method() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let upstream_id = UpstreamId::new();
    let account_id = AccountId::new();
    let tool_id = ToolId::new();
    let account = json!({"kind":"http_auth","account_id":account_id,"secret_version":2});
    let digest = "f".repeat(64);
    let request: ToolPlanRequest = serde_json::from_value(json!({
        "candidate":{"kind":"upstream","account":account,"contract_digest":digest,
            "definition":{"spec":{"kind":"upstream_ref","upstream_id":upstream_id,
                "upstream_tool_name":"daily","account_mode":"shared_account",
                "shared_account_id":account_id,"runtime_ms":10000}}}
    }))?;
    let response = json!({
        "slug":"reports","expected":{"kind":"existing","tool_id":tool_id,"last_version":1},"proposed_version":1,
        "change":"unchanged","definition_digest":"d".repeat(64),"runtime_ms":10000,
        "pins":{"kind":"upstream","upstream_id":upstream_id,"contract_digest":digest,"account":account},
        "summary":{"kind":"upstream","tool_name":"daily","account_mode":"shared_account","context_approved":false}
    });
    let path = "POST /v1/tools/reports/plan ";
    let serve = async {
        preflight(&listener, &pins.info()).await?;
        respond(&listener, "200 OK", path, response.clone()).await
    };
    let plan = exchange(serve, client.plan_tool("reports", &request)).await??;
    for (field, wrong) in [
        ("/summary/tool_name", json!("different")),
        ("/summary/account_mode", json!("none")),
        ("/pins/upstream_id", json!(UpstreamId::new())),
        ("/pins/account/secret_version", json!(1)),
        ("/pins/contract_digest", json!("b".repeat(64))),
        (
            "/pins",
            json!({"kind":"managed","node_ids":[NodeId::new()],"account":account}),
        ),
        ("/proposed_version", json!(2)),
    ] {
        let mut bad = response.clone();
        *bad.pointer_mut(field).ok_or("missing fixture field")? = wrong;
        let serve = respond(&listener, "200 OK", path, bad);
        assert!(
            matches!(
                exchange(serve, client.plan_tool("reports", &request)).await?,
                Err(ClientError::ResponseMismatch(_))
            ),
            "{field}"
        );
    }
    let stage = ToolPutRequest {
        candidate: request.candidate,
        expected: plan.expected,
        pins: plan.pins,
        proposed_version: plan.proposed_version,
    };
    let path = "PUT /v1/tools/reports ";
    let response = json!({
        "slug":"reports", "outcome":"unchanged", "tool_id":tool_id, "tool_version":1,
        "definition_digest":plan.definition_digest,"pins":stage.pins
    });
    let serve = respond(&listener, "200 OK", path, response.clone());
    exchange(serve, client.put_tool("reports", &stage)).await??;
    for (field, wrong) in [
        ("/tool_version", json!(2)),
        ("/pins/contract_digest", json!("a".repeat(64))),
    ] {
        let mut bad = response.clone();
        *bad.pointer_mut(field).ok_or("missing fixture field")? = wrong;
        let serve = respond(&listener, "200 OK", path, bad);
        assert!(
            matches!(
                exchange(serve, client.put_tool("reports", &stage)).await?,
                Err(ClientError::ResponseMismatch(_))
            ),
            "{field}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn upstream_accounts_reject_unsafe_headers_and_target_substitution() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let id = UpstreamId::new();
    let mut body = registration(id)?;
    body.headers
        .insert("Authorization".into(), "hidden-value".into());
    assert!(matches!(
        client.put_upstream("reports", &body).await,
        Err(ClientError::InvalidRequest(_))
    ));
    let mut discovery: UpstreamDiscoverRequest = serde_json::from_value(json!({
        "upstream_id":id,"config_version":1,"account":{"kind":"secret_kv",
            "account_id":AccountId::new(),"secret_version":1}
    }))?;
    assert!(matches!(
        client.discover_upstream("reports", &discovery).await,
        Err(ClientError::InvalidRequest(_))
    ));
    discovery.account = None;
    discovery.config_version = std::num::NonZeroU64::MAX;
    assert!(matches!(
        client.discover_upstream("reports", &discovery).await,
        Err(ClientError::InvalidRequest(_))
    ));

    let target = json!({"kind":"upstream","upstream_id":id});
    let mut put = json!({"expected":{"kind":"absent"},"target":target,
        "secret":{"kind":"http_auth","auth":{"kind":"header","name":"Mcp-Method","value":"hidden-value"}}});
    for secret in [
        put["secret"].clone(),
        json!({"kind":"secret_kv","entries":{"token":"hidden-value"}}),
    ] {
        put["secret"] = secret;
        let request = serde_json::from_value(put.clone())?;
        let error = client
            .put_shared_account("reports", &request)
            .await
            .err()
            .ok_or("unsafe secret accepted")?;
        assert!(matches!(error, ClientError::InvalidRequest(_)));
        assert!(!format!("{error} {error:?}").contains("hidden-value"));
    }
    put["secret"] = json!({"kind":"http_auth","auth":{"kind":"bearer","token":"hidden-value"}});
    let request: AccountPutRequest = serde_json::from_value(put)?;
    // Managed accounts also validate secret payloads and i64 secret_version before network IO.
    let invalid_managed: AccountPutRequest = serde_json::from_value(json!({
        "expected":{"kind":"absent"},
        "target":{"kind":"managed"},
        "secret":{"kind":"secret_kv","entries":{}}
    }))?;
    assert!(matches!(
        client.put_shared_account("reports", &invalid_managed).await,
        Err(ClientError::InvalidRequest(_))
    ));
    let overflow_version: AccountPutRequest = serde_json::from_value(json!({
        "expected":{"kind":"existing","account_id":AccountId::new(),"secret_version":1},
        "target":{"kind":"managed"},
        "secret":{"kind":"secret_kv","entries":{"k":"v"}}
    }))?;
    let overflow_version = AccountPutRequest {
        expected: efferian_client::AccountExpected::Existing {
            account_id: AccountId::new(),
            secret_version: std::num::NonZeroU64::MAX,
        },
        ..overflow_version
    };
    assert!(matches!(
        client
            .put_shared_account("reports", &overflow_version)
            .await,
        Err(ClientError::InvalidRequest(_))
    ));
    exchange(preflight(&listener, &pins.info()), client.verify_identity()).await??;
    for wrong in [
        json!({"kind":"managed"}),
        json!({"kind":"upstream","upstream_id":UpstreamId::new()}),
    ] {
        let response = json!({"outcome":"created","account":{"slug":"reports","kind":"http_auth",
            "target":wrong,"available":true,"secret_version":1,"account_id":AccountId::new()}});
        let serve = respond(
            &listener,
            "201 Created",
            "PUT /v1/accounts/reports?visibility=shared ",
            response,
        );
        assert!(matches!(
            exchange(serve, client.put_shared_account("reports", &request)).await?,
            Err(ClientError::ResponseMismatch(_))
        ));
    }
    Ok(())
}
