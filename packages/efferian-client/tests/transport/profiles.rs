use efferian_client::{DisableProfileRequest, Publication};
use efferian_protocol::{
    AccountId, EditionBase, EditionId, GrantId, MAX_API_BODY_BYTES, ProfileId, ProfileTarget,
    UpstreamId,
};

use super::{
    history::{exchange, preflight, respond, setup},
    *,
};

const PLAN: &str = "POST /v1/profiles/reports/plan ";
const PUBLISH: &str = "POST /v1/profiles/reports/publish ";

fn sample(pins: Pins, profile: ProfileId, base: EditionId) -> TestResult<Publication> {
    let tool = ToolId::new();
    let binding = |name| {
        json!({
            "public_name":name, "execution_mode":"auto", "inline_wait_ms":15000,
            "tool_id":tool, "tool_version":2, "definition_digest":"a".repeat(64)
        })
    };
    Ok(serde_json::from_value(json!({
        "hub_id":pins.hub,"history_id":pins.history,"slug":"reports",
        "profile":{"kind":"existing","profile_id":profile},
        "base":{"kind":"edition","edition_id":base},"access_revision":8,
        "discovery_mode":"full","ordered_bindings":[binding("one"),binding("two")],
        "dependencies":{"static_accounts":[],"selected_upstreams":[]}
    }))?)
}

#[tokio::test]
async fn plan_rejects_an_unrelated_composition_or_misleading_review() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let base = EditionId::new();
    let publication = sample(pins, ProfileId::new(), base)?;
    let request = publication.composition();
    let binding = &request.ordered_bindings[0];
    let node = NodeId::new();
    let response = json!({
        "publication":publication, "outcome":"unchanged",
        "diff":{"previous_mode":"full","disabled_at_ms":null,"bindings":[],"revisions":[{
            "tool_id":binding.tool_id,"tool_version":binding.tool_version,
            "definition_digest":binding.definition_digest,"input_schema_sha256":"b".repeat(64),
            "node_ids":[node],"account_id":null,"max_output_bytes":4096,"runtime_ms":1000,
            "details":{"kind":"command","program":"status","cwd":"/srv","io":"text"},
            "field_digests":{}
        }]},
        "impact":[{"target":{"kind":"node","node_id":node},"before":["one","two"],
            "after":["one","two"],"changed":[],"grants":[{
                "grant_id":GrantId::new(),"principal_id":PrincipalId::new_user(),"capability":"discover",
                "selector":{"kind":"edition","edition_id":base},"stays_active":true
            }]}]
    });
    let serve = async {
        preflight(&listener, &pins.info()).await?;
        respond(&listener, "200 OK", PLAN, response.clone()).await
    };
    exchange(serve, client.plan_profile("reports", &request)).await??;
    let mut extra = response["diff"]["revisions"][0].clone();
    extra["tool_id"] = json!(ToolId::new());
    for (field, wrong) in [
        ("/impact/0/target/node_id", json!(NodeId::new())),
        (
            "/diff/revisions",
            json!([response["diff"]["revisions"][0], extra]),
        ),
        ("/publication/hub_id", json!(HubId::new())),
        ("/publication/history_id", json!(HistoryId::new())),
        ("/publication/slug", json!("different")),
        ("/publication/base", json!({"kind":"absent"})),
        ("/publication/discovery_mode", json!("search")),
        (
            "/publication/ordered_bindings",
            json!([request.ordered_bindings[1], binding]),
        ),
        ("/publication/ordered_bindings/0/tool_version", json!(3)),
        (
            "/publication/ordered_bindings/0/definition_digest",
            json!("f".repeat(64)),
        ),
        (
            "/publication/ordered_bindings/0/inline_wait_ms",
            json!(1000),
        ),
        ("/diff/revisions/0/definition_digest", json!("e".repeat(64))),
        ("/diff/revisions/0/node_ids", json!([])),
        (
            "/diff/revisions/0/field_digests",
            json!({"code":"raw-data"}),
        ),
        ("/diff/revisions", json!([])),
        (
            "/impact/0/grants/0/selector/edition_id",
            json!(EditionId::new()),
        ),
        ("/impact/0/grants/0/stays_active", json!(false)),
        ("/outcome", json!("created")),
    ] {
        let mut tampered = response.clone();
        *tampered.pointer_mut(field).ok_or("missing fixture field")? = wrong;
        let serve = respond(&listener, "200 OK", PLAN, tampered);
        assert!(
            exchange(serve, client.plan_profile("reports", &request))
                .await?
                .is_err(),
            "{field}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn review_binds_rotated_credentials_and_the_selected_contract_to_each_alias() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let base = EditionId::new();
    let mut publication = sample(pins, ProfileId::new(), base)?;
    let upstream = UpstreamId::new();
    let account = AccountId::new();
    let digest = "d".repeat(64);
    let version = |number| json!({"account_id":account,"secret_version":number});
    publication.dependencies = serde_json::from_value(json!({
        "static_accounts":[version(2)],
        "selected_upstreams":[{"upstream_id":upstream,"contract_digest":digest}]
    }))?;
    let request = publication.composition();
    let changes: Vec<_> = request
        .ordered_bindings
        .iter()
        .enumerate()
        .map(|(i, binding)| {
            json!({
                "public_name":binding.public_name,
                "before":{"position":i+1,"binding":binding,"account":version(1)},
                "after":{"position":i+1,"binding":binding,"account":version(2)}
            })
        })
        .collect();
    let binding = &request.ordered_bindings[0];
    let response = json!({
        "publication":publication, "outcome":"updated",
        "diff":{"previous_mode":"full","disabled_at_ms":null,"bindings":changes,"revisions":[{
            "tool_id":binding.tool_id,"tool_version":binding.tool_version,
            "definition_digest":binding.definition_digest,"input_schema_sha256":"b".repeat(64),
            "node_ids":[],"account_id":account,"max_output_bytes":null,"runtime_ms":1000,
            "details":{"kind":"upstream_ref","upstream_id":upstream,
                "address":"https://provider.example/mcp","destination_digest":"c".repeat(64),
                "tool_name":"reports","contract_digest":digest,"account_mode":"shared_account",
                "output_schema_sha256":null},
            "field_digests":{}
        }]},
        "impact":[{"target":{"kind":"upstream","upstream_id":upstream},"before":["one","two"],
            "after":["one","two"],"changed":["one","two"],"grants":[{
                "grant_id":GrantId::new(),"principal_id":PrincipalId::new_user(),"capability":"invoke",
                "selector":{"kind":"edition","edition_id":base},"stays_active":false
            }]}]
    });
    let serve = async {
        preflight(&listener, &pins.info()).await?;
        respond(&listener, "200 OK", PLAN, response.clone()).await
    };
    exchange(serve, client.plan_profile("reports", &request)).await??;
    for (field, wrong) in [
        ("/impact/0/after", json!(["two", "one"])),
        ("/impact/0/before", json!(["two", "one"])),
        ("/impact/0/changed", json!(["one"])),
        ("/impact/0/target/upstream_id", json!(UpstreamId::new())),
        ("/diff/bindings/1/before/position", json!(1)),
        ("/diff/bindings/1/after/account/secret_version", json!(3)),
        (
            "/diff/bindings/0/before/account/account_id",
            json!(AccountId::new()),
        ),
        (
            "/diff/revisions/0/details/contract_digest",
            json!("f".repeat(64)),
        ),
        (
            "/diff/revisions/0/details/address",
            json!("https://provider.example/?query=hidden"),
        ),
        ("/impact/0/grants/0/stays_active", json!(true)),
        ("/impact/0/changed", json!(["one", "one"])),
        ("/impact/0/after/0", json!("unknown")),
    ] {
        let mut tampered = response.clone();
        *tampered.pointer_mut(field).ok_or("missing fixture field")? = wrong;
        let serve = respond(&listener, "200 OK", PLAN, tampered);
        assert!(
            matches!(
                exchange(serve, client.plan_profile("reports", &request)).await?,
                Err(ClientError::ResponseMismatch)
            ),
            "{field}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn publishing_checks_the_transition_and_never_automatically_retries() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let profile = ProfileId::new();
    let base = EditionId::new();
    let edition = EditionId::new();
    let mut body = sample(pins, profile, base)?;
    let mut response = json!({
        "hub_id":pins.hub,"history_id":pins.history,"slug":"reports","profile_id":profile,
        "edition_id":edition,"version":2,"access_revision":8,"outcome":"updated","impact":[]
    });
    let lost = async {
        preflight(&listener, &pins.info()).await?;
        let (mut stream, _) = listener.accept().await?;
        let request = read_request(&mut stream).await?;
        assert!(request.starts_with(PUBLISH));
        pins.assert_pinned(&request)?;
        Ok(())
    };
    assert!(
        exchange(lost, client.publish_profile("reports", &body))
            .await?
            .is_err_and(|e| e.is_transport())
    );
    let updated = || respond(&listener, "201 Created", PUBLISH, response.clone());
    exchange(updated(), client.publish_profile("reports", &body)).await??;
    let impact = json!([{
        "target":{"kind":"node","node_id":NodeId::new()},
        "before":["two","one"],"after":["one","two"],"changed":["one","two"],
        "grants":[{
            "grant_id":GrantId::new(),"principal_id":PrincipalId::new_user(),"capability":"discover",
            "selector":{"kind":"edition","edition_id":base},"stays_active":false
        }]
    }]);
    let mut with_grant = response.clone();
    with_grant["impact"] = impact;
    let serve = respond(&listener, "201 Created", PUBLISH, with_grant.clone());
    exchange(serve, client.publish_profile("reports", &body)).await??;
    for (field, wrong) in [
        ("after", json!(["two", "one"])),
        ("before", json!(["one"])),
        ("after", json!(["one", "one"])),
        ("changed", json!(["two", "one"])),
    ] {
        let mut bad = with_grant.clone();
        bad["impact"][0][field] = wrong;
        let serve = respond(&listener, "201 Created", PUBLISH, bad);
        assert!(
            matches!(
                exchange(serve, client.publish_profile("reports", &body)).await?,
                Err(ClientError::ResponseMismatch)
            ),
            "{field}"
        );
    }
    for (field, wrong, status) in [
        ("outcome", json!("updated"), "200 OK"),
        ("outcome", json!("created"), "201 Created"),
        ("outcome", json!("unchanged"), "201 Created"),
        ("hub_id", json!(HubId::new()), "201 Created"),
        ("history_id", json!(HistoryId::new()), "201 Created"),
        ("profile_id", json!(ProfileId::new()), "201 Created"),
        ("edition_id", json!(base), "201 Created"),
        ("access_revision", json!(9), "201 Created"),
        ("version", json!(1), "201 Created"),
    ] {
        let mut bad = response.clone();
        bad[field] = wrong;
        let serve = respond(&listener, status, PUBLISH, bad);
        assert!(
            exchange(serve, client.publish_profile("reports", &body))
                .await?
                .is_err(),
            "{field}"
        );
    }
    response["outcome"] = json!("unchanged");
    for absent in [false, true] {
        if absent {
            body.base = EditionBase::Absent {};
            body.profile = ProfileTarget::CreateIfAbsent {};
        }
        let serve = respond(&listener, "200 OK", PUBLISH, response.clone());
        let retry = exchange(serve, client.publish_profile("reports", &body)).await??;
        assert_eq!(retry.edition_id, edition);
    }
    assert!(matches!(listener.into_std()?.accept(),Err(e) if e.kind()==io::ErrorKind::WouldBlock));
    Ok(())
}

#[tokio::test]
async fn exact_profile_get_requires_the_selected_edition_even_when_disabled() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let profile = ProfileId::new();
    let old = EditionId::new();
    let last = EditionId::new();
    let body = sample(pins, profile, old)?;
    let mut state = json!({
        "hub_id":pins.hub,"history_id":pins.history,"slug":"reports","profile_id":profile,
        "active_edition_id":null,"last_edition_id":last,"last_version":3,
        "disabled_at_ms":12,"access_revision":9,
        "edition":{"profile_id":profile,"edition_id":old,"history_id":HistoryId::new(),
           "version":2,"published_by":PrincipalId::new_user(),"published_at_ms":5,
           "archive_expires_at_ms":100,"discovery_mode":body.discovery_mode,
           "ordered_bindings":body.ordered_bindings,"dependencies":body.dependencies}
    });
    let path = format!("GET /v1/profiles/reports?edition_id={old} ");
    let serve = async {
        preflight(&listener, &pins.info()).await?;
        respond(&listener, "200 OK", &path, state.clone()).await
    };
    exchange(serve, client.get_profile("reports", Some(old))).await??;
    for (field, wrong) in [
        ("/edition/edition_id", json!(last)),
        ("/edition/version", json!(3)),
        ("/edition/profile_id", json!(ProfileId::new())),
        ("/edition/archive_expires_at_ms", Value::Null),
        ("/active_edition_id", json!(last)),
        ("/edition", Value::Null),
    ] {
        let mut bad = state.clone();
        *bad.pointer_mut(field).ok_or("missing fixture field")? = wrong;
        let serve = respond(&listener, "200 OK", &path, bad);
        assert!(
            matches!(
                exchange(serve, client.get_profile("reports", Some(old))).await?,
                Err(ClientError::ResponseMismatch)
            ),
            "{field}"
        );
    }
    let path = "GET /v1/profiles/reports ";
    let serve = respond(&listener, "200 OK", path, state.clone());
    assert!(matches!(
        exchange(serve, client.get_profile("reports", None)).await?,
        Err(ClientError::ResponseMismatch)
    ));
    state["edition"] = Value::Null;
    let serve = respond(&listener, "200 OK", path, state.clone());
    exchange(serve, client.get_profile("reports", None)).await??;
    for missing in ["active_edition_id", "edition"] {
        let mut bad = state.clone();
        bad.as_object_mut().ok_or("report")?.remove(missing);
        let serve = respond(&listener, "200 OK", path, bad);
        assert!(matches!(
            exchange(serve, client.get_profile("reports", None)).await?,
            Err(ClientError::InvalidJson { .. })
        ));
    }
    Ok(())
}

#[tokio::test]
async fn disable_response_must_identify_the_exact_transition() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let request = DisableProfileRequest {
        profile_id: ProfileId::new(),
        edition_id: EditionId::new(),
        access_revision: 10,
    };
    let response = json!({
        "hub_id":pins.hub,"history_id":pins.history,"slug":"reports","profile_id":request.profile_id,
        "edition_id":request.edition_id,"access_revision":11,"disabled_at_ms":12
    });
    exchange(preflight(&listener, &pins.info()), client.verify_identity()).await??;
    for (field, wrong) in [
        ("access_revision", json!(10)),
        ("access_revision", json!(12)),
        ("edition_id", json!(EditionId::new())),
        ("profile_id", json!(ProfileId::new())),
        ("slug", json!("different")),
    ] {
        let mut bad = response.clone();
        bad[field] = wrong;
        let serve = respond(
            &listener,
            "200 OK",
            "POST /v1/profiles/reports/disable ",
            bad,
        );
        assert!(
            matches!(
                exchange(serve, client.disable_profile("reports", &request)).await?,
                Err(ClientError::ResponseMismatch)
            ),
            "{field}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn invalid_publication_never_sends_a_preflight_or_write() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let mut body = sample(pins, ProfileId::new(), EditionId::new())?;
    body.history_id = HistoryId::new();
    assert!(matches!(
        client.publish_profile("reports", &body).await,
        Err(ClientError::HistoryChanged)
    ));
    body.history_id = pins.history;
    assert!(matches!(
        client.publish_profile("other", &body).await,
        Err(ClientError::InvalidRequest(_))
    ));
    body.base = EditionBase::Absent {};
    assert!(matches!(
        client.publish_profile("reports", &body).await,
        Err(ClientError::InvalidRequest(_))
    ));
    body.base = EditionBase::Edition {
        edition_id: EditionId::new(),
    };
    body.ordered_bindings[0].inline_wait_ms = None;
    body.ordered_bindings[0].description_override = Some(String::new());
    let remaining = MAX_API_BODY_BYTES - serde_json::to_vec(&body)?.len();
    body.ordered_bindings[0].description_override = Some("x".repeat(remaining));
    assert_eq!(serde_json::to_vec(&body)?.len(), MAX_API_BODY_BYTES);
    assert!(matches!(
        client.publish_profile("reports", &body).await,
        Err(ClientError::InvalidRequest(_))
    ));
    assert!(matches!(listener.into_std()?.accept(), Err(e) if e.kind()==io::ErrorKind::WouldBlock));
    Ok(())
}
