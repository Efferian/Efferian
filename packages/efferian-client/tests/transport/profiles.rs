use efferian_client::{DisableProfileRequest, Publication, PublicationBinding};
use efferian_protocol::{
    AccountId, EditionBase, EditionId, GrantId, MAX_API_BODY_BYTES, MAX_DISCOVERED_TOOLS,
    MAX_HTTP_URL_BYTES, ProfileId, ProfileTarget, UpstreamContractDependency, UpstreamId,
};

use super::{
    history::{exchange, preflight, respond, setup},
    *,
};

const PLAN: &str = "POST /v1/profiles/reports/plan ";
const PUBLISH: &str = "POST /v1/profiles/reports/publish ";

fn field_digests(kind: &str) -> TestResult<Value> {
    let fields: &[&str] = match kind {
        "command" | "script" => &["args", "env"],
        "http" => &["query", "headers", "body"],
        "ssh" => &["args", "command"],
        "upstream_ref" => &[],
        _ => return Err("unknown revision fixture".into()),
    };
    let mut digests = json!({"description":"a".repeat(64),"annotations":"b".repeat(64)});
    for &field in fields {
        digests[field] = json!("c".repeat(64));
    }
    Ok(digests)
}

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

fn managed_plan(pins: Pins) -> TestResult<(Publication, Value)> {
    let base = EditionId::new();
    let publication = sample(pins, ProfileId::new(), base)?;
    let binding = &publication.ordered_bindings[0];
    let node = NodeId::new();
    let response = json!({
        "publication":publication, "outcome":"unchanged",
        "diff":{"previous_mode":"full","disabled_at_ms":null,"bindings":[],"revisions":[{
            "tool_id":binding.tool_id,"tool_version":binding.tool_version,
            "definition_digest":binding.definition_digest,"input_schema_sha256":"b".repeat(64),
            "node_ids":[node],"account_id":null,"max_output_bytes":4096,"runtime_ms":1000,
            "details":{"kind":"command","program":"status","cwd":"/srv","io":"text"},
            "field_digests":field_digests("command")?
        }]},
        "impact":[{"target":{"kind":"node","node_id":node},"before":["one","two"],
            "after":["one","two"],"changed":[],"grants":[{
                "grant_id":GrantId::new(),"principal_id":PrincipalId::new_user(),"capability":"discover",
                "selector":{"kind":"edition","edition_id":base},"stays_active":true
            }]}]
    });
    Ok((publication, response))
}

#[tokio::test]
async fn plan_rejects_an_unrelated_composition_or_misleading_review() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let (publication, response) = managed_plan(pins)?;
    let request = publication.composition();
    let binding = &request.ordered_bindings[0];
    let serve = async {
        preflight(&listener, &pins.info()).await?;
        respond(&listener, "200 OK", PLAN, response.clone()).await
    };
    exchange(serve, client.plan_profile("reports", &request)).await??;
    let mut extra = response["diff"]["revisions"][0].clone();
    extra["tool_id"] = json!(ToolId::new());
    let grant = &response["impact"][0]["grants"][0];
    let mut duplicate = grant.clone();
    duplicate["grant_id"] = json!(GrantId::new());
    for (field, wrong) in [
        ("/impact/0/grants", json!([grant, duplicate])),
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
        ("/diff/revisions/0/field_digests", field_digests("ssh")?),
        ("/diff/revisions/0/field_digests/env", json!("raw-data")),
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
async fn plan_rejects_impossible_managed_destinations_without_echoing_them() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let (publication, mut response) = managed_plan(pins)?;
    let request = publication.composition();
    exchange(preflight(&listener, &pins.info()), client.verify_identity()).await??;
    let command = response["diff"]["revisions"][0]["details"].clone();
    let script = json!({"kind":"script","interpreter":"/bin/sh","cwd":"/srv","io":"text",
        "code_sha256":"a".repeat(64)});
    let ssh = json!({"kind":"ssh","host":"a.test","port":22,"user":"u",
        "known_hosts_file":"/hosts","identity_file":"/key"});
    let http = json!({"kind":"http","method":"GET","base_url":"http://127.0.0.1",
        "path_segments":[{"kind":"literal","value":"tasks"},{"kind":"arg","name":"id"}]});
    for details in [&command, &script, &ssh, &http] {
        let kind = details["kind"].as_str().ok_or("kind")?;
        let fields = field_digests(kind)?;
        response["diff"]["revisions"][0]["details"] = details.clone();
        response["diff"]["revisions"][0]["field_digests"] = fields.clone();
        let serve = respond(&listener, "200 OK", PLAN, response.clone());
        exchange(serve, client.plan_profile("reports", &request)).await??;
        let mut missing = fields.clone();
        missing
            .as_object_mut()
            .ok_or("fields")?
            .remove("description");
        let mut extra = fields;
        extra["other"] = json!("f".repeat(64));
        for invalid in [json!({}), missing, extra] {
            response["diff"]["revisions"][0]["field_digests"] = invalid;
            let serve = respond(&listener, "200 OK", PLAN, response.clone());
            assert!(
                matches!(
                    exchange(serve, client.plan_profile("reports", &request)).await?,
                    Err(ClientError::ResponseMismatch)
                ),
                "{kind}"
            );
        }
    }
    for (details, field, wrong) in [
        (&command, "program", json!("")),
        (&command, "cwd", json!("relative")),
        (&script, "interpreter", json!("sh")),
        (&script, "cwd", json!("/var/../srv")),
        (&ssh, "host", json!("user@a.test")),
        (&ssh, "port", json!(0)),
        (&ssh, "user", json!("-u")),
        (&ssh, "known_hosts_file", json!("hosts")),
        (&ssh, "identity_file", json!("key")),
        (&ssh, "identity_file", Value::Null),
        (
            &http,
            "base_url",
            json!("https://provider.example/tasks?param=private-marker"),
        ),
        (
            &http,
            "path_segments",
            json!([{"kind":"literal","value":".."}]),
        ),
    ] {
        let mut bad = details.clone();
        bad[field] = wrong;
        response["diff"]["revisions"][0]["details"] = bad;
        response["diff"]["revisions"][0]["field_digests"] =
            field_digests(details["kind"].as_str().ok_or("kind")?)?;
        let serve = respond(&listener, "200 OK", PLAN, response.clone());
        let error = exchange(serve, client.plan_profile("reports", &request))
            .await?
            .err()
            .ok_or_else(|| format!("accepted invalid {field}"))?;
        assert!(matches!(error, ClientError::ResponseMismatch), "{field}");
        assert!(!format!("{error} {error:?}").contains("private-marker"));
    }
    Ok(())
}

#[tokio::test]
async fn missing_default_wait_cannot_turn_an_unchanged_edition_into_an_update() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let (publication, mut response) = managed_plan(pins)?;
    let request = publication.composition();
    let mut before = request.ordered_bindings[0].clone();
    before.inline_wait_ms = None;
    response["outcome"] = json!("updated");
    response["diff"]["bindings"] = json!([{
        "public_name":"one",
        "before":{"position":1,"binding":before,"account":null},
        "after":{"position":1,"binding":request.ordered_bindings[0],"account":null}
    }]);
    response["impact"][0]["changed"] = json!(["one"]);
    response["impact"][0]["grants"][0]["stays_active"] = json!(false);
    let serve = async {
        preflight(&listener, &pins.info()).await?;
        respond(&listener, "200 OK", PLAN, response).await
    };
    assert!(matches!(
        exchange(serve, client.plan_profile("reports", &request)).await?,
        Err(ClientError::ResponseMismatch)
    ));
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
        "static_accounts":[version(4)],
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
                "after":{"position":i+1,"binding":binding,"account":version(4)}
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
            "field_digests":field_digests("upstream_ref")?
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
    let prefix = "https://provider.example/";
    let address = format!("{prefix}{}", "x".repeat(MAX_HTTP_URL_BYTES - prefix.len()));
    let mut at_limit = response.clone();
    at_limit["diff"]["revisions"][0]["details"]["address"] = json!(address);
    let serve = respond(&listener, "200 OK", PLAN, at_limit);
    exchange(serve, client.plan_profile("reports", &request)).await??;
    let mut partial = response.clone();
    partial["diff"]["bindings"] = json!([changes[0]]);
    partial["impact"][0]["changed"] = json!(["one"]);
    let serve = respond(&listener, "200 OK", PLAN, partial.clone());
    assert!(matches!(
        exchange(serve, client.plan_profile("reports", &request)).await?,
        Err(ClientError::ResponseMismatch)
    ));
    // One alias can change independently when its credential stays the same.
    partial["diff"]["bindings"][0]["before"]["account"] = version(4);
    partial["diff"]["bindings"][0]["before"]["binding"]["inline_wait_ms"] = json!(1000);
    let serve = respond(&listener, "200 OK", PLAN, partial);
    exchange(serve, client.plan_profile("reports", &request)).await??;
    let mut rollback = changes.clone();
    for change in &mut rollback {
        change["before"]["account"] = version(5);
    }
    let mut missing_wait = changes.clone();
    missing_wait[0]["before"]["binding"]
        .as_object_mut()
        .ok_or("binding")?
        .remove("inline_wait_ms");
    for (field, wrong) in [
        ("/diff/revisions/0/field_digests", json!({})),
        ("/diff/bindings/1/before/account", version(2)),
        ("/diff/bindings", json!(rollback)),
        ("/diff/bindings", json!(missing_wait)),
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
        (
            "/diff/revisions/0/details/address",
            json!(format!("{address}x")),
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

fn changed_method(pins: Pins) -> TestResult<(Publication, Value)> {
    let mut publication = sample(pins, ProfileId::new(), EditionId::new())?;
    let upstream = UpstreamId::new();
    publication.ordered_bindings[1].tool_id = ToolId::new();
    publication.ordered_bindings[1].definition_digest = "b".repeat(64);
    for digest in ["d", "e"] {
        publication
            .dependencies
            .selected_upstreams
            .push(UpstreamContractDependency {
                upstream_id: upstream,
                contract_digest: digest.repeat(64),
            });
    }
    let request = publication.composition();
    let current = &request.ordered_bindings[0];
    let mut previous = current.clone();
    previous.tool_version = std::num::NonZeroU64::MIN;
    previous.definition_digest = "f".repeat(64);
    let fields = field_digests("upstream_ref")?;
    let review = |binding: &PublicationBinding, name: &str, digest: &str| {
        json!({
            "tool_id":binding.tool_id,"tool_version":binding.tool_version,
            "definition_digest":binding.definition_digest,"input_schema_sha256":"a".repeat(64),
            "node_ids":[],"account_id":null,"max_output_bytes":null,"runtime_ms":1000,
            "details":{"kind":"upstream_ref","upstream_id":upstream,
                "address":"https://provider.example/mcp","destination_digest":"1".repeat(64),
                "tool_name":name,"contract_digest":digest.repeat(64),"account_mode":"none",
                "output_schema_sha256":null},
            "field_digests":fields
        })
    };
    let response = json!({
        "publication":publication, "outcome":"updated","impact":[],
        "diff":{"previous_mode":"full","disabled_at_ms":null,"bindings":[{
            "public_name":"one",
            "before":{"position":1,"binding":previous,"account":null},
            "after":{"position":1,"binding":current,"account":null}
        }],"revisions":[
            review(current,"reports","d"),
            review(&request.ordered_bindings[1],"status","e"),
            review(&previous,"reports","c")
        ]}
    });
    Ok((publication, response))
}

// One method changes between editions. Each side needs its own catalog.
fn overfull_catalog(pins: Pins) -> TestResult<(Publication, Value)> {
    let (mut body, mut plan) = changed_method(pins)?;
    let upstream_id = body.dependencies.selected_upstreams[0].upstream_id;
    let revisions = plan["diff"]["revisions"]
        .as_array_mut()
        .ok_or("revisions")?;
    for i in body.ordered_bindings.len()..=MAX_DISCOVERED_TOOLS {
        let binding = PublicationBinding {
            public_name: format!("n{i}"),
            tool_id: ToolId::new(),
            definition_digest: format!("{i:064x}"),
            ..body.ordered_bindings[0].clone()
        };
        let mut review = revisions[0].clone();
        review["tool_id"] = json!(binding.tool_id);
        review["definition_digest"] = json!(binding.definition_digest);
        review["details"]["tool_name"] = json!(binding.public_name);
        let contract_digest = format!("{:064x}", i + MAX_DISCOVERED_TOOLS);
        review["details"]["contract_digest"] = json!(contract_digest);
        revisions.push(review);
        body.dependencies
            .selected_upstreams
            .push(UpstreamContractDependency {
                upstream_id,
                contract_digest,
            });
        body.ordered_bindings.push(binding);
    }
    assert!(serde_json::to_vec(&body)?.len() <= MAX_API_BODY_BYTES);
    Ok((body, plan))
}

#[tokio::test]
async fn review_counts_distinct_methods_in_each_edition_separately() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let (mut body, mut plan) = overfull_catalog(pins)?;
    let last = body.ordered_bindings.pop().ok_or("last binding")?;
    body.dependencies.selected_upstreams.pop();
    body.normalize()?;
    plan["publication"] = json!(body);
    // The removed method would put only the previous edition over the limit.
    let mut invalid = plan.clone();
    invalid["diff"]["bindings"]
        .as_array_mut()
        .ok_or("changes")?
        .push(json!({
            "public_name":last.public_name,
            "before":{"position":MAX_DISCOVERED_TOOLS + 1,"binding":last,"account":null},
            "after":null
        }));
    plan["diff"]["revisions"]
        .as_array_mut()
        .ok_or("revisions")?
        .pop();
    let mut alias = body.ordered_bindings[1].clone();
    alias.public_name = last.public_name;
    body.ordered_bindings.push(alias);
    plan["publication"] = json!(body);
    let serve = async {
        preflight(&listener, &pins.info()).await?;
        respond(&listener, "200 OK", PLAN, plan).await
    };
    exchange(serve, client.plan_profile("reports", &body.composition())).await??;
    body.ordered_bindings.pop();
    let serve = respond(&listener, "200 OK", PLAN, invalid);
    assert!(matches!(
        exchange(serve, client.plan_profile("reports", &body.composition())).await?,
        Err(ClientError::ResponseMismatch)
    ));
    Ok(())
}

#[tokio::test]
async fn publishing_limits_selected_contracts_per_upstream_even_without_grants() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let (mut body, _) = overfull_catalog(pins)?;
    let ProfileTarget::Existing { profile_id } = body.profile else {
        return Err("existing profile".into());
    };
    let response = json!({
        "hub_id":pins.hub,"history_id":pins.history,"slug":"reports","profile_id":profile_id,
        "edition_id":EditionId::new(),"version":2,"access_revision":8,"outcome":"updated","impact":[]
    });
    exchange(preflight(&listener, &pins.info()), client.verify_identity()).await??;
    // Split the selection across two catalogs, leaving the input unsorted.
    let contract = body.dependencies.selected_upstreams[1].clone();
    body.dependencies.selected_upstreams[1].upstream_id = UpstreamId::new();
    let serve = respond(&listener, "201 Created", PUBLISH, response.clone());
    exchange(serve, client.publish_profile("reports", &body)).await??;

    // Reintroducing that method on the first provider exceeds its limit.
    body.dependencies.selected_upstreams.push(contract);
    body.ordered_bindings.push(PublicationBinding {
        public_name: "other".into(),
        tool_id: ToolId::new(),
        definition_digest: "0".repeat(64),
        ..body.ordered_bindings[1].clone()
    });
    let serve = respond(&listener, "201 Created", PUBLISH, response);
    assert!(matches!(
        exchange(serve, client.publish_profile("reports", &body)).await?,
        Err(ClientError::ResponseMismatch)
    ));
    Ok(())
}

#[tokio::test]
async fn equal_definition_and_destination_digests_have_one_projection() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let (publication, response) = changed_method(pins)?;
    let request = publication.composition();
    exchange(preflight(&listener, &pins.info()), client.verify_identity()).await??;
    let mut same = response.clone();
    let prior = &mut same["diff"]["bindings"][0]["before"]["binding"];
    prior["tool_id"] = json!(ToolId::new());
    prior["definition_digest"] = json!(request.ordered_bindings[0].definition_digest);
    let id = prior["tool_id"].clone();
    let old = &mut same["diff"]["revisions"][2];
    old["tool_id"] = id;
    old["definition_digest"] = json!(request.ordered_bindings[0].definition_digest);
    let conflicting_contract = same.clone();
    same["diff"]["revisions"][2]["details"]["contract_digest"] = json!("d".repeat(64));
    let serve = respond(&listener, "200 OK", PLAN, same.clone());
    exchange(serve, client.plan_profile("reports", &request)).await??;
    same["diff"]["revisions"][2]["runtime_ms"] = json!(999);

    // Two registrations may refer to exactly the same endpoint.
    let mut other = response;
    other["diff"]["revisions"][2]["details"]["upstream_id"] = json!(UpstreamId::new());
    let serve = respond(&listener, "200 OK", PLAN, other.clone());
    exchange(serve, client.plan_profile("reports", &request)).await??;
    other["diff"]["revisions"][2]["details"]["address"] = json!("https://other.example/mcp");
    for bad in [conflicting_contract, same, other] {
        let serve = respond(&listener, "200 OK", PLAN, bad);
        assert!(matches!(
            exchange(serve, client.plan_profile("reports", &request)).await?,
            Err(ClientError::ResponseMismatch)
        ));
    }
    Ok(())
}

#[tokio::test]
async fn a_tool_keeps_its_kind_across_revisions() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let (publication, mut response) = changed_method(pins)?;
    let request = publication.composition();
    let old = &mut response["diff"]["revisions"][2];
    old["details"] = json!({"kind":"command","program":"status","cwd":"/srv","io":"text"});
    old["field_digests"] = field_digests("command")?;
    old["node_ids"] = json!([NodeId::new()]);
    old["max_output_bytes"] = json!(4096);
    exchange(preflight(&listener, &pins.info()), client.verify_identity()).await??;
    let serve = respond(&listener, "200 OK", PLAN, response.clone());
    assert!(matches!(
        exchange(serve, client.plan_profile("reports", &request)).await?,
        Err(ClientError::ResponseMismatch)
    ));

    // Rebinding the same public name to a different tool is valid.
    let other = ToolId::new();
    response["diff"]["revisions"][2]["tool_id"] = json!(other);
    response["diff"]["bindings"][0]["before"]["binding"]["tool_id"] = json!(other);
    let serve = respond(&listener, "200 OK", PLAN, response);
    exchange(serve, client.plan_profile("reports", &request)).await??;
    Ok(())
}

#[tokio::test]
async fn a_rotation_cannot_move_an_account_to_another_upstream() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let (mut publication, mut response) = changed_method(pins)?;
    let id = AccountId::new();
    let current = json!({"account_id":id,"secret_version":4});
    publication.dependencies.static_accounts = serde_json::from_value(json!([current]))?;
    let request = publication.composition();
    response["publication"] = json!(publication);
    let change = &mut response["diff"]["bindings"][0];
    change["before"]["account"] = json!({"account_id":id,"secret_version":1});
    change["after"]["account"] = current;
    for i in [0, 2] {
        let revision = &mut response["diff"]["revisions"][i];
        revision["account_id"] = json!(id);
        revision["details"]["account_mode"] = json!("shared_account");
    }
    exchange(preflight(&listener, &pins.info()), client.verify_identity()).await??;
    let serve = respond(&listener, "200 OK", PLAN, response.clone());
    exchange(serve, client.plan_profile("reports", &request)).await??;

    let old = &mut response["diff"]["revisions"][2]["details"];
    old["upstream_id"] = json!(UpstreamId::new());
    old["address"] = json!("https://previous.example/mcp");
    old["destination_digest"] = json!("9".repeat(64));
    let serve = respond(&listener, "200 OK", PLAN, response.clone());
    assert!(matches!(
        exchange(serve, client.plan_profile("reports", &request)).await?,
        Err(ClientError::ResponseMismatch)
    ));
    let other = AccountId::new();
    response["diff"]["revisions"][2]["account_id"] = json!(other);
    response["diff"]["bindings"][0]["before"]["account"]["account_id"] = json!(other);
    let serve = respond(&listener, "200 OK", PLAN, response);
    exchange(serve, client.plan_profile("reports", &request)).await??;
    Ok(())
}

#[tokio::test]
async fn managed_tools_can_share_an_account_only_of_the_same_kind() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let (mut publication, mut response) = managed_plan(pins)?;
    let account = AccountId::new();
    publication.dependencies.static_accounts =
        serde_json::from_value(json!([{"account_id":account,"secret_version":1}]))?;
    let other = &mut publication.ordered_bindings[1];
    other.tool_id = ToolId::new();
    other.definition_digest = "d".repeat(64);
    let mut command = response["diff"]["revisions"][0].clone();
    command["account_id"] = json!(account);
    let mut script = command.clone();
    script["tool_id"] = json!(other.tool_id);
    script["definition_digest"] = json!(other.definition_digest);
    script["details"] = json!({"kind":"script","interpreter":"/bin/sh","cwd":"/srv","io":"text",
        "code_sha256":"a".repeat(64)});
    response["publication"] = json!(publication);
    response["diff"]["revisions"] = json!([command, script]);
    let request = publication.composition();
    exchange(preflight(&listener, &pins.info()), client.verify_identity()).await??;
    let serve = respond(&listener, "200 OK", PLAN, response.clone());
    exchange(serve, client.plan_profile("reports", &request)).await??;
    let http = &mut response["diff"]["revisions"][1];
    http["details"] = json!({"kind":"http","method":"GET","base_url":"https://provider.example",
        "path_segments":[]});
    http["field_digests"] = field_digests("http")?;
    let serve = respond(&listener, "200 OK", PLAN, response);
    assert!(matches!(
        exchange(serve, client.plan_profile("reports", &request)).await?,
        Err(ClientError::ResponseMismatch)
    ));
    Ok(())
}

#[tokio::test]
async fn one_destination_can_change_its_methods_between_editions() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let (publication, response) = changed_method(pins)?;
    let request = publication.composition();
    exchange(preflight(&listener, &pins.info()), client.verify_identity()).await??;
    let mut removed = response.clone();
    removed["diff"]["revisions"][2]["details"]["tool_name"] = json!("retired");
    // An override can change a revision while the provider schema stays fixed.
    let mut overridden = response.clone();
    overridden["diff"]["revisions"][2]["details"]["contract_digest"] = json!("d".repeat(64));
    overridden["diff"]["revisions"][2]["field_digests"]["description"] = json!("9".repeat(64));
    for valid in [response.clone(), removed, overridden.clone()] {
        let serve = respond(&listener, "200 OK", PLAN, valid);
        exchange(serve, client.plan_profile("reports", &request)).await??;
    }
    overridden["diff"]["revisions"][2]["input_schema_sha256"] = json!("8".repeat(64));
    let serve = respond(&listener, "200 OK", PLAN, overridden);
    assert!(matches!(
        exchange(serve, client.plan_profile("reports", &request)).await?,
        Err(ClientError::ResponseMismatch)
    ));
    for (field, wrong) in [
        (
            "/diff/revisions/1/details/address",
            json!("https://other.example/mcp"),
        ),
        (
            "/diff/revisions/2/details/destination_digest",
            json!("2".repeat(64)),
        ),
        ("/diff/revisions/2/field_digests", json!({})),
        ("/diff/revisions/1/details/tool_name", json!("reports")),
        ("/diff/revisions/2/details/tool_name", json!("status")),
        (
            "/diff/revisions/2/details/contract_digest",
            json!("e".repeat(64)),
        ),
    ] {
        let mut bad = response.clone();
        *bad.pointer_mut(field).ok_or("missing fixture field")? = wrong;
        let serve = respond(&listener, "200 OK", PLAN, bad);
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
async fn publish_cannot_update_an_entirely_retained_full_edition() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let profile = ProfileId::new();
    let mut body = sample(pins, profile, EditionId::new())?;
    let names: Vec<_> = (0..efferian_protocol::MAX_PROFILE_BINDINGS)
        .map(|index| format!("n{index}"))
        .collect();
    let template = body.ordered_bindings[0].clone();
    body.ordered_bindings = names
        .iter()
        .map(|name| PublicationBinding {
            public_name: name.clone(),
            execution_mode: efferian_protocol::ExecutionMode::Async,
            inline_wait_ms: None,
            ..template.clone()
        })
        .collect();
    assert!(serde_json::to_vec(&body)?.len() <= MAX_API_BODY_BYTES);
    let mut response = json!({
        "hub_id":pins.hub,"history_id":pins.history,"slug":"reports","profile_id":profile,
        "edition_id":EditionId::new(),"version":2,"access_revision":8,"outcome":"updated",
        "impact":[{
            "target":{"kind":"node","node_id":NodeId::new()},
            "before":names,"after":names,"changed":[],
            "grants":[{"grant_id":GrantId::new(),"principal_id":PrincipalId::new_user(),
                "capability":"discover", "selector":{"kind":"follow"},"stays_active":true}]
        }]
    });
    exchange(preflight(&listener, &pins.info()), client.verify_identity()).await??;
    let serve = respond(&listener, "201 Created", PUBLISH, response.clone());
    assert!(matches!(
        exchange(serve, client.publish_profile("reports", &body)).await?,
        Err(ClientError::ResponseMismatch)
    ));
    let mut retry = response.clone();
    retry["outcome"] = json!("unchanged");
    let serve = respond(&listener, "200 OK", PUBLISH, retry);
    exchange(serve, client.publish_profile("reports", &body)).await??;
    let mut changed = response.clone();
    changed["impact"][0]["changed"] = json!(["n0"]);
    let serve = respond(&listener, "201 Created", PUBLISH, changed);
    exchange(serve, client.publish_profile("reports", &body)).await??;

    // One more name may have disappeared from an unreported destination.
    body.ordered_bindings.pop();
    for field in ["before", "after"] {
        response["impact"][0][field] = json!(&names[..names.len() - 1]);
    }
    let serve = respond(&listener, "201 Created", PUBLISH, response);
    exchange(serve, client.publish_profile("reports", &body)).await??;
    Ok(())
}

#[tokio::test]
async fn publish_impact_covers_whole_revisions_on_selected_upstreams() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let profile = ProfileId::new();
    let mut body = sample(pins, profile, EditionId::new())?;
    let upstream = UpstreamId::new();
    let other = UpstreamId::new();
    let impact = |target, names| {
        json!({
            "target":target, "before":[], "after":names, "changed":[],
            "grants":[{"grant_id":GrantId::new(),"principal_id":PrincipalId::new_user(),
                "capability":"discover", "selector":{"kind":"follow"},"stays_active":true}]
        })
    };
    let target = |id| json!({"kind":"upstream","upstream_id":id});
    let node = || json!({"kind":"node","node_id":NodeId::new()});
    let contract = UpstreamContractDependency {
        upstream_id: upstream,
        contract_digest: "c".repeat(64),
    };
    let both = json!(["one", "two"]);
    let mut response = json!({
        "hub_id":pins.hub,"history_id":pins.history,"slug":"reports","profile_id":profile,
        "edition_id":EditionId::new(),"version":2,"access_revision":8,"outcome":"updated"
    });
    exchange(preflight(&listener, &pins.info()), client.verify_identity()).await??;
    for (selected, group, valid) in [
        (false, impact(target(other), json!([])), true),
        (false, impact(target(other), both.clone()), false),
        (false, impact(node(), json!(["one"])), false),
        (true, impact(target(upstream), both.clone()), true),
        (true, impact(target(upstream), json!([])), false),
        (true, impact(target(upstream), json!(["two"])), false),
        (true, impact(target(other), both.clone()), false),
        (true, impact(node(), both.clone()), false),
    ] {
        body.dependencies.selected_upstreams = if selected {
            vec![contract.clone()]
        } else {
            vec![]
        };
        response["impact"] = json!([group]);
        let serve = respond(&listener, "201 Created", PUBLISH, response.clone());
        let result = exchange(serve, client.publish_profile("reports", &body)).await?;
        if valid {
            result?;
        } else {
            assert!(
                matches!(result, Err(ClientError::ResponseMismatch)),
                "{group}"
            );
        }
    }
    // Both names use one managed definition. A change to the same name
    // must be reported consistently on all targets it retains.
    body.dependencies.selected_upstreams.clear();
    let unchanged = || {
        let mut group = impact(node(), both.clone());
        group["before"] = both.clone();
        group
    };
    let mut changed = unchanged();
    changed["changed"] = both.clone();
    // Both groups project the same previous order. Two distinct names
    // cannot both precede an unchanged second name.
    let mut left = unchanged();
    left["before"] = json!(["left", "two"]);
    let mut right = unchanged();
    right["before"] = json!(["right", "two"]);
    let mut shared = unchanged();
    shared["before"] = left["before"].clone();
    let mut first = unchanged();
    first["before"] = json!(["left", "right"]);
    let mut second = unchanged();
    second["before"] = json!(["right", "left"]);
    let mut too_many: Vec<_> = (0..efferian_protocol::MAX_FIXED_TARGET_NODES)
        .map(|_| unchanged())
        .collect();
    response["impact"] = json!(too_many);
    let serve = respond(&listener, "201 Created", PUBLISH, response.clone());
    exchange(serve, client.publish_profile("reports", &body)).await??;
    too_many.push(unchanged());
    let added = impact(node(), both.clone());
    let mut removed = unchanged();
    removed["after"] = json!([]);
    for bad in [
        json!([changed, unchanged()]),
        json!([unchanged(), added]),
        json!([removed, unchanged()]),
        json!([left, right]),
        json!([first, second]),
        json!(too_many),
    ] {
        response["impact"] = bad;
        let serve = respond(&listener, "201 Created", PUBLISH, response.clone());
        assert!(matches!(
            exchange(serve, client.publish_profile("reports", &body)).await?,
            Err(ClientError::ResponseMismatch)
        ));
    }
    let same_predecessor = json!([left, shared]);
    left["changed"] = json!(["two"]);
    right["changed"] = json!(["two"]);
    for valid in [
        json!([changed, added]),
        json!([removed, changed]),
        same_predecessor,
        json!([left, right]),
    ] {
        response["impact"] = valid;
        let serve = respond(&listener, "201 Created", PUBLISH, response.clone());
        exchange(serve, client.publish_profile("reports", &body)).await??;
    }

    // Tool identity fixes the kind across versions. Definition identity
    // fixes the entire target set even across different tools.
    let mut versions = body.clone();
    versions.ordered_bindings[1].tool_version = std::num::NonZeroU64::MIN;
    versions.ordered_bindings[1].definition_digest = "b".repeat(64);
    versions.dependencies.selected_upstreams = vec![contract.clone()];
    let mut copies = body.clone();
    copies.ordered_bindings[1].tool_id = ToolId::new();
    let local = impact(node(), json!(["two"]));
    let remote = impact(target(upstream), json!(["one"]));
    for (request, groups) in [
        (&versions, json!([remote, local])),
        (&versions, json!([remote])),
        (&versions, json!([local])),
        (&copies, json!([local])),
    ] {
        response["impact"] = groups;
        let serve = respond(&listener, "201 Created", PUBLISH, response.clone());
        assert!(matches!(
            exchange(serve, client.publish_profile("reports", request)).await?,
            Err(ClientError::ResponseMismatch)
        ));
    }
    // Two tools share an unseen definition in one version each. If "one"
    // reaches a Node, neither tool can supply the selected external contract.
    let mut linked = versions.clone();
    let other_tool = ToolId::new();
    let mut bridge = linked.ordered_bindings[1].clone();
    bridge.tool_id = other_tool;
    bridge.public_name = "three".into();
    let mut last = linked.ordered_bindings[0].clone();
    last.tool_id = other_tool;
    last.public_name = "four".into();
    last.definition_digest = "d".repeat(64);
    linked.ordered_bindings.extend([bridge, last]);
    response["impact"] = json!([impact(node(), json!(["one"]))]);
    let serve = respond(&listener, "201 Created", PUBLISH, response.clone());
    assert!(matches!(
        exchange(serve, client.publish_profile("reports", &linked)).await?,
        Err(ClientError::ResponseMismatch)
    ));
    // No grants on the provider, or an independent second tool.
    let mut unlinked = linked.clone();
    unlinked.ordered_bindings[2].definition_digest = "f".repeat(64);
    for (request, names) in [(&linked, json!([])), (&unlinked, json!(["one"]))] {
        response["impact"] = json!([impact(node(), names)]);
        let serve = respond(&listener, "201 Created", PUBLISH, response.clone());
        exchange(serve, client.publish_profile("reports", request)).await??;
    }

    // Different revisions may legitimately refer to different providers.
    versions
        .dependencies
        .selected_upstreams
        .push(UpstreamContractDependency {
            upstream_id: other,
            contract_digest: "e".repeat(64),
        });
    // Even with a provider outside the report, a chain of shared
    // definitions cannot connect a visible Node to a visible provider.
    linked.dependencies = versions.dependencies.clone();
    response["impact"] = json!([remote, impact(node(), json!(["four"]))]);
    let serve = respond(&listener, "201 Created", PUBLISH, response.clone());
    assert!(matches!(
        exchange(serve, client.publish_profile("reports", &linked)).await?,
        Err(ClientError::ResponseMismatch)
    ));
    response["impact"] = json!([remote]);
    let serve = respond(&listener, "201 Created", PUBLISH, response.clone());
    exchange(serve, client.publish_profile("reports", &linked)).await??;
    for groups in [
        json!([remote]),
        json!([remote, impact(target(other), json!(["two"]))]),
    ] {
        response["impact"] = groups;
        let serve = respond(&listener, "201 Created", PUBLISH, response.clone());
        exchange(serve, client.publish_profile("reports", &versions)).await??;
    }

    // Both aliases reach the provider. A separate revision can cover several
    // Nodes, including when there is no grant on the provider itself.
    let mut managed = body.ordered_bindings[0].clone();
    managed.public_name = "local".into();
    managed.tool_id = ToolId::new();
    managed.definition_digest = "d".repeat(64);
    body.ordered_bindings.insert(1, managed);
    body.dependencies.selected_upstreams = vec![contract];
    let first = impact(node(), json!(["local"]));
    let second = impact(node(), json!(["local"]));
    let provider = impact(target(upstream), both);
    for groups in [json!([first, second]), json!([first, second, provider])] {
        response["impact"] = groups;
        let serve = respond(&listener, "201 Created", PUBLISH, response.clone());
        exchange(serve, client.publish_profile("reports", &body)).await??;
    }
    response["impact"][0]["after"] = json!(["one", "two"]);
    let serve = respond(&listener, "201 Created", PUBLISH, response);
    assert!(matches!(
        exchange(serve, client.publish_profile("reports", &body)).await?,
        Err(ClientError::ResponseMismatch)
    ));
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
    let mut conflicting = body.clone();
    conflicting.ordered_bindings[1].definition_digest = "f".repeat(64);
    let conflict = async {
        let (mut socket, _) = listener.accept().await?;
        assert!(read_request(&mut socket).await?.starts_with(PUBLISH));
        let problem =
            ProblemDetails::new(409, "revision_conflict", "Conflict", false, TraceId::new());
        reply(
            &mut socket,
            "409 Conflict",
            "Content-Type: application/problem+json\r\n",
            &serde_json::to_vec(&problem)?,
        )
        .await?;
        Ok(())
    };
    let error = exchange(conflict, client.publish_profile("reports", &conflicting))
        .await?
        .err()
        .ok_or("lost conflict")?;
    assert_eq!(error.diagnostic_code(), Some("revision_conflict"));
    assert!(matches!(
        exchange(updated(), client.publish_profile("reports", &conflicting)).await?,
        Err(ClientError::ResponseMismatch)
    ));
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
    let mut multiple = with_grant.clone();
    let grant = &with_grant["impact"][0]["grants"][0];
    let mut other = grant.clone();
    other["grant_id"] = json!(GrantId::new());
    multiple["impact"][0]["grants"] = json!([grant, other]);
    let serve = respond(&listener, "201 Created", PUBLISH, multiple.clone());
    assert!(matches!(
        exchange(serve, client.publish_profile("reports", &body)).await?,
        Err(ClientError::ResponseMismatch)
    ));
    // The same principal can hold distinct capabilities and selectors.
    let mut follow = other.clone();
    follow["grant_id"] = json!(GrantId::new());
    follow["selector"] = json!({"kind":"follow"});
    follow["stays_active"] = json!(true);
    other["capability"] = json!("invoke");
    multiple["impact"][0]["grants"] = json!([grant, other, follow]);
    let serve = respond(&listener, "201 Created", PUBLISH, multiple);
    exchange(serve, client.publish_profile("reports", &body)).await??;
    // The global position of "two" can stay at 2 even if this target
    // previously saw only "two". The first name may have been elsewhere.
    let mut partial = with_grant.clone();
    partial["impact"][0]["before"] = json!(["two"]);
    partial["impact"][0]["changed"] = json!([]);
    let serve = respond(&listener, "201 Created", PUBLISH, partial);
    exchange(serve, client.publish_profile("reports", &body)).await??;
    for (field, wrong) in [
        ("after", json!(["two", "one"])),
        ("before", json!(["one"])),
        ("after", json!(["one", "one"])),
        ("changed", json!(["two", "one"])),
        ("changed", json!([])),
        ("changed", json!(["two"])),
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
    let mut distinct = state.clone();
    distinct["edition"]["ordered_bindings"][1]["tool_version"] = json!(1);
    distinct["edition"]["ordered_bindings"][1]["definition_digest"] = json!("f".repeat(64));
    let serve = respond(&listener, "200 OK", &path, distinct);
    exchange(serve, client.get_profile("reports", Some(old))).await??;
    let pin = || json!({"account_id":AccountId::new(), "secret_version":1});
    let mut impossible = state.clone();
    let mut accounts = [pin(), pin()];
    accounts.sort_by_key(|account| account["account_id"].to_string());
    impossible["edition"]["dependencies"]["static_accounts"] = json!(accounts);
    let serve = respond(&listener, "200 OK", &path, impossible);
    assert!(matches!(
        exchange(serve, client.get_profile("reports", Some(old))).await?,
        Err(ClientError::ResponseMismatch)
    ));
    for (field, wrong) in [
        (
            "/edition/ordered_bindings/1/definition_digest",
            json!("f".repeat(64)),
        ),
        ("/edition/edition_id", json!(last)),
        ("/edition/version", json!(3)),
        ("/edition/profile_id", json!(ProfileId::new())),
        ("/edition/published_by", json!(PrincipalId::new_service())),
        ("/edition/published_by", json!(PrincipalId::new_agent())),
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
