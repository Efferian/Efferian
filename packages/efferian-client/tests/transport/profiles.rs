use efferian_client::{DisableProfileRequest, ProfileExpected, Publication};
use efferian_protocol::{AccountId, EditionId, GrantId, MAX_API_BODY_BYTES, ProfileId, UpstreamId};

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
        "expected":{"kind":"existing","profile_id":profile,"edition_id":base},
        "access_revision":8,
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

fn composition_of(publication: &Publication) -> efferian_client::ProfilePlanRequest {
    efferian_client::ProfilePlanRequest {
        discovery_mode: publication.discovery_mode,
        ordered_bindings: publication.ordered_bindings.clone(),
        dependencies: publication.dependencies.clone(),
    }
}

#[tokio::test]
async fn plan_rejects_an_unrelated_composition_or_misleading_review() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let (publication, response) = managed_plan(pins)?;
    let request = composition_of(&publication);
    let binding = &request.ordered_bindings[0];
    let serve = async {
        preflight(&listener, &pins.info()).await?;
        respond(&listener, "200 OK", PLAN, response.clone()).await
    };
    exchange(serve, client.plan_profile("reports", &request)).await??;
    let grant = &response["impact"][0]["grants"][0];
    let mut duplicate = grant.clone();
    duplicate["grant_id"] = json!(GrantId::new());
    for (field, wrong) in [
        ("/impact/0/grants", json!([grant, duplicate])),
        ("/publication/hub_id", json!(HubId::new())),
        ("/publication/history_id", json!(HistoryId::new())),
        ("/publication/slug", json!("different")),
        ("/publication/expected", json!({"kind":"absent"})),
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
        ("/diff/revisions/0/runtime_ms", json!(0)),
        ("/diff/revisions/0/runtime_ms", json!(u64::MAX)),
        ("/diff/revisions/0/max_output_bytes", Value::Null),
        ("/diff/revisions/0/max_output_bytes", json!(2_000_000)),
        ("/diff/revisions/0/node_ids", json!([])),
        (
            "/diff/revisions/0/node_ids",
            json!([
                response["diff"]["revisions"][0]["node_ids"][0],
                response["diff"]["revisions"][0]["node_ids"][0]
            ]),
        ),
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
        let err = exchange(serve, client.plan_profile("reports", &request))
            .await?
            .err()
            .ok_or_else(|| format!("accepted tampered {field}"))?;
        assert!(
            matches!(
                err,
                ClientError::ResponseMismatch(_)
                    | ClientError::HubIdentityMismatch
                    | ClientError::HistoryChanged
            ),
            "{field}: {err}"
        );
    }
    let mut json_zero = response.clone();
    json_zero["diff"]["revisions"][0]["details"]["io"] = json!("json");
    json_zero["diff"]["revisions"][0]["max_output_bytes"] = json!(0);
    let serve = respond(&listener, "200 OK", PLAN, json_zero);
    assert!(matches!(
        exchange(serve, client.plan_profile("reports", &request)).await?,
        Err(ClientError::ResponseMismatch("profile plan revisions"))
    ));

    // Dedicated SSH fixture with matching field_digests("ssh") and positive
    // controls for both valid auth modes (identity_file XOR account_id).
    let mut ssh_identity = response.clone();
    ssh_identity["diff"]["revisions"][0]["details"] = json!({
        "kind":"ssh","host":"box.example","port":22,"user":"ops",
        "known_hosts_file":"/etc/known_hosts","identity_file":"/etc/ssh/id_ed25519"
    });
    ssh_identity["diff"]["revisions"][0]["field_digests"] = field_digests("ssh")?;
    let serve = respond(&listener, "200 OK", PLAN, ssh_identity.clone());
    exchange(serve, client.plan_profile("reports", &request)).await??;

    for (field, wrong) in [
        ("/diff/revisions/0/details/port", json!(0)),
        ("/diff/revisions/0/details/identity_file", Value::Null),
    ] {
        let mut bad_ssh = ssh_identity.clone();
        *bad_ssh.pointer_mut(field).ok_or("missing ssh field")? = wrong;
        let serve = respond(&listener, "200 OK", PLAN, bad_ssh);
        assert!(
            matches!(
                exchange(serve, client.plan_profile("reports", &request)).await?,
                Err(ClientError::ResponseMismatch("profile plan revisions"))
            ),
            "{field}"
        );
    }

    let ssh_account = AccountId::new();
    let mut ssh_pub = publication.clone();
    ssh_pub.dependencies = serde_json::from_value(json!({
        "static_accounts":[{"account_id":ssh_account,"secret_version":1}],
        "selected_upstreams":[]
    }))?;
    let ssh_req = composition_of(&ssh_pub);
    let mut ssh_with_account = ssh_identity;
    ssh_with_account["publication"] = json!(ssh_pub);
    ssh_with_account["diff"]["revisions"][0]["account_id"] = json!(ssh_account);
    ssh_with_account["diff"]["revisions"][0]["details"]["identity_file"] = Value::Null;
    let serve = respond(&listener, "200 OK", PLAN, ssh_with_account.clone());
    exchange(serve, client.plan_profile("reports", &ssh_req)).await??;

    let mut ssh_both_auth = ssh_with_account;
    ssh_both_auth["diff"]["revisions"][0]["details"]["identity_file"] =
        json!("/etc/ssh/id_ed25519");
    let serve = respond(&listener, "200 OK", PLAN, ssh_both_auth);
    assert!(matches!(
        exchange(serve, client.plan_profile("reports", &ssh_req)).await?,
        Err(ClientError::ResponseMismatch("profile plan revisions"))
    ));

    // Managed revision node_ids must be strictly ascending.
    let mut nodes = [NodeId::new(), NodeId::new()];
    nodes.sort();
    let mut unsorted_nodes = response.clone();
    unsorted_nodes["diff"]["revisions"][0]["node_ids"] = json!([nodes[1], nodes[0]]);
    let serve = respond(&listener, "200 OK", PLAN, unsorted_nodes);
    assert!(matches!(
        exchange(serve, client.plan_profile("reports", &request)).await?,
        Err(ClientError::ResponseMismatch("profile plan revisions"))
    ));

    // Http and Command details must be validated by RevisionReview::validate
    // (positive Http control passes; query-bearing base_url and relative cwd fail).
    let mut http_ok = response.clone();
    http_ok["diff"]["revisions"][0]["details"] = json!({
        "kind": "http",
        "method": "GET",
        "base_url": "https://api.example/v1",
        "path_segments": [],
    });
    http_ok["diff"]["revisions"][0]["field_digests"] = field_digests("http")?;
    let serve = respond(&listener, "200 OK", PLAN, http_ok.clone());
    exchange(serve, client.plan_profile("reports", &request)).await??;
    let mut bad_http = http_ok;
    bad_http["diff"]["revisions"][0]["details"]["base_url"] =
        json!("https://api.example/v1?secret=1");
    let serve = respond(&listener, "200 OK", PLAN, bad_http);
    assert!(matches!(
        exchange(serve, client.plan_profile("reports", &request)).await?,
        Err(ClientError::ResponseMismatch("profile plan revisions"))
    ));
    let mut bad_cmd = response.clone();
    bad_cmd["diff"]["revisions"][0]["details"]["cwd"] = json!("relative/path");
    let serve = respond(&listener, "200 OK", PLAN, bad_cmd);
    assert!(matches!(
        exchange(serve, client.plan_profile("reports", &request)).await?,
        Err(ClientError::ResponseMismatch("profile plan revisions"))
    ));

    // UpstreamRef revision must reject query-bearing address and invalid tool_name.
    let upstream_id = UpstreamId::new();
    let contract_digest = "e".repeat(64);
    let mut up_pub = publication;
    up_pub.dependencies = serde_json::from_value(json!({
        "static_accounts":[],
        "selected_upstreams":[{"upstream_id":upstream_id,"contract_digest":contract_digest}]
    }))?;
    let up_req = composition_of(&up_pub);
    let mut up_ok = response;
    up_ok["publication"] = json!(up_pub);
    up_ok["diff"]["revisions"][0]["max_output_bytes"] = Value::Null;
    up_ok["diff"]["revisions"][0]["node_ids"] = json!([]);
    up_ok["diff"]["revisions"][0]["details"] = json!({
        "kind":"upstream_ref",
        "upstream_id":upstream_id,
        "address":"https://ci.example/mcp",
        "destination_digest":"a".repeat(64),
        "tool_name":"jobs",
        "contract_digest":contract_digest,
        "account_mode":"none",
        "output_schema_sha256":null
    });
    up_ok["diff"]["revisions"][0]["field_digests"] = field_digests("upstream_ref")?;
    up_ok["impact"][0]["target"] = json!({"kind":"upstream","upstream_id":upstream_id});
    let serve = respond(&listener, "200 OK", PLAN, up_ok.clone());
    exchange(serve, client.plan_profile("reports", &up_req)).await??;
    for (field, wrong) in [
        (
            "/diff/revisions/0/details/address",
            json!("https://ci.example/mcp?secret=1"),
        ),
        ("/diff/revisions/0/details/tool_name", json!("..")),
    ] {
        let mut bad_up = up_ok.clone();
        *bad_up.pointer_mut(field).ok_or("missing upstream field")? = wrong;
        let serve = respond(&listener, "200 OK", PLAN, bad_up);
        assert!(
            matches!(
                exchange(serve, client.plan_profile("reports", &up_req)).await?,
                Err(ClientError::ResponseMismatch("profile plan revisions"))
            ),
            "{field}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn review_binds_selected_dependencies_and_after_diff_entries() -> TestResult {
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
    let request = composition_of(&publication);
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
    for (field, wrong) in [
        ("/diff/revisions/0/field_digests", json!({})),
        ("/diff/revisions/0/account_id", Value::Null),
        ("/diff/revisions/0/details/account_mode", json!("none")),
        ("/diff/revisions/0/runtime_ms", json!(300_001)),
        ("/diff/revisions/0/max_output_bytes", json!(1024)),
        ("/diff/revisions/0/node_ids", json!([NodeId::new()])),
        (
            "/diff/revisions/0/details/contract_digest",
            json!("f".repeat(64)),
        ),
        (
            "/diff/revisions/0/details/upstream_id",
            json!(UpstreamId::new()),
        ),
        ("/diff/bindings/1/after/account/secret_version", json!(3)),
        ("/diff/bindings/1/after/position", json!(1)),
        ("/diff/bindings/0/before/position", json!(0)),
        ("/diff/bindings/1/before/position", json!(1)),
        (
            "/diff/bindings/0/before/binding/tool_id",
            json!(ToolId::new()),
        ),
        (
            "/diff/bindings/0/before/binding/definition_digest",
            json!("f".repeat(64)),
        ),
        ("/diff/bindings/0/before/account", Value::Null),
        (
            "/diff/bindings/0/before/binding/inline_wait_ms",
            json!(25_001),
        ),
        ("/impact/0/grants/0/stays_active", json!(true)),
        ("/impact/0/after", json!(["one"])),
        ("/impact/0/before", json!(["two"])),
        ("/impact/0/changed", json!(["two"])),
    ] {
        let mut tampered = response.clone();
        *tampered.pointer_mut(field).ok_or("missing fixture field")? = wrong;
        let serve = respond(&listener, "200 OK", PLAN, tampered);
        assert!(
            matches!(
                exchange(serve, client.plan_profile("reports", &request)).await?,
                Err(ClientError::ResponseMismatch(_))
            ),
            "{field}"
        );
    }

    // Extra unused revision review entries must be rejected.
    let mut extra_rev = response.clone();
    extra_rev["diff"]["revisions"]
        .as_array_mut()
        .ok_or("revisions")?
        .push(json!({
            "tool_id": ToolId::new(),
            "tool_version": 1,
            "definition_digest": "d".repeat(64),
            "input_schema_sha256": "e".repeat(64),
            "runtime_ms": 1000,
            "max_output_bytes": 1024,
            "account_id": Value::Null,
            "node_ids": [NodeId::new()],
            "details": {"kind": "command", "program": "/bin/echo", "cwd": "/work", "io": "text"},
            "field_digests": field_digests("command")?,
        }));
    let serve = respond(&listener, "200 OK", PLAN, extra_rev);
    assert!(matches!(
        exchange(serve, client.plan_profile("reports", &request)).await?,
        Err(ClientError::ResponseMismatch("profile plan revisions"))
    ));

    // Reconstructed previous edition must reject: 0-binding hidden deletions,
    // position collisions with unchanged bindings, position gaps, unnormalized
    // before.binding (Auto + inline_wait_ms: null), inconsistent secret_version
    // across before bindings, and reordered impact.before.
    let mut zero_before = response.clone();
    zero_before["diff"]["bindings"] = json!([
        {
            "public_name": request.ordered_bindings[0].public_name,
            "before": Value::Null,
            "after": {"position": 1, "binding": request.ordered_bindings[0], "account": version(4)},
        },
        {
            "public_name": request.ordered_bindings[1].public_name,
            "before": Value::Null,
            "after": {"position": 2, "binding": request.ordered_bindings[1], "account": version(4)},
        },
    ]);
    zero_before["impact"][0]["before"] = json!([]);
    zero_before["impact"][0]["changed"] = json!([]);
    let serve = respond(&listener, "200 OK", PLAN, zero_before);
    assert!(matches!(
        exchange(serve, client.plan_profile("reports", &request)).await?,
        Err(ClientError::ResponseMismatch("profile plan binding diff"))
    ));

    let mut pos_gap = response.clone();
    pos_gap["diff"]["bindings"][1]["before"]["position"] = json!(5);
    let serve = respond(&listener, "200 OK", PLAN, pos_gap);
    assert!(matches!(
        exchange(serve, client.plan_profile("reports", &request)).await?,
        Err(ClientError::ResponseMismatch("profile plan binding diff"))
    ));

    let mut unnormalized_before = response.clone();
    unnormalized_before["diff"]["bindings"][0]["before"]["binding"]
        .as_object_mut()
        .ok_or("expected binding object")?
        .remove("inline_wait_ms");
    let serve = respond(&listener, "200 OK", PLAN, unnormalized_before);
    assert!(matches!(
        exchange(serve, client.plan_profile("reports", &request)).await?,
        Err(ClientError::ResponseMismatch("profile plan binding diff"))
    ));

    let mut inconsistent_secret = response.clone();
    inconsistent_secret["diff"]["bindings"][1]["before"]["account"]["secret_version"] = json!(5);
    let serve = respond(&listener, "200 OK", PLAN, inconsistent_secret);
    assert!(matches!(
        exchange(serve, client.plan_profile("reports", &request)).await?,
        Err(ClientError::ResponseMismatch("profile plan binding diff"))
    ));

    let mut reordered_before = response.clone();
    reordered_before["impact"][0]["before"] = json!(["two", "one"]);
    let serve = respond(&listener, "200 OK", PLAN, reordered_before);
    assert!(matches!(
        exchange(serve, client.plan_profile("reports", &request)).await?,
        Err(ClientError::ResponseMismatch("impact bindings"))
    ));

    // Collision between change.before.position and an unchanged binding's position.
    let mut pos_collision = response.clone();
    pos_collision["diff"]["bindings"] = json!([
        {
            "public_name": "removed_tool",
            "before": {
                "position": 1,
                "binding": {
                    "public_name": "removed_tool",
                    "tool_id": request.ordered_bindings[0].tool_id,
                    "tool_version": request.ordered_bindings[0].tool_version,
                    "definition_digest": request.ordered_bindings[0].definition_digest,
                    "execution_mode": "auto",
                    "inline_wait_ms": 15_000,
                    "curated_featured": false,
                },
                "account": version(4),
            },
            "after": Value::Null,
        }
    ]);
    let serve = respond(&listener, "200 OK", PLAN, pos_collision);
    assert!(matches!(
        exchange(serve, client.plan_profile("reports", &request)).await?,
        Err(ClientError::ResponseMismatch("profile plan binding diff"))
    ));

    // Created and disabled re-enable plans (previous_mode = None) MUST include
    // every binding from publication.ordered_bindings in diff.bindings.
    let mut created = response.clone();
    created["outcome"] = json!("created");
    created["publication"]["expected"] = json!({"kind": "absent"});
    created["diff"]["previous_mode"] = Value::Null;
    created["diff"]["disabled_at_ms"] = Value::Null;
    created["diff"]["bindings"] = json!([]);
    created["impact"] = json!([]);
    let serve = respond(&listener, "200 OK", PLAN, created);
    assert!(matches!(
        exchange(serve, client.plan_profile("reports", &request)).await?,
        Err(ClientError::ResponseMismatch(_))
    ));
    let mut reenable = response;
    reenable["outcome"] = json!("updated");
    reenable["diff"]["previous_mode"] = Value::Null;
    reenable["diff"]["disabled_at_ms"] = json!(5000);
    reenable["diff"]["bindings"] = json!([{
        "public_name": request.ordered_bindings[0].public_name,
        "before": Value::Null,
        "after": {
            "position": 1,
            "binding": request.ordered_bindings[0],
            "account": version(4),
        },
    }]);
    reenable["impact"] = json!([]);
    let serve = respond(&listener, "200 OK", PLAN, reenable);
    assert!(matches!(
        exchange(serve, client.plan_profile("reports", &request)).await?,
        Err(ClientError::ResponseMismatch(_))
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
        exchange(lost, client.publish_profile(&body))
            .await?
            .is_err_and(|e| e.is_transport())
    );
    let updated = || respond(&listener, "201 Created", PUBLISH, response.clone());
    exchange(updated(), client.publish_profile(&body)).await??;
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
    let error = exchange(conflict, client.publish_profile(&body))
        .await?
        .err()
        .ok_or("lost conflict")?;
    assert_eq!(error.diagnostic_code(), Some("revision_conflict"));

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
    exchange(serve, client.publish_profile(&body)).await??;

    // General PublishResponse TargetImpact invariants tested on Outcome::Updated
    // (never masked by Outcome::Unchanged rules): after subsequence, changed
    // subsequence of after, changed subset of before, duplicate before, and
    // Target::Upstream absent from publication.dependencies.selected_upstreams.
    for (field, wrong) in [
        ("/impact/0/after", json!(["two", "one"])),
        ("/impact/0/changed", json!(["two", "one"])),
        ("/impact/0/before", json!(["one"])),
        ("/impact/0/before", json!(["one", "one"])),
        (
            "/impact/0/target",
            json!({"kind": "upstream", "upstream_id": UpstreamId::new()}),
        ),
    ] {
        let mut bad = with_grant.clone();
        *bad.pointer_mut(field).ok_or("missing field")? = wrong;
        let serve = respond(&listener, "201 Created", PUBLISH, bad);
        assert!(
            matches!(
                exchange(serve, client.publish_profile(&body)).await?,
                Err(ClientError::ResponseMismatch("impact bindings"))
            ),
            "{field}"
        );
    }
    let mut multiple = with_grant.clone();
    let grant = &with_grant["impact"][0]["grants"][0];
    let mut other = grant.clone();
    other["grant_id"] = json!(GrantId::new());
    multiple["impact"][0]["grants"] = json!([grant, other]);
    let serve = respond(&listener, "201 Created", PUBLISH, multiple.clone());
    assert!(matches!(
        exchange(serve, client.publish_profile(&body)).await?,
        Err(ClientError::ResponseMismatch(_))
    ));
    // The same principal can hold distinct capabilities and selectors.
    let mut follow = other.clone();
    follow["grant_id"] = json!(GrantId::new());
    follow["selector"] = json!({"kind":"follow"});
    follow["stays_active"] = json!(true);
    other["capability"] = json!("invoke");
    multiple["impact"][0]["grants"] = json!([grant, other, follow]);
    let serve = respond(&listener, "201 Created", PUBLISH, multiple);
    exchange(serve, client.publish_profile(&body)).await??;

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
            exchange(serve, client.publish_profile(&body))
                .await?
                .is_err(),
            "{field}"
        );
    }
    response["outcome"] = json!("unchanged");
    for absent in [false, true] {
        let mut expected_resp = response.clone();
        if absent {
            body.expected = ProfileExpected::Absent;
            // Absent only accepts (201, created, v1, empty impact) or (200, unchanged, v1).
            for (status, outcome, version) in [
                ("200 OK", "unchanged", 2),
                ("201 Created", "created", 2),
                ("201 Created", "updated", 1),
                ("201 Created", "updated", 2),
            ] {
                let mut bad = response.clone();
                bad["outcome"] = json!(outcome);
                bad["version"] = json!(version);
                let serve = respond(&listener, status, PUBLISH, bad);
                assert!(
                    matches!(
                        exchange(serve, client.publish_profile(&body)).await?,
                        Err(ClientError::ResponseMismatch("profile publish outcome"))
                    ),
                    "{status}/{outcome}/v{version}"
                );
            }
            let mut created_with_impact = with_grant.clone();
            created_with_impact["outcome"] = json!("created");
            created_with_impact["version"] = json!(1);
            let serve = respond(&listener, "201 Created", PUBLISH, created_with_impact);
            assert!(matches!(
                exchange(serve, client.publish_profile(&body)).await?,
                Err(ClientError::ResponseMismatch("created profile impact"))
            ));
            expected_resp["version"] = json!(1);
        }
        let serve = respond(&listener, "200 OK", PUBLISH, expected_resp.clone());
        let retry = exchange(serve, client.publish_profile(&body)).await??;
        assert_eq!(retry.edition_id, edition);
        if !absent {
            // Unchanged with base = Some(base) and edition_id != base requires version > 1,
            // while edition_id == base allows version == 1.
            let mut bad_v1 = response.clone();
            bad_v1["version"] = json!(1);
            let serve = respond(&listener, "200 OK", PUBLISH, bad_v1);
            assert!(matches!(
                exchange(serve, client.publish_profile(&body)).await?,
                Err(ClientError::ResponseMismatch("profile publish outcome"))
            ));
            let mut same_base_v1 = response.clone();
            same_base_v1["edition_id"] = json!(base);
            same_base_v1["version"] = json!(1);
            let serve = respond(&listener, "200 OK", PUBLISH, same_base_v1);
            let same = exchange(serve, client.publish_profile(&body)).await??;
            assert_eq!(same.edition_id, base);
        }

        // PublishResponse TargetImpact must respect after subsequence, changed
        // subset of before/after, and Unchanged before == after invariants.
        let mut unchanged_impact = with_grant.clone();
        unchanged_impact["outcome"] = json!("unchanged");
        if absent {
            unchanged_impact["version"] = json!(1);
        }
        unchanged_impact["impact"][0]["before"] = json!(["one", "two"]);
        unchanged_impact["impact"][0]["after"] = json!(["one", "two"]);
        unchanged_impact["impact"][0]["changed"] = json!([]);
        unchanged_impact["impact"][0]["grants"][0]["selector"] = json!({"kind": "follow"});
        unchanged_impact["impact"][0]["grants"][0]["stays_active"] = json!(true);
        let serve = respond(&listener, "200 OK", PUBLISH, unchanged_impact.clone());
        if absent {
            // Even an idempotent Absent retry at v1 cannot carry grants, because
            // adding any grant bumps access_revision.
            assert!(matches!(
                exchange(serve, client.publish_profile(&body)).await?,
                Err(ClientError::ResponseMismatch("created profile impact"))
            ));
            continue;
        }
        exchange(serve, client.publish_profile(&body)).await??;
        // On an update retry (Existing(base) -> Unchanged(edition != base)),
        // an edition-pinned grant on `edition` is impossible at the same access_revision.
        let mut bad_pinned_retry = unchanged_impact.clone();
        bad_pinned_retry["impact"][0]["grants"][0]["selector"] =
            json!({"kind": "edition", "edition_id": edition});
        let serve = respond(&listener, "200 OK", PUBLISH, bad_pinned_retry);
        assert!(matches!(
            exchange(serve, client.publish_profile(&body)).await?,
            Err(ClientError::ResponseMismatch("impact grants"))
        ));
        // Direct no-op retry (Existing(base) -> Unchanged(base)) still allows Edition(base).
        let mut direct_pinned_retry = unchanged_impact.clone();
        direct_pinned_retry["edition_id"] = json!(base);
        direct_pinned_retry["impact"][0]["grants"][0]["selector"] =
            json!({"kind": "edition", "edition_id": base});
        let serve = respond(&listener, "200 OK", PUBLISH, direct_pinned_retry);
        exchange(serve, client.publish_profile(&body)).await??;
        for (field, wrong) in [
            ("/impact/0/after", json!(["two", "one"])),
            ("/impact/0/changed", json!(["one"])),
            ("/impact/0/before", json!(["one"])),
        ] {
            let mut bad = unchanged_impact.clone();
            *bad.pointer_mut(field).ok_or("missing field")? = wrong;
            let serve = respond(&listener, "200 OK", PUBLISH, bad);
            assert!(
                matches!(
                    exchange(serve, client.publish_profile(&body)).await?,
                    Err(ClientError::ResponseMismatch(_))
                ),
                "{field}"
            );
        }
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
                Err(ClientError::ResponseMismatch(_))
            ),
            "{field}"
        );
    }
    // An edition whose serialized composition exceeds MAX_API_BODY_BYTES must
    // be rejected even when `is_normalized()` holds.
    let mut oversized = state.clone();
    let template = body.ordered_bindings[0].clone();
    let oversized_bindings: Vec<efferian_protocol::PublicationBinding> = (0..140)
        .map(|i| efferian_protocol::PublicationBinding {
            public_name: format!("tool-{i:03}"),
            description_override: Some("d".repeat(1900)),
            ..template.clone()
        })
        .collect();
    assert!(serde_json::to_vec(&oversized_bindings)?.len() > MAX_API_BODY_BYTES);
    oversized["edition"]["ordered_bindings"] = json!(oversized_bindings);
    let serve = respond(&listener, "200 OK", &path, oversized);
    assert!(matches!(
        exchange(serve, client.get_profile("reports", Some(old))).await?,
        Err(ClientError::ResponseMismatch("profile edition"))
    ));
    let path = "GET /v1/profiles/reports ";
    let serve = respond(&listener, "200 OK", path, state.clone());
    assert!(matches!(
        exchange(serve, client.get_profile("reports", None)).await?,
        Err(ClientError::ResponseMismatch(_))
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
                Err(ClientError::ResponseMismatch(_))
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
        client.publish_profile(&body).await,
        Err(ClientError::HistoryChanged)
    ));
    body.history_id = pins.history;
    body.slug = "Bad!".into();
    assert!(matches!(
        client.publish_profile(&body).await,
        Err(ClientError::InvalidPathSegment)
    ));
    body.slug = "reports".into();
    body.ordered_bindings[0].inline_wait_ms = None;
    body.ordered_bindings[0].description_override = Some(String::new());
    let remaining = MAX_API_BODY_BYTES - serde_json::to_vec(&body)?.len();
    body.ordered_bindings[0].description_override = Some("x".repeat(remaining));
    assert_eq!(serde_json::to_vec(&body)?.len(), MAX_API_BODY_BYTES);
    assert!(matches!(
        client.publish_profile(&body).await,
        Err(ClientError::InvalidRequest(_))
    ));
    assert!(matches!(listener.into_std()?.accept(), Err(e) if e.kind()==io::ErrorKind::WouldBlock));
    Ok(())
}
