use efferian_client::ProfilePlanRequest;
use efferian_protocol::{canonical_json_sha256, compute_input_schema_sha256, sha256_hex};

use super::*;

fn slug() -> Expected<'static> {
    Expected::default().path("slug", SLUG)
}

fn destination() -> Value {
    json!({
        "url":"https://catalog.example/mcp?branch=one",
        "headers":{"x-scope":"testing"},
        "registration_mode":"streamable_http"
    })
}

fn registration() -> Value {
    let mut body = destination();
    body["expected"] = json!({"kind":"absent"});
    body["context_approved"] = json!(true);
    body
}

fn upstream() -> TestResult<Value> {
    Ok(json!({
        "slug":SLUG, "upstream_id":UPSTREAM, "config_version":1,
        "registration_mode":"streamable_http", "context_approved":true, "available":true,
        "address":"https://catalog.example/mcp", "destination_digest":canonical_json_sha256(&destination())?
    }))
}

fn binding() -> Value {
    json!({
        "public_name":"count", "curated_featured":true, "execution_mode":"auto",
        "inline_wait_ms":15000, "tool_id":TOOL, "tool_version":1, "definition_digest":DIGEST
    })
}

fn account() -> Value {
    json!({"account_id":ACCOUNT, "secret_version":1})
}

fn composition() -> Value {
    json!({
        "discovery_mode":"curated", "ordered_bindings":[binding()],
        "dependencies":{"static_accounts":[account()],"selected_upstreams":[]}
    })
}

fn publication() -> Value {
    let mut body = composition();
    body["hub_id"] = json!(HUB);
    body["history_id"] = json!(HISTORY);
    body["slug"] = json!(SLUG);
    body["profile"] = json!({"kind":"create_if_absent"});
    body["base"] = json!({"kind":"absent"});
    body["access_revision"] = json!(5);
    body
}

fn revision() -> TestResult<Value> {
    let definition = &candidate()["definition"];
    let code = definition["spec"]["code"]
        .as_str()
        .ok_or("missing fixture script")?;
    Ok(json!({
        "tool_id":TOOL, "tool_version":1, "definition_digest":DIGEST,
        "input_schema_sha256":compute_input_schema_sha256(&definition["input_schema"])?,
        "runtime_ms":10000,"node_ids":[NODE],"max_output_bytes":4096,
        "account_id":ACCOUNT, "field_digests":{
            "description":canonical_json_sha256(&definition["description"])?,
            "annotations":canonical_json_sha256(&definition["annotations"])?,
            "args":canonical_json_sha256(&definition["spec"]["args"])?,
            "env":canonical_json_sha256(&definition["spec"]["env"])?
        },
        "details":{"kind":"script","interpreter":"/usr/bin/python3","cwd":"/srv/worker",
            "io":"json","code_sha256":sha256_hex(code.as_bytes())}
    }))
}

pub(super) fn response_fixture(schema: &str, status: u16) -> TestResult<Value> {
    let outcome = if status == 201 {
        "created"
    } else {
        "unchanged"
    };
    Ok(match schema {
        "UpstreamPutResponse" => json!({"outcome":outcome,"upstream":upstream()?}),
        "UpstreamDetail" => {
            let tool = json!({
                "name":"summary", "description":"Daily totals",
                "input_schema":{"type":"object"},"output_schema":{"type":"object"},
                "annotations":{"readOnlyHint":true}
            });
            json!({"upstream":upstream()?, "discovered_at_ms":7,
                "tools":[{"tool":tool,"contract_digest":canonical_json_sha256(&tool)?}]})
        }
        "ProfilePlan" => json!({
            "publication":publication(), "outcome":"created", "impact":[],
            "diff":{"previous_mode":null, "disabled_at_ms":null, "revisions":[revision()?],
                "bindings":[{"public_name":"count","before":null,
                    "after":{"position":1,"binding":binding(),"account":account()}}]}
        }),
        "PublishResponse" => json!({
            "hub_id":HUB,"history_id":HISTORY,"slug":SLUG,"profile_id":PROFILE,
            "edition_id":EDITION,"version":1,"access_revision":5,"outcome":outcome,"impact":[]
        }),
        "ProfileState" => {
            let mut edition = composition();
            edition["profile_id"] = json!(PROFILE);
            edition["edition_id"] = json!(EDITION);
            edition["history_id"] = json!(HISTORY);
            edition["version"] = json!(1);
            edition["published_by"] = json!(USER);
            edition["published_at_ms"] = json!(15);
            edition["archive_expires_at_ms"] = Value::Null;
            json!({
                "hub_id":HUB,"history_id":HISTORY,"slug":SLUG,"profile_id":PROFILE,
                "active_edition_id":EDITION,"last_edition_id":EDITION,"last_version":1,
                "disabled_at_ms":null,"access_revision":5,"edition":edition
            })
        }
        "DisableProfileResponse" => json!({
            "hub_id":HUB,"history_id":HISTORY,"slug":SLUG,"profile_id":PROFILE,
            "edition_id":EDITION,"access_revision":6,"disabled_at_ms":20
        }),
        _ => return Err(format!("missing fixture for response schema {schema}").into()),
    })
}

pub(super) async fn exercise(contract: &mut Contract, client: &HubClient) -> TestResult {
    let put = check!(
        contract,
        "put_v1_upstreams_by_slug",
        201,
        slug().body(registration()),
        client.put_upstream(SLUG, &dto(&registration())?)
    );
    assert_eq!(put.outcome, Outcome::Created);
    let discover = json!({"upstream_id":UPSTREAM,"config_version":1});
    let catalog = check!(
        contract,
        "post_v1_upstreams_by_slug_discover",
        200,
        slug().body(discover.clone()),
        client.discover_upstream(SLUG, &dto(&discover)?)
    );
    assert_eq!(catalog.upstream, put.upstream);
    let read = check!(
        contract,
        "get_v1_upstreams_by_slug",
        200,
        slug(),
        client.get_upstream(SLUG)
    );
    assert_eq!(catalog, read);

    let mut request: ProfilePlanRequest = dto(&composition())?;
    request.ordered_bindings[0].inline_wait_ms = None;
    let plan = check!(
        contract,
        "post_v1_profiles_by_slug_plan",
        200,
        slug().body(composition()),
        client.plan_profile(SLUG, &request)
    );
    assert_eq!(serde_json::to_value(&plan.publication)?, publication());
    let published = check!(
        contract,
        "post_v1_profiles_by_slug_publish",
        201,
        slug().body(publication()),
        client.publish_profile(SLUG, &plan.publication)
    );
    assert_eq!(published.outcome, Outcome::Created);
    let state = check!(
        contract,
        "get_v1_profiles_by_slug",
        200,
        slug().query(&[("edition_id", EDITION)]),
        client.get_profile(SLUG, Some(published.edition_id))
    );
    let edition = state.edition.ok_or("no selected edition")?;
    assert_eq!(serde_json::to_value(edition.composition())?, composition());
    let disable = json!({"profile_id":PROFILE,"edition_id":EDITION,"access_revision":5});
    let disabled = check!(
        contract,
        "post_v1_profiles_by_slug_disable",
        200,
        slug().body(disable.clone()),
        client.disable_profile(SLUG, &dto(&disable)?)
    );
    assert_eq!(disabled.access_revision, 6);
    Ok(())
}

#[tokio::test]
async fn validated_create_retries_and_current_profile_match_the_contract() -> TestResult {
    let (mut contract, client) = Contract::start().await?;
    let upstream = check!(
        contract,
        "put_v1_upstreams_by_slug",
        200,
        slug().preflight().body(registration()),
        client.put_upstream(SLUG, &dto(&registration())?)
    );
    assert_eq!(upstream.outcome, Outcome::Unchanged);
    let retry = check!(
        contract,
        "post_v1_profiles_by_slug_publish",
        200,
        slug().body(publication()),
        client.publish_profile(SLUG, &dto(&publication())?)
    );
    assert_eq!(retry.outcome, Outcome::Unchanged);
    let state = check!(
        contract,
        "get_v1_profiles_by_slug",
        200,
        slug(),
        client.get_profile(SLUG, None)
    );
    assert_eq!(state.active_edition_id, Some(retry.edition_id));
    Ok(())
}
