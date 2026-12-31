use efferian_client::{
    AccountPutRequest, ExecutionQuery, ToolPlanRequest, ToolPutRequest, ToolTestRequest,
};
use efferian_protocol::{ExecutionState, ResultAccess, canonical_json_sha256};

use super::*;

fn slug() -> Expected<'static> {
    Expected::default().path("slug", SLUG)
}

fn account() -> Expected<'static> {
    slug().query(&[("visibility", "shared")])
}

fn account_body(expected: Value) -> Value {
    json!({
        "expected": expected,
        "target": {"kind":"managed"},
        "secret": {"kind": "secret_kv", "entries": {"token": "fixture-value"}}
    })
}

fn stage_body(expected: Value) -> Value {
    json!({"candidate": candidate(), "expected": expected, "pins": tool_pins(), "proposed_version":1})
}

pub(super) async fn exercise(contract: &mut Contract, client: &HubClient) -> TestResult {
    let absent = json!({"kind": "absent"});
    let put = account_body(absent.clone());
    let created = check!(
        contract,
        "put_v1_accounts_by_slug",
        201,
        account().body(put.clone()),
        client.put_shared_account(SLUG, &dto(&put)?)
    );
    assert_eq!(created.outcome, Outcome::Created);
    let read = check!(
        contract,
        "get_v1_accounts_by_slug",
        200,
        account(),
        client.get_shared_account(SLUG)
    );
    assert_eq!(created.account, read);
    assert_eq!(serde_json::to_value(read.pin())?, account_pin());

    let plan_request = json!({"candidate": candidate()});
    let plan = check!(
        contract,
        "post_v1_tools_by_slug_plan",
        200,
        slug().body(plan_request.clone()),
        client.plan_tool(SLUG, &dto(&plan_request)?)
    );
    assert_eq!(
        plan.definition_digest,
        canonical_json_sha256(&candidate()["definition"])?
    );
    let stage = stage_body(absent);
    let revision = check!(
        contract,
        "put_v1_tools_by_slug",
        201,
        slug().body(stage.clone()),
        client.put_tool(SLUG, &dto(&stage)?)
    );
    assert_eq!(revision.pins, plan.pins);
    assert_eq!(revision.tool_version, plan.proposed_version);
    assert_eq!(revision.outcome, Outcome::Created);
    let run = check!(
        contract,
        "post_v1_tools_by_slug_test",
        200,
        slug().body(test_request()),
        client.test_tool(SLUG, &dto(&test_request())?)
    );
    assert_eq!(run.state, ExecutionState::Succeeded);
    assert_eq!(run.access, ResultAccess::Available);
    assert_eq!(run.tool_id, revision.tool_id);
    assert_eq!(run.credential_version, Some(read.secret_version));
    let query = ExecutionQuery {
        wait_ms: 25000,
        sensitive: true,
    };
    let get = check!(
        contract,
        "get_v1_executions_by_id",
        200,
        Expected::default()
            .path("id", EXECUTION)
            .query(&[("wait_ms", "25000"), ("sensitive", "true")]),
        client.get_execution(run.execution_id, &query)
    );
    assert_eq!(get, run);
    assert_eq!(serde_json::to_value(get.payload)?["value"], 2);
    Ok(())
}

#[tokio::test]
async fn rotation_stage_replay_and_pending_test_match_the_contract() -> TestResult {
    let (mut contract, client) = Contract::start().await?;
    let put = account_body(json!({"kind":"existing", "account_id":ACCOUNT, "secret_version":1}));
    let rotated = check!(
        contract,
        "put_v1_accounts_by_slug",
        200,
        account().preflight().body(put.clone()),
        client.put_shared_account(SLUG, &dto(&put)?)
    );
    assert_eq!(rotated.outcome, Outcome::Unchanged);
    let stage = stage_body(json!({"kind":"existing", "tool_id":TOOL, "last_version":1}));
    let repeated = check!(
        contract,
        "put_v1_tools_by_slug",
        200,
        slug().body(stage.clone()),
        client.put_tool(SLUG, &dto(&stage)?)
    );
    assert_eq!(repeated.outcome, Outcome::Unchanged);
    let mut test = test_request();
    test.as_object_mut().ok_or("object")?.remove("wait_ms");
    let accepted = check!(
        contract,
        "post_v1_tools_by_slug_test",
        202,
        slug().body(test.clone()),
        client.test_tool(SLUG, &dto(&test)?)
    );
    assert_eq!(accepted.state, ExecutionState::Accepted);
    assert_eq!(accepted.access, ResultAccess::None);
    assert!(accepted.payload.is_none());
    Ok(())
}

#[test]
fn candidate_and_test_require_strict_managed_objects() -> TestResult {
    let absent = json!({"kind":"absent"});
    let mut account = account_body(absent.clone());
    account.as_object_mut().ok_or("account")?.remove("target");
    assert!(dto::<AccountPutRequest>(&account).is_err());
    for (object, field) in [
        ("", "proposed_version"),
        ("/candidate", "kind"),
        ("/pins", "kind"),
    ] {
        let mut stage = stage_body(absent.clone());
        stage
            .pointer_mut(object)
            .and_then(Value::as_object_mut)
            .ok_or("stage")?
            .remove(field);
        assert!(dto::<ToolPutRequest>(&stage).is_err(), "{object}/{field}");
    }
    let mut operation = json!({"candidate":candidate()});
    operation["candidate"]["definition"]["spec"]
        .as_object_mut()
        .ok_or("script")?
        .remove("io");
    assert!(dto::<ToolPlanRequest>(&operation).is_err());
    let mut test = test_request();
    test["code"] = json!("overridden");
    assert!(dto::<ToolTestRequest>(&test).is_err());
    let mut test = test_request();
    test["arguments"] = json!([]);
    assert!(dto::<ToolTestRequest>(&test).is_err());
    Ok(())
}

#[tokio::test]
async fn planning_is_preflighted_and_returns_hub_problems() -> TestResult {
    let (mut contract, client) = Contract::start().await?;
    let body = json!({"candidate":candidate()});
    let result = contract
        .exchange(
            "post_v1_tools_by_slug_plan",
            409,
            slug().preflight().body(body.clone()),
            client.plan_tool(SLUG, &dto(&body)?),
        )
        .await?;
    let error = result.err().ok_or("Hub problem accepted as a plan")?;
    assert_eq!(error.status().map(|status| status.as_u16()), Some(409));
    assert_eq!(error.diagnostic_code(), Some("hub_identity_mismatch"));
    let mut invalid = body;
    invalid["candidate"]["example"] = json!({"item": "invalid-example-marker"});
    let result = contract
        .exchange(
            "post_v1_tools_by_slug_plan",
            400,
            slug().body(invalid.clone()),
            client.plan_tool(SLUG, &dto(&invalid)?),
        )
        .await?;
    let error = result.err().ok_or("invalid example accepted as a plan")?;
    assert_eq!(error.status().map(|status| status.as_u16()), Some(400));
    assert_eq!(error.diagnostic_code(), Some("invalid_arguments"));
    assert_eq!(
        serde_json::to_value(error.problem())?["extensions"]["path"],
        "/candidate/example"
    );
    assert!(!format!("{error} {error:?}").contains("invalid-example-marker"));
    Ok(())
}
