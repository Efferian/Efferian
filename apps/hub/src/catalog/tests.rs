mod accounts;
mod inputs;
mod stage;

use axum::http::{Method, StatusCode};
use efferian_protocol::{NodeId, error_codes};
use serde_json::{Value, json};

use crate::{
    config::Config,
    storage::StorageError,
    test_support::{TestHub, TestResult},
};

const ACCOUNT: &str = "/v1/accounts/reader?visibility=shared";
const PLAN: &str = "/v1/tools/summary/plan";
const PUT: &str = "/v1/tools/summary";

async fn ticket(hub: &TestHub, name: &str, tag: &str) -> TestResult<String> {
    let (status, data) = hub
        .request_admin(
            Method::POST,
            "/v1/enrollment/tokens",
            Some(json!({"target_node_name":name, "tags":[tag]})),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED);
    Ok(data["enrollment_token"]
        .as_str()
        .ok_or("missing enrollment token")?
        .to_owned())
}

async fn exchange(hub: &TestHub, token: &str) -> TestResult<NodeId> {
    let (status, data) = hub
        .request(
            Method::POST,
            "/v1/enrollment/exchange",
            token,
            Some(json!({"kind":"new"})),
        )
        .await?;
    assert_eq!(status, StatusCode::OK);
    Ok(serde_json::from_value(data["node_id"].clone())?)
}

async fn enroll(hub: &TestHub, name: &str, tag: &str) -> TestResult<NodeId> {
    exchange(hub, &ticket(hub, name, tag).await?).await
}

async fn fixture(config: Config) -> TestResult<(TestHub, NodeId)> {
    let hub = TestHub::start("catalog", config, 1000).await?;
    let node_id = enroll(&hub, "worker", "blue").await?;
    Ok((hub, node_id))
}

fn script(code: &str) -> Value {
    json!({
        "definition": {
            "description":"Summarize stock",
            "input_schema":{"type":"object"},
            "spec":{
                "kind":"script","interpreter":"/bin/sh","code":code,
                "cwd":"/work","args":[],"env":{},"io":"json",
                "target_selector":{"kind":"tag","tag":"blue"},
                "runtime_ms":10000,"max_output_bytes":4096,
            }
        },
        "example":{"item":{"name":"A1"}},
    })
}

async fn plan(hub: &TestHub, candidate: &Value) -> TestResult<Value> {
    let (status, plan) = hub
        .request_admin(Method::POST, PLAN, Some(json!({"candidate":candidate})))
        .await?;
    assert_eq!(status, StatusCode::OK, "{plan}");
    Ok(plan)
}

fn stage_request(candidate: &Value, plan: &Value) -> Value {
    json!({"candidate":candidate, "expected":plan["expected"], "pins":plan["pins"]})
}

async fn put(hub: &TestHub, request: &Value) -> TestResult<(StatusCode, Value)> {
    hub.request_admin(Method::PUT, PUT, Some(request.clone()))
        .await
}

fn assert_conflict((status, body): (StatusCode, Value)) {
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], error_codes::REVISION_CONFLICT);
}

async fn counts(hub: &TestHub) -> TestResult<[i64; 9]> {
    Ok(hub
        .state
        .storage
        .read_snapshot(|conn| {
            conn.query_row(
                "SELECT (SELECT count(*) FROM tools), (SELECT count(*) FROM tool_revisions),
                    (SELECT count(*) FROM accounts), (SELECT count(*) FROM profile_editions),
                    (SELECT count(*) FROM grants), (SELECT count(*) FROM executions),
                    (SELECT count(*) FROM events), events_head_seq, access_revision
             FROM hub_meta WHERE id = 1",
                [],
                |row| {
                    Ok([
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                        row.get(8)?,
                    ])
                },
            )
            .map_err(StorageError::from)
        })
        .await?)
}
