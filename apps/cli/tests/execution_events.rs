use std::collections::BTreeMap;

use efferian_protocol::{
    ActorId, Event, EventEnvelope, EventId, ExecutionId, HubId, NodeId, PrincipalId,
    ProblemDetails, ProfileId, RequestId, ToolId, TraceId,
};
use serde_json::{Value, json};

mod support;

use support::{Harness, Reply, TestResult, output_json, stderr};

fn event(hub_id: HubId, seq: i64) -> TestResult<Value> {
    Ok(serde_json::to_value(EventEnvelope {
        seq,
        event_id: EventId::new(),
        source_id: hub_id,
        actor_id: ActorId::Hub(hub_id),
        created_at_ms: 123,
        event: Event::ProfilePublished(ProfileId::new()),
    })?)
}

fn execution(id: ExecutionId, state: &str) -> Value {
    json!({
        "execution_id": id,
        "request_id": RequestId::new(),
        "invoke_kind": "profile",
        "state": state,
        "caller_principal_id": PrincipalId::new_user(),
        "profile_id": null,
        "profile_version": null,
        "tool_id": ToolId::new(),
        "tool_version": 1,
        "public_name": "demo",
        "executor_kind": "node",
        "node_id": NodeId::new(),
        "upstream_id": null,
        "result_truncated": false,
        "result_expired": false,
        "cancel_requested_at_ms": null,
        "created_at_ms": 123,
        "started_at_ms": null,
        "finished_at_ms": null,
        "summary": {},
    })
}

#[test]
fn invoke_uses_context_and_preserves_request_and_result_semantics() -> TestResult {
    let hub = Harness::new()?;
    let id = ExecutionId::new();
    let accepted = execution(id, "running");
    let request_id = RequestId::new().to_string();
    let (output, requests) = hub.run(
        &[
            "call",
            "demo",
            "--target",
            "node-label",
            "--arg",
            "text=a=b",
            "--arg",
            "empty=",
            "--request-id",
            &request_id,
            "-o",
            "json",
        ],
        vec![Reply::json("202 Accepted", &accepted)?],
    )?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].method, "POST");
    assert_eq!(
        requests[0].url.path(),
        "/v1/profiles/default-profile/invoke"
    );
    assert_eq!(
        requests[0].json()?,
        json!({
            "public_name": "demo", "arguments": {"text": "a=b", "empty": ""},
            "target": "node-label", "request_id": request_id,
        })
    );
    assert_eq!(output_json(&output)?["state"], "running");

    let mut finished = execution(id, "succeeded");
    finished["result_access"] = json!("available");
    finished["result"] = json!({
        "kind": "upstream_mcp",
        "result": {"content": [], "structuredContent": null, "isError": true},
    });
    let (output, requests) = hub.run(
        &[
            "tool",
            "test",
            "demo",
            "--version",
            "3",
            "--async",
            "--json",
            "{\"items\":[true,null]}",
            "-o",
            "json",
        ],
        vec![Reply::json("200 OK", &finished)?],
    )?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url.path(), "/v1/tools/demo/test");
    assert_eq!(requests[0].query()["version"], "3");
    assert_eq!(requests[0].json()?["wait_ms"], 0);
    assert_eq!(
        requests[0].json()?["arguments"],
        json!({"items":[true,null]})
    );
    assert_eq!(output_json(&output)?["result"], finished["result"]);

    let mut failed = execution(id, "failed");
    failed["result_access"] = json!("denied");
    failed["summary"] = json!({"effect_may_have_occurred": true, "error_code": "failed"});
    let (output, requests) = hub.run(
        &["call", "demo", "-o", "json"],
        vec![Reply::json("200 OK", &failed)?],
    )?;
    assert!(!output.status.success());
    assert_eq!(requests.len(), 1);
    assert_eq!(output_json(&output)?["summary"], failed["summary"]);
    assert!(stderr(&output).contains(&id.to_string()));
    Ok(())
}

#[test]
fn raw_result_preserves_fields_and_reports_denied_or_active_results() -> TestResult {
    let hub = Harness::new()?;
    let id = ExecutionId::new();
    let text_id = id.to_string();
    let mut detail = execution(id, "succeeded");
    detail["result_access"] = json!("available");
    detail["result"] =
        json!({"kind":"managed", "stdout":"response", "stderr":"log", "http_status":204});
    let (output, requests) = hub.run(
        &["execution", "get", &text_id, "--raw", "--wait-ms", "25"],
        vec![Reply::json("200 OK", &detail)?],
    )?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].query(),
        BTreeMap::from([
            ("sensitive".to_owned(), "true".to_owned()),
            ("wait_ms".to_owned(), "25".to_owned())
        ])
    );
    assert_eq!(output_json(&output)?, detail["result"]);

    for (state, access) in [
        ("succeeded", "denied"),
        ("succeeded", "expired"),
        ("running", "unavailable"),
        ("running", "not_requested"),
    ] {
        let mut detail = execution(id, state);
        detail["result_access"] = json!(access);
        detail["result_expired"] = json!(access == "expired");
        let (output, requests) = hub.run(
            &["execution", "get", &text_id, "--raw"],
            vec![Reply::json("200 OK", &detail)?],
        )?;
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert_eq!(requests.len(), 1);
        let error = stderr(&output);
        assert!(error.contains(&text_id));
        assert!(error.contains(&format!("\"state\":\"{state}\"")));
        assert!(error.contains(&format!("\"result_access\":\"{access}\"")));
    }
    Ok(())
}

#[test]
fn accepted_and_terminal_cancellation_are_distinguished() -> TestResult {
    let hub = Harness::new()?;
    let id = ExecutionId::new();
    for (status, state, expected) in [
        ("202 Accepted", "running", "Cancellation requested"),
        ("200 OK", "cancelled", "Execution finished"),
    ] {
        let (output, requests) = hub.run(
            &["execution", "cancel", &id.to_string()],
            vec![Reply::json(status, &execution(id, state))?],
        )?;
        assert!(output.status.success(), "{}", stderr(&output));
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method, "POST");
        assert!(requests[0].body.is_empty());
        assert!(stderr(&output).contains(expected));
    }
    Ok(())
}

#[test]
fn execution_list_is_one_page_unless_all_is_requested() -> TestResult {
    let hub = Harness::new()?;
    let running = execution(ExecutionId::new(), "running");
    let first = json!({"items": [&running], "next_cursor": "opaque-cursor"});
    let (output, requests) = hub.run(
        &["execution", "list", "--state", "running", "-o", "json"],
        vec![Reply::json("200 OK", &first)?],
    )?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url.path(), "/v1/executions");
    assert_eq!(requests[0].query()["state"], "running");
    assert_eq!(output_json(&output)?, first);

    let another = execution(ExecutionId::new(), "running");
    let (output, requests) = hub.run(
        &[
            "execution",
            "list",
            "--state",
            "running",
            "--all",
            "-o",
            "json",
        ],
        vec![
            Reply::json("200 OK", &first)?,
            Reply::json("200 OK", &json!({"items": [&another], "next_cursor": null}))?,
        ],
    )?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1].query()["state"], "running");
    assert_eq!(requests[1].query()["cursor"], "opaque-cursor");
    let result = output_json(&output)?;
    assert_eq!(result["items"], json!([running, another]));
    assert!(result["next_cursor"].is_null());
    Ok(())
}

#[test]
fn invalid_invocation_input_avoids_requests_and_redacts_input() -> TestResult {
    let hub = Harness::new()?;
    for args in [
        vec!["call", "demo", "--json", "{\"secret\": secret-marker}"],
        vec![
            "call",
            "demo",
            "--arg",
            "secret=secret-marker",
            "--arg",
            "secret=again",
        ],
        vec!["call", "demo", "--arg", "secret-marker"],
        vec!["tool", "test", "demo", "--version", "0"],
        vec!["call", "demo", "--wait-ms", "25001"],
    ] {
        let (output, requests) = hub.run(&args, vec![])?;
        assert!(!output.status.success());
        assert!(requests.is_empty());
        assert!(!stderr(&output).contains("secret-marker"));
    }
    Ok(())
}

#[test]
fn ambiguous_invocation_reports_its_request_id_without_posting_again() -> TestResult {
    let hub = Harness::new()?;
    let request_id = RequestId::new().to_string();
    let mut interrupted = Reply::json("202 Accepted", &json!({}))?;
    interrupted.interrupted = true;
    let problem = ProblemDetails::new(
        500,
        "internal_error",
        "Internal Server Error",
        false,
        TraceId::new(),
    );
    for reply in [
        interrupted,
        Reply::json("200 OK", &json!({}))?,
        Reply::problem("500 Internal Server Error", &problem)?,
        Reply::problem("201 Created", &problem)?,
    ] {
        let (output, requests) =
            hub.run(&["call", "demo", "--request-id", &request_id], vec![reply])?;
        assert!(!output.status.success());
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].json()?["request_id"], request_id);
        assert!(stderr(&output).contains(&request_id));
        assert!(stderr(&output).contains("outcome is unknown"));
    }
    Ok(())
}

#[test]
fn node_offline_reports_rejected_admission() -> TestResult {
    let hub = Harness::new()?;
    let offline = ProblemDetails::new(
        503,
        "node_offline",
        "Service Unavailable",
        true,
        TraceId::new(),
    );
    let unknown = ProblemDetails::new(
        503,
        "internal_error",
        "Service Unavailable",
        true,
        TraceId::new(),
    );
    let foreign_type = ProblemDetails {
        problem_type: "urn:example:problem:backend_unavailable".to_owned(),
        ..offline.clone()
    };
    let nonretryable = ProblemDetails {
        retryable: false,
        ..offline.clone()
    };
    for (problem, outcome_unknown) in [
        (&offline, false),
        (&unknown, true),
        (&foreign_type, true),
        (&nonretryable, true),
    ] {
        let (output, requests) = hub.run(
            &["call", "demo"],
            vec![Reply::problem("503 Service Unavailable", problem)?],
        )?;
        assert!(!output.status.success());
        assert_eq!(requests.len(), 1);
        let message = stderr(&output);
        assert!(message.contains(&problem.code));
        assert_eq!(message.contains("outcome is unknown"), outcome_unknown);
        if outcome_unknown {
            let request = requests[0].json()?;
            let id = request["request_id"].as_str().ok_or("missing request ID")?;
            assert!(message.contains(id));
        }
    }
    Ok(())
}

#[test]
fn confirmed_invocation_reports_both_ids_when_the_output_pipe_closes() -> TestResult {
    use std::os::{fd::OwnedFd, unix::net::UnixStream};
    use std::process::Stdio;

    let hub = Harness::new()?;
    let id = ExecutionId::new();
    let mut finished = execution(id, "succeeded");
    finished["result_access"] = json!("unavailable");
    for (command, reply) in [
        (
            vec!["call", "demo", "-o", "json"],
            Reply::json("202 Accepted", &execution(id, "running"))?,
        ),
        (
            vec!["tool", "test", "demo"],
            Reply::json("200 OK", &finished)?,
        ),
    ] {
        let (writer, reader) = UnixStream::pair()?;
        drop(reader);
        let stdout = Stdio::from(OwnedFd::from(writer));
        let (output, requests) = hub.run_with_io(&command, vec![reply], &[], stdout)?;
        assert!(!output.status.success());
        assert_eq!(requests.len(), 1);
        let body = requests[0].json()?;
        let request_id = body["request_id"].as_str().ok_or("missing request ID")?;
        assert!(stderr(&output).contains(request_id), "{}", stderr(&output));
        assert!(
            stderr(&output).contains(&id.to_string()),
            "{}",
            stderr(&output)
        );
    }
    Ok(())
}

#[test]
fn published_tool_detail_uses_explicit_profile_with_its_target_list() -> TestResult {
    let hub = Harness::new()?;
    let tool = json!({
        "public_name": "demo", "description": "Example", "execution_mode":"auto",
        "curated_featured": false, "fixed_node_id": NodeId::new(), "available_targets": [],
        "input_schema": {"type": "object"},
    });
    let (output, requests) = hub.run(
        &[
            "tools",
            "get",
            "demo",
            "--profile",
            "explicit",
            "-o",
            "json",
        ],
        vec![Reply::json("200 OK", &tool)?],
    )?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url.path(), "/v1/profiles/explicit/tools/demo");
    assert_eq!(
        output_json(&output)?["available_targets"],
        tool["available_targets"]
    );
    Ok(())
}

fn page(items: &[Value], next_seq: i64, latest: i64, has_more: bool) -> Value {
    json!({"items": items, "next_seq": next_seq, "oldest_available_seq": 1, "latest_seq": latest, "has_more": has_more})
}

#[test]
fn catch_up_advances_across_filtered_pages_and_deduplicates_stream_replays() -> TestResult {
    let hub = Harness::new()?;
    let events = [
        event(hub.hub_id, 4)?,
        event(hub.hub_id, 7)?,
        event(hub.hub_id, 9)?,
    ];
    let (output, requests) = hub.run(
        &[
            "events",
            "--after",
            "2",
            "--kinds",
            "profile.published,node.revoked",
            "--kinds",
            "node.connected",
        ],
        vec![
            Reply::stream(
                &[
                    json!({"type":"ping"}),
                    json!({"type":"event", "event":events[0]}),
                ],
                true,
            )?,
            Reply::json("200 OK", &page(&[], 6, 8, true))?,
            Reply::json("200 OK", &page(&events[1..2], 8, 8, false))?,
            Reply::stream(
                &[
                    json!({"type":"event", "event":events[1]}),
                    json!({"type":"event", "event":events[2]}),
                    json!({"type":"resync_required", "oldest_available_seq":8, "latest_seq":10}),
                ],
                false,
            )?,
        ],
    )?;
    assert!(!output.status.success());
    assert_eq!(requests.len(), 4, "{}", stderr(&output));
    for (request, (path, after, limit)) in requests.iter().zip([
        ("/v1/events/stream", "2", None),
        ("/v1/events", "4", Some("500")),
        ("/v1/events", "6", Some("500")),
        ("/v1/events/stream", "8", None),
    ]) {
        let query = request.query();
        assert_eq!(request.url.path(), path);
        assert_eq!(query["after"], after);
        assert_eq!(query.get("limit").map(String::as_str), limit);
        assert_eq!(
            query["kinds"],
            "profile.published,node.revoked,node.connected"
        );
    }
    let lines = String::from_utf8(output.stdout.clone())?;
    let actual = lines
        .lines()
        .map(serde_json::from_str)
        .collect::<serde_json::Result<Vec<Value>>>()?;
    assert_eq!(actual, events);
    let error = stderr(&output);
    assert!(error.contains("oldest_available_seq=8"));
    assert!(error.contains("latest_seq=10"));
    assert!(error.contains("Last confirmed sequence is 9"));
    Ok(())
}

#[test]
fn follow_stops_at_bootstrap_interruption_clean_eof_and_nonadvancing_page() -> TestResult {
    let hub = Harness::new()?;
    let (output, requests) = hub.run(&["events"], vec![Reply::stream(&[], true)?])?;
    assert_eq!(requests.len(), 1);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("no cursor was established"));
    assert!(stderr(&output).contains("Last confirmed sequence is 0"));

    let (output, requests) = hub.run(
        &["events", "--after", "3"],
        vec![Reply::stream(&[json!({"type":"ping"})], false)?],
    )?;
    assert_eq!(requests.len(), 1);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(stderr(&output).contains("event stream closed"));

    let (output, requests) = hub.run(
        &["events", "--after", "3"],
        vec![
            Reply::stream(&[], true)?,
            Reply::json("200 OK", &page(&[], 3, 4, true))?,
        ],
    )?;
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1].url.path(), "/v1/events");
    assert!(!output.status.success());
    assert!(stderr(&output).contains("invalid event page cursor"));
    assert!(stderr(&output).contains("Last confirmed sequence is 3"));
    Ok(())
}

#[test]
fn empty_catch_up_and_ping_do_not_reset_the_recovery_budget() -> TestResult {
    let hub = Harness::new()?;
    let (output, requests) = hub.run(
        &["events", "--after", "3"],
        vec![
            Reply::stream(&[], true)?,
            Reply::json("200 OK", &page(&[], 4, 4, false))?,
            Reply::stream(&[json!({"type":"ping"})], true)?,
        ],
    )?;
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[2].url.path(), "/v1/events/stream");
    assert_eq!(requests[2].query()["after"], "4");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(stderr(&output).contains("Last confirmed sequence is 4"));
    Ok(())
}

#[test]
fn event_page_and_hub_problem_diagnostics_keep_the_cursor() -> TestResult {
    let hub = Harness::new()?;
    let filtered = page(&[], 17, 20, true);
    let (output, requests) = hub.run(
        &["events", "--follow=false"],
        vec![Reply::json("200 OK", &filtered)?],
    )?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].query(),
        BTreeMap::from([
            ("after".to_owned(), "0".to_owned()),
            ("limit".to_owned(), "50".to_owned())
        ])
    );
    assert_eq!(output_json(&output)?, filtered);

    for (status, code, message) in [
        ("410 Gone", "resync_required", "oldest_available_seq=12"),
        ("429 Too Many Requests", "overloaded", "overloaded"),
    ] {
        let problem = ProblemDetails::new(
            if code == "overloaded" { 429 } else { 410 },
            code,
            "Event stream unavailable",
            false,
            TraceId::new(),
        )
        .with_extension("oldest_available_seq", 12)
        .with_extension("latest_seq", 15);
        let (output, requests) = hub.run(
            &["events", "--after", "3"],
            vec![Reply::problem(status, &problem)?],
        )?;
        assert_eq!(requests.len(), 1);
        assert!(!output.status.success());
        assert!(stderr(&output).contains(message));
        assert!(stderr(&output).contains("Last confirmed sequence is 3"));
    }
    let (output, requests) = hub.run(&["events", "--limit", "10"], vec![])?;
    assert!(!output.status.success());
    assert!(requests.is_empty());
    assert!(stderr(&output).contains("--limit requires --follow=false"));
    Ok(())
}
