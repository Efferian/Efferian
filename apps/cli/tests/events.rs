mod support;

use std::{
    collections::HashSet,
    os::{fd::OwnedFd, unix::net::UnixStream},
    process::Stdio,
};

use efferian_protocol::{
    ActorId, Event, EventCursor, EventEnvelope, EventId, EventKind, ProblemDetails, TokenId,
    TraceId, event_scope_digest,
};
use serde_json::{Value, json};

use support::{Harness, Reply, Request, TestResult, output_json, stderr};

fn cursor(hub: &Harness, seq: i64, kinds: &[EventKind]) -> TestResult<String> {
    let filter = (!kinds.is_empty()).then(|| HashSet::from_iter(kinds.iter().copied()));
    Ok(EventCursor {
        hub_id: hub.hub_id,
        history_id: hub.history_id,
        subject: hub.principal_id,
        scope_digest: event_scope_digest(filter.as_ref())?,
        seq,
    }
    .encode()?)
}

fn frame(hub: &Harness, seq: i64, kinds: &[EventKind]) -> TestResult<Value> {
    let event = EventEnvelope {
        seq,
        event_id: EventId::new(),
        source_id: hub.hub_id,
        history_id: hub.history_id,
        revision: None,
        actor_id: ActorId::Hub(hub.hub_id),
        created_at_ms: 123,
        event: Event::TokenRevoked(TokenId::new_user_or_agent()),
    };
    Ok(json!({"type":"event", "event":event, "next_cursor":cursor(hub, seq, kinds)?}))
}

fn check_feed_headers(request: &Request, hub: &Harness) {
    assert_eq!(request.method, "GET");
    assert_eq!(request.headers["x-efferian-contract"], "2");
    assert_eq!(request.headers["x-efferian-hub"], hub.hub_id.to_string());
    assert!(!request.headers.contains_key("x-efferian-history"));
    assert_eq!(request.headers["authorization"], "Bearer cli-test-bearer");
}

#[test]
fn follow_resumes_from_the_flushed_frame_without_a_page_or_a_partial_line() -> TestResult {
    let hub = Harness::new()?;
    let kinds = [
        EventKind::AuthRevoked,
        EventKind::NodeRevoked,
        EventKind::NodeConnected,
    ];
    let start = cursor(&hub, 7, &kinds)?;
    let eight = frame(&hub, 8, &kinds)?;
    let nine = frame(&hub, 9, &kinds)?;
    let (output, requests) = hub.run(
        &[
            "events",
            "--follow",
            "--after",
            &start,
            "--kinds",
            "auth.revoked,node.revoked",
            "--kinds",
            "node.connected",
        ],
        vec![
            Reply::stream(&[json!({"type":"ping"}), eight.clone()], false)?.incomplete_frame(),
            Reply::stream(std::slice::from_ref(&nine), true)?,
            Reply::stream(
                &[json!({"type":"resync_required", "oldest_available_seq":12, "latest_seq":15})],
                false,
            )?,
        ],
    )?;
    assert!(!output.status.success());
    assert_eq!(requests.len(), 3, "{}", stderr(&output));
    for (request, seq) in requests.iter().zip([7, 8, 9]) {
        check_feed_headers(request, &hub);
        assert_eq!(request.url.path(), "/v1/events/stream");
        let query = request.query();
        assert_eq!(query.len(), 2);
        assert_eq!(query["after"], cursor(&hub, seq, &kinds)?);
        assert_eq!(query["kinds"], "auth.revoked,node.revoked,node.connected");
    }
    let frames = std::str::from_utf8(&output.stdout)?
        .lines()
        .map(serde_json::from_str)
        .collect::<serde_json::Result<Vec<Value>>>()?;
    assert_eq!(frames, [eight, nine]);
    assert!(output.stdout.ends_with(b"\n"));
    let message = stderr(&output);
    assert!(message.contains("resync_required"));
    assert!(message.contains("oldest_available_seq=12"));
    assert!(message.contains("latest_seq=15"));
    Ok(())
}

#[test]
fn only_a_new_event_frame_restores_the_retry_budget() -> TestResult {
    let hub = Harness::new()?;
    let start = cursor(&hub, 7, &[])?;
    let (output, requests) = hub.run(
        &["events", "--after", &start],
        vec![
            Reply::stream(&[], true)?,
            Reply::stream(&[json!({"type":"ping"})], true)?,
        ],
    )?;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert_eq!(requests.len(), 2);
    assert!(stderr(&output).contains(&start));
    for request in &requests {
        assert_eq!(request.url.path(), "/v1/events/stream");
        assert_eq!(request.query()["after"], start);
    }

    let (output, requests) = hub.run(
        &["events", "--after", &start],
        vec![Reply::stream(&[frame(&hub, 7, &[])?], true)?],
    )?;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert_eq!(requests.len(), 1);
    assert!(stderr(&output).contains("repeated"));
    assert!(stderr(&output).contains(&start));
    Ok(())
}

#[test]
fn bootstrap_disconnect_clean_eof_and_invalid_frame_stop_without_retry() -> TestResult {
    let hub = Harness::new()?;
    let (output, requests) = hub.run(&["events"], vec![Reply::stream(&[], true)?])?;
    assert!(!output.status.success());
    assert!(stderr(&output).contains("No cursor was established"));
    assert_eq!(requests.len(), 1);
    assert!(requests[0].query().is_empty());

    let start = cursor(&hub, 3, &[])?;
    for (reply, reason) in [
        (
            Reply::stream(&[json!({"type":"ping"})], false)?,
            "event stream closed",
        ),
        (
            Reply::stream(&[json!({"type":"event"})], false)?,
            "invalid JSON",
        ),
    ] {
        let (output, requests) =
            hub.run(&["events", "--follow=true", "--after", &start], vec![reply])?;
        assert!(!output.status.success());
        assert_eq!(requests.len(), 1);
        assert!(output.stdout.is_empty());
        assert!(stderr(&output).contains(reason));
        assert!(stderr(&output).contains(&start));
    }
    Ok(())
}

#[test]
fn a_broken_output_pipe_keeps_the_input_position_and_never_resubscribes() -> TestResult {
    let hub = Harness::new()?;
    let start = cursor(&hub, 7, &[])?;
    let (writer, reader) = UnixStream::pair()?;
    drop(reader);
    let (output, requests) = hub.run_with_io(
        &["events", "--after", &start],
        vec![Reply::stream(&[frame(&hub, 8, &[])?], true)?],
        &[],
        Stdio::from(OwnedFd::from(writer)),
    )?;
    assert!(!output.status.success());
    assert_eq!(requests.len(), 1);
    assert!(stderr(&output).contains(&start));
    assert!(!stderr(&output).contains(&cursor(&hub, 8, &[])?));
    Ok(())
}

#[test]
fn empty_pages_keep_the_scanned_position_and_head_distinct() -> TestResult {
    let hub = Harness::new()?;
    let filtered = json!({
        "items": [], "next_cursor": cursor(&hub, 7, &[])?, "head_cursor": cursor(&hub, 9, &[])?,
        "access_revision": 5, "oldest_available_seq": 1, "latest_seq": 9, "has_more": true,
    });
    let (output, requests) = hub.run(
        &["events", "--follow=false", "--limit", "7"],
        vec![Reply::json("200 OK", &filtered)?],
    )?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(requests.len(), 1);
    check_feed_headers(&requests[0], &hub);
    assert_eq!(requests[0].url.path(), "/v1/events");
    assert_eq!(requests[0].query().len(), 1);
    assert_eq!(requests[0].query()["limit"], "7");
    assert_eq!(output_json(&output)?, filtered);

    for args in [
        &["events", "--limit", "10"][..],
        &["events", "--follow=false", "--limit", "0"],
        &["events", "--follow=false", "--limit", "501"],
        &["events", "--kinds", ""],
    ] {
        let (output, requests) = hub.run(args, vec![])?;
        assert!(!output.status.success());
        assert!(requests.is_empty());
    }
    Ok(())
}

#[test]
fn both_feeds_report_resync_bounds_and_other_errors_keep_the_cursor() -> TestResult {
    let hub = Harness::new()?;
    let start = cursor(&hub, 7, &[])?;
    for (flag, path) in [
        ("--follow=true", "/v1/events/stream"),
        ("--follow=false", "/v1/events"),
    ] {
        for (status, code, after, diagnosis) in [
            ("410 Gone", 410, start.as_str(), "resync_required"),
            ("429 Too Many Requests", 429, start.as_str(), "overloaded"),
            ("400 Bad Request", 400, "7", "invalid_input"),
        ] {
            let problem = ProblemDetails::new(
                code,
                diagnosis,
                "Event feed unavailable",
                false,
                TraceId::new(),
            )
            .with_detail("SPOOFED_EVENTS_DETAIL")
            .with_extension("path", "/spoofed_events")
            .with_extension("oldest_available_seq", 1)
            .with_extension("latest_seq", 9);
            let (output, requests) = hub.run(
                &["events", flag, "--after", after],
                vec![Reply::problem(status, &problem)?],
            )?;
            assert!(!output.status.success());
            assert!(output.stdout.is_empty());
            assert_eq!(requests.len(), 1);
            check_feed_headers(&requests[0], &hub);
            assert_eq!(requests[0].url.path(), path);
            assert_eq!(requests[0].query()["after"], after);
            let message = stderr(&output);
            assert!(message.contains(diagnosis), "{message}");
            assert!(!message.contains("SPOOFED_EVENTS_DETAIL"), "{message}");
            assert!(!message.contains("/spoofed_events"), "{message}");
            if code == 410 {
                assert!(message.contains("oldest_available_seq=1"));
                assert!(message.contains("latest_seq=9"));
            } else {
                assert!(message.contains(&format!("Last confirmed cursor is {after}")));
            }
        }
    }
    Ok(())
}

#[test]
fn events_escape_c1_del_and_bidi_controls_in_page_and_stream_ndjson() -> TestResult {
    use efferian_protocol::{ExecutionEventPayload, ExecutionId, ExecutionState, NodeId, ToolId};

    let hub = Harness::new()?;
    let poisoned = "ok\u{007f}\u{009b}31m\u{009d}0;title\u{202e}evil";
    let envelope = EventEnvelope {
        seq: 1,
        event_id: EventId::new(),
        source_id: hub.hub_id,
        history_id: hub.history_id,
        revision: Some(1),
        actor_id: ActorId::Principal(hub.principal_id),
        created_at_ms: 1000,
        event: Event::ExecutionStarted(ExecutionEventPayload {
            execution_id: ExecutionId::new(),
            origin_history_id: hub.history_id,
            state: ExecutionState::Running,
            profile_id: None,
            edition_id: None,
            tool_id: ToolId::new(),
            public_name: poisoned.to_owned(),
            node_id: Some(NodeId::new()),
            upstream_id: None,
            exit_code: None,
            error_code: None,
            duration_ms: None,
        }),
    };
    let c1 = cursor(&hub, 1, &[])?;
    let page = json!({
        "items": [envelope], "next_cursor": c1, "head_cursor": c1,
        "access_revision": 1, "oldest_available_seq": 1, "latest_seq": 1, "has_more": false,
    });
    let stream_frame = json!({
        "type": "event", "event": envelope, "next_cursor": c1,
    });

    for (args, reply, expect_success) in [
        (
            &["events", "--follow=false"][..],
            Reply::json("200 OK", &page)?,
            true,
        ),
        (
            &["events", "--follow=true"][..],
            Reply::stream(&[stream_frame], false)?,
            false,
        ),
    ] {
        let (output, _) = hub.run(args, vec![reply])?;
        if expect_success {
            assert!(output.status.success(), "{}", stderr(&output));
        } else {
            assert!(!output.status.success());
            assert!(
                stderr(&output).contains("event stream closed"),
                "{}",
                stderr(&output)
            );
        }
        let raw = String::from_utf8(output.stdout.clone())?;
        for forbidden in ['\u{007f}', '\u{009b}', '\u{009d}', '\u{202e}'] {
            assert!(!raw.contains(forbidden), "raw control leaked in {raw:?}");
        }
        assert!(raw.contains("\\u007f"));
        assert!(raw.contains("\\u009b"));
        assert!(raw.contains("\\u009d"));
        assert!(raw.contains("\\u202e"));
        // Output remains valid reversible single-line JSON.
        let decoded: Value = serde_json::from_str(raw.trim())?;
        let name = decoded
            .pointer("/items/0/payload/public_name")
            .or_else(|| decoded.pointer("/event/payload/public_name"))
            .and_then(Value::as_str);
        assert_eq!(name, Some(poisoned));
    }
    Ok(())
}
