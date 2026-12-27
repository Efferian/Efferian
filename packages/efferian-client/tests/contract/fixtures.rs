use std::collections::{BTreeMap, HashSet};

use efferian_protocol::{
    EventCursor, EventKind, PageCursor, event_scope_digest, page_scope_digest,
};
use serde_json::{Value, json};

use super::TestResult;

macro_rules! fixture_ids {
    ($($name:ident: $prefix:literal),+ $(,)?) => {$(
        pub(super) const $name: &str = concat!($prefix, "_018f8f217a1176028579f0443fee237f");
    )+};
}

fixture_ids! {
    AGENT: "agt",
    ENROLLMENT: "enr",
    EVENT: "evt",
    HUB: "hub",
    HISTORY: "hist",
    NODE: "node",
    TOKEN: "tok",
    TRACE: "req",
    USER: "usr",
}

pub(super) const API_TOKEN: &str = "fixture-api-bearer";
pub(super) const ENROLLMENT_TOKEN: &str = "fixture-enrollment-bearer";
pub(super) const NODE_TOKEN: &str = "fixture-node-bearer";
pub(super) const SLUG: &str = "example";
pub(super) const NAME: &str = "Example.Agent";
pub(super) const ETAG: &str = "\"contract-fixture\"";
pub(super) const KINDS: [EventKind; 2] = [EventKind::AuthRevoked, EventKind::NodeConnected];

pub(super) fn page_cursor(route: &str) -> TestResult<String> {
    let (after_id, filters) = match route {
        "nodes" => (NODE, BTreeMap::new()),
        "tokens" => (TOKEN, BTreeMap::from([("principal_id", AGENT)])),
        "principals" => (AGENT, BTreeMap::new()),
        _ => return Err(format!("invalid page route {route}").into()),
    };
    Ok(PageCursor {
        hub_id: HUB.parse()?,
        history_id: HISTORY.parse()?,
        subject: AGENT.parse()?,
        scope_digest: page_scope_digest(route, &filters)?,
        after_id: after_id.to_owned(),
    }
    .encode()?)
}

pub(super) fn event_cursor(seq: i64) -> TestResult<String> {
    Ok(EventCursor {
        hub_id: HUB.parse()?,
        history_id: HISTORY.parse()?,
        subject: AGENT.parse()?,
        scope_digest: event_scope_digest(Some(&HashSet::from(KINDS)))?,
        seq,
    }
    .encode()?)
}

pub(super) fn mint_token() -> Value {
    json!({"principal_id": AGENT, "label": "automation", "limits": []})
}

pub(super) fn event() -> Value {
    json!({
        "seq": 7, "event_id": EVENT, "source_kind": "hub", "source_id": HUB,
        "history_id": HISTORY,
        "kind": "auth.revoked", "aggregate_type": "token", "aggregate_id": TOKEN,
        "actor_id": USER, "created_at_ms": 2, "payload": {},
    })
}

pub(super) fn problem(status: u16) -> Value {
    json!({
        "type": "about:blank", "title": "Hub identity mismatch", "status": status,
        "code": "hub_identity_mismatch", "trace_id": TRACE, "retryable": false,
        "detail": "The request was sent to a different Hub.",
        "instance": "urn:fixture:problem", "extensions": {"expected_hub_id": HUB},
        "future_extension": true,
    })
}

pub(super) fn response(schema: &str, status: u16) -> TestResult<Value> {
    if let Some(item) = schema.strip_prefix("Page_") {
        let route = match item {
            "Principal" => "principals",
            "NodeSummary" => "nodes",
            "TokenMetadata" => "tokens",
            _ => return Err(format!("missing fixture for list {item}").into()),
        };
        return Ok(json!({"items": [response(item, status)?], "next_cursor": page_cursor(route)?}));
    }

    let value = match schema {
        "HubHealth" => json!({"status": "ok"}),
        "HubInfo" => {
            json!({"hub_id": HUB, "history_id": HISTORY, "contract_version": 2, "version": "0.1.0"})
        }
        "AdminStatus" => json!({
            "hub_id": HUB, "history_id": HISTORY, "mode": "live", "access_revision": 5, "history_floor_seq": 0,
            "page_count": 14, "freelist_count": 1, "max_page_count": 1000, "used_percent": 1,
            "storage_pressure": "normal", "events_head_seq": 9, "events_pruned_through_seq": 1,
            "active_waiters_count": 0, "gc_error_count": 0, "online_nodes_count": 1,
            "upstream_pool_connections": 0, "active_upstream_executions": 0,
        }),
        "EnrollmentIssued" => json!({
            "enrollment_id": ENROLLMENT, "hub_id": HUB, "history_id": HISTORY,
            "enrollment_token": ENROLLMENT_TOKEN, "expires_at_ms": 40,
        }),
        "EnrollmentExchanged" => json!({
            "hub_id": HUB, "history_id": HISTORY, "node_id": NODE, "node_token": NODE_TOKEN,
        }),
        "EventsPage" => json!({
            "items": [event()], "next_cursor": event_cursor(7)?, "head_cursor": event_cursor(9)?,
            "access_revision": 5, "oldest_available_seq": 2, "latest_seq": 9, "has_more": true,
        }),
        "NodeSummary" => json!({
            "node_id": NODE, "name": SLUG, "tags": ["routine"], "allowed_cwd_roots": ["/tmp"],
            "created_at_ms": 1, "updated_at_ms": 2, "live_status": "offline",
        }),
        "Principal" => json!({
            "principal_id": AGENT, "kind": "agent", "owner_principal_id": USER, "name": NAME,
            "inherit_owner_bindings": false, "is_orchestrator": false, "allowed_node_tags": [],
            "observe_executions": false, "created_at_ms": 1, "updated_at_ms": 2,
        }),
        "PrincipalPutResponse" => json!({
            "outcome": if status == 201 { "created" } else { "unchanged" },
            "principal": response("Principal", status)?,
        }),
        "OwnIdentity" => json!({
            "principal": response("Principal", status)?, "owned_agents": [],
            "caller_bound_upstreams": [],
            "token_scope": {"label": "automation", "token_id": TOKEN, "withhold_sensitive": false, "limits": []},
        }),
        "TokenMetadata" => json!({
            "token_id": TOKEN, "principal_id": AGENT, "label": "automation", "withhold_sensitive": false,
            "created_at_ms": 1, "limits": [],
        }),
        "MintedToken" => json!({"token_id": TOKEN, "token": API_TOKEN}),
        "ProblemDetails" => problem(status),
        _ => return Err(format!("missing fixture for response schema {schema}").into()),
    };
    Ok(value)
}
