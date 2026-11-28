use serde_json::{Value, json};

use super::TestResult;

macro_rules! fixture_ids {
    ($($name:ident: $prefix:literal),+ $(,)?) => {$(
        pub(super) const $name: &str = concat!($prefix, "_018f8f217a1176028579f0443fee237f");
    )+};
}

fixture_ids! {
    ACCOUNT: "acc",
    AGENT: "agt",
    ENROLLMENT: "enr",
    EVENT: "evt",
    EXECUTION: "exec",
    GRANT: "grnt",
    HUB: "hub",
    NODE: "node",
    PROFILE: "prof",
    TOKEN: "tok",
    TOOL: "tool",
    TRACE: "req",
    UPSTREAM: "up",
    USER: "usr",
}

pub(super) const API_TOKEN: &str = "fixture-api-bearer";
pub(super) const ENROLLMENT_TOKEN: &str = "fixture-enrollment-bearer";
pub(super) const NODE_TOKEN: &str = "fixture-node-bearer";
pub(super) const REQUEST: &str = "018f8f21-7a11-7602-8579-f0443fee237f";
pub(super) const SLUG: &str = "example";
pub(super) const PUBLIC_NAME: &str = "Example.tool";
pub(super) const NAME: &str = "Example.Agent";
pub(super) const CURSOR: &str = "opaque cursor+/?=";
pub(super) const ETAG: &str = "\"contract-fixture\"";

pub(super) fn account_put() -> Value {
    json!({
        "secret": {"kind": "http_auth", "auth": {"kind": "bearer", "token": "fixture-account-bearer"}},
        "upstream_id": UPSTREAM,
    })
}

pub(super) fn binding_put() -> Value {
    json!({"account_slug": SLUG, "visibility": "private", "owner": USER})
}

pub(super) fn grant_put() -> Value {
    json!({"principal_id": AGENT, "capability": "discover", "scope": {"scope_kind": "profile", "scope_id": PROFILE}})
}

pub(super) fn mint_token() -> Value {
    json!({"principal_id": AGENT, "label": "automation", "allowed_profiles": [PROFILE]})
}

pub(super) fn upstream_put() -> Value {
    json!({"url": "https://upstream.example.invalid/api"})
}

pub(super) fn tool_definition() -> Value {
    json!({
        "spec": {
            "kind": "http", "method": "GET", "base_url": "https://example.invalid",
            "path_segments": [], "query": {}, "headers": {},
            "target_selector": {"kind": "tag", "tag": "routine"},
            "runtime_ms": 1500, "max_output_bytes": 4096,
        },
    })
}

fn profile_binding() -> Value {
    json!({
        "tool_id": TOOL, "tool_version": 1, "public_name": PUBLIC_NAME,
        "execution_mode": "auto", "curated_featured": true, "fixed_node_id": NODE,
    })
}

pub(super) fn profile_put() -> Value {
    json!({"discovery_mode": "curated", "bindings": [profile_binding()]})
}

pub(super) fn event() -> Value {
    json!({
        "seq": 9, "event_id": EVENT, "source_kind": "hub", "source_id": HUB,
        "kind": "profile.published", "aggregate_type": "profile", "aggregate_id": PROFILE,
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

fn execution(state: &str) -> Value {
    json!({
        "execution_id": EXECUTION, "request_id": REQUEST, "invoke_kind": "profile",
        "caller_principal_id": USER, "profile_id": PROFILE, "profile_version": 1,
        "tool_id": TOOL, "tool_version": 1, "public_name": PUBLIC_NAME, "executor_kind": "node",
        "node_id": NODE, "created_at_ms": 2, "state": state,
        "result_truncated": false, "result_expired": false,
    })
}

fn extend(mut base: Value, extra: Value) -> TestResult<Value> {
    let fields = extra
        .as_object()
        .ok_or("fixture fields must be an object")?;
    base.as_object_mut()
        .ok_or("fixture must be an object")?
        .extend(fields.clone());
    Ok(base)
}

fn upsert(status: u16, field: &str, value: Value) -> Value {
    json!({"outcome": if status == 201 { "created" } else { "unchanged" }, (field): value})
}

pub(super) fn response(schema: &str, status: u16) -> TestResult<Value> {
    if let Some(item) = schema.strip_prefix("Page_") {
        return Ok(json!({"items": [response(item, status)?], "next_cursor": CURSOR}));
    }

    let value = match schema {
        "HubHealth" => json!({"status": "ok"}),
        "HubInfo" => json!({"hub_id": HUB, "version": "0.1.0"}),
        "AdminStatus" => json!({
            "page_count": 14, "freelist_count": 1, "max_page_count": 1000, "used_percent": 1,
            "storage_pressure": "normal", "events_head_seq": 9, "events_pruned_through_seq": 1,
            "active_waiters_count": 0, "gc_error_count": 0, "online_nodes_count": 1,
            "upstream_pool_connections": 2, "active_upstream_executions": 3,
        }),
        "AccountMetadata" => json!({
            "account_id": ACCOUNT, "owner_principal_id": USER, "upstream_id": UPSTREAM, "slug": SLUG,
            "visibility": "private", "kind": "http_auth", "secret_version": 2,
            "created_at_ms": 1, "updated_at_ms": 2,
        }),
        "AccountPutResponse" => upsert(status, "account", response("AccountMetadata", status)?),
        "AccountBindingMetadata" => json!({
            "principal_id": USER, "upstream_id": UPSTREAM, "upstream_slug": SLUG,
            "account_id": ACCOUNT, "account_slug": SLUG, "created_at_ms": 1,
        }),
        "AccountBindingPutResponse" => upsert(
            status,
            "binding",
            response("AccountBindingMetadata", status)?,
        ),
        "DiscoveredProfileTool" => json!({
            "public_name": PUBLIC_NAME, "execution_mode": "auto", "curated_featured": true,
            "description": "Contract fixture",
        }),
        "DiscoveredProfileToolDetail" => extend(
            response("DiscoveredProfileTool", status)?,
            json!({
                "input_schema": {"type": "object"}, "fixed_node_id": NODE,
                "available_targets": [{"node_id": NODE, "name": SLUG}],
            }),
        )?,
        "DiscoveredToolSummary" => {
            json!({"tool_name": "sample", "input_schema": {"type": "object"}})
        }
        "DiscoverResponse" => json!({
            "upstream_id": UPSTREAM, "config_version": 3, "discovered_at_ms": 2,
            "discovered_tool_count": 1, "tools": [response("DiscoveredToolSummary", status)?],
        }),
        "EnrollmentIssued" => {
            json!({"enrollment_id": ENROLLMENT, "enrollment_token": ENROLLMENT_TOKEN, "expires_at_ms": 40})
        }
        "EnrollmentExchanged" => json!({"hub_id": HUB, "node_id": NODE, "node_token": NODE_TOKEN}),
        "EventsPage" => {
            json!({"items": [event()], "next_seq": 9, "oldest_available_seq": 2, "latest_seq": 9, "has_more": false})
        }
        "ExecutionMetadata" => extend(
            execution(if status == 202 {
                "accepted"
            } else {
                "succeeded"
            }),
            json!({
                "summary": { "http_status": 207 },
            }),
        )?,
        "ExecutionDetail" => extend(
            execution("succeeded"),
            json!({
                "summary": { "http_status": 207, "error_message": "retained operator detail" },
                "result_access": "available",
                "result": {"kind": "managed", "stdout": "alpha", "stderr": "beta", "http_status": 207},
            }),
        )?,
        "GrantMetadata" => extend(grant_put(), json!({"grant_id": GRANT}))?,
        "PutGrantResult" => upsert(status, "grant", response("GrantMetadata", status)?),
        "NodeSummary" => json!({
            "node_id": NODE, "name": SLUG, "tags": ["routine"], "allowed_cwd_roots": ["/tmp"],
            "created_at_ms": 1, "updated_at_ms": 2, "live_status": "offline",
        }),
        "Principal" => json!({
            "principal_id": AGENT, "kind": "agent", "owner_principal_id": USER, "name": NAME,
            "inherit_owner_bindings": false, "is_orchestrator": false, "allowed_node_tags": [],
            "observe_executions": false, "created_at_ms": 1, "updated_at_ms": 2,
        }),
        "PrincipalPutResponse" => upsert(status, "principal", response("Principal", status)?),
        "OwnIdentity" => json!({
            "principal": response("Principal", status)?, "owned_agents": [],
            "caller_bound_upstreams": [{"slug": SLUG, "upstream_id": UPSTREAM}],
            "token_scope": {"label": "automation", "token_id": TOKEN, "withhold_sensitive": false},
        }),
        "ProfileSummary" => json!({
            "profile_id": PROFILE, "slug": SLUG, "discovery_mode": "curated", "published_version": 1,
            "created_at_ms": 1, "updated_at_ms": 2,
        }),
        "ProfileDetail" => extend(
            response("ProfileSummary", status)?,
            json!({
                "draft_bindings": [profile_binding()], "published_edition": response("ProfileEditionSummary", status)?,
            }),
        )?,
        "ProfileEditionSummary" => json!({
            "profile_id": PROFILE, "version": 1, "discovery_mode": "curated", "published_by": USER,
            "published_at_ms": 2, "bindings": [profile_binding()],
        }),
        "ProfilePutResponse" => upsert(status, "profile", response("ProfileDetail", status)?),
        "PublishResponse" => upsert(
            status,
            "edition",
            response("ProfileEditionSummary", status)?,
        ),
        "ToolSummary" => json!({
            "tool_id": TOOL, "slug": SLUG, "kind": "http", "current_version": 1,
            "input_schema_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "created_at_ms": 1, "updated_at_ms": 2,
        }),
        "ToolDetail" => extend(
            response("ToolSummary", status)?,
            json!({"definition": tool_definition()}),
        )?,
        "ToolPutResponse" => upsert(status, "tool", response("ToolDetail", status)?),
        "TokenMetadata" => json!({
            "token_id": TOKEN, "principal_id": AGENT, "label": "automation", "withhold_sensitive": false,
            "created_at_ms": 1,
        }),
        "MintedToken" => json!({"token_id": TOKEN, "token": API_TOKEN}),
        "UpstreamSummary" => json!({
            "upstream_id": UPSTREAM, "slug": SLUG, "config_version": 3, "discovered_tool_count": 1,
            "url": "https://upstream.example.invalid/api", "headers": {}, "created_at_ms": 1,
            "updated_at_ms": 2, "discovered_at_ms": 2,
        }),
        "UpstreamDetail" => extend(
            response("UpstreamSummary", status)?,
            json!({
                "discovered_tools": [response("DiscoveredToolSummary", status)?],
            }),
        )?,
        "PutUpstreamResponse" => upsert(status, "upstream", response("UpstreamSummary", status)?),
        "ProblemDetails" => problem(status),
        _ => return Err(format!("missing fixture for response schema {schema}").into()),
    };
    Ok(value)
}
