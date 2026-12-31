#[path = "gate_openapi_drift/publication.rs"]
mod publication;

use std::collections::BTreeSet;

use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn generated_openapi_matches_the_committed_contract() -> TestResult {
    let snapshot = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../contracts/openapi-hub.json"
    ))?;
    assert!(
        snapshot == efferian_hub::openapi_bytes()?,
        "OpenAPI drift: regenerate contracts/openapi-hub.json with the export_openapi example"
    );
    Ok(())
}

#[test]
fn openapi_covers_only_the_enabled_contract() -> TestResult {
    let doc: Value = serde_json::from_slice(&efferian_hub::openapi_bytes()?)?;
    assert_eq!(doc["openapi"], "3.1.0");
    let paths = doc["paths"].as_object().ok_or("OpenAPI paths missing")?;
    assert_eq!(paths.len(), 31);
    let mut operations = BTreeSet::new();
    let mut operation_ids = BTreeSet::new();
    for (path, item) in paths {
        let item = item.as_object().ok_or("invalid OpenAPI path item")?;
        for (method, operation) in item {
            if METHODS.contains(&method.as_str()) {
                operations.insert(format!("{method} {path}"));
                check_admission(method, path, operation)?;
                let id = operation["operationId"]
                    .as_str()
                    .ok_or("missing operation ID")?;
                assert!(operation_ids.insert(id), "duplicate operation ID {id}");
                let expected_params: BTreeSet<_> = path
                    .split('/')
                    .filter_map(|segment| segment.strip_prefix('{')?.strip_suffix('}'))
                    .collect();
                let path_params: BTreeSet<_> = operation["parameters"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|param| param["in"] == "path")
                    .filter_map(|param| param["name"].as_str())
                    .collect();
                assert_eq!(path_params, expected_params, "{method} {path}");
                assert!(
                    ["101", "200", "201", "204"]
                        .iter()
                        .any(|status| operation["responses"][status].is_object()),
                    "missing success response for {method} {path}"
                );
                if let Some(schema) =
                    operation.pointer("/requestBody/content/application~1json/schema")
                {
                    assert!(
                        closed_input(schema, &doc, &mut BTreeSet::new(), None, None),
                        "open input schema for {method} {path}"
                    );
                }
            }
        }
    }
    let expected: BTreeSet<_> = OPERATIONS.lines().map(str::to_owned).collect();
    assert_eq!(operations.len(), 37);
    assert_eq!(operations, expected);
    assert_schema_references(&doc, &doc);

    for (path, method, statuses) in [
        (
            "/v1/bridge/connect",
            "get",
            &["101", "400", "426", "429", "503"][..],
        ),
        (
            "/v1/enrollment/exchange",
            "post",
            &["200", "400", "409", "503"],
        ),
        (
            "/v1/accounts/{slug}",
            "get",
            &["200", "401", "403", "404", "408", "409", "503"],
        ),
        (
            "/v1/accounts/{slug}",
            "put",
            &["200", "201", "401", "408", "409", "413", "503"],
        ),
        (
            "/v1/tools/{slug}/plan",
            "post",
            &["200", "400", "401", "403", "408", "409", "413", "503"],
        ),
        (
            "/v1/tools/{slug}",
            "put",
            &["200", "201", "400", "401", "408", "409", "413", "503"],
        ),
        (
            "/v1/tools/{slug}/test",
            "post",
            &[
                "200", "202", "400", "401", "404", "408", "409", "413", "429", "503",
            ],
        ),
        (
            "/v1/executions/{id}",
            "get",
            &["200", "401", "403", "404", "408", "409", "503"],
        ),
        (
            "/v1/upstreams/{slug}",
            "put",
            &[
                "200", "201", "401", "403", "408", "409", "413", "415", "503",
            ],
        ),
        (
            "/v1/upstreams/{slug}",
            "get",
            &["200", "401", "403", "404", "408", "409", "503"],
        ),
        (
            "/v1/upstreams/{slug}/discover",
            "post",
            &[
                "200", "401", "403", "408", "409", "413", "415", "502", "503", "504",
            ],
        ),
        (
            "/v1/profiles/{slug}/plan",
            "post",
            &["200", "401", "403", "408", "409", "413", "415", "503"],
        ),
        (
            "/v1/profiles/{slug}/publish",
            "post",
            &[
                "200", "201", "401", "403", "408", "409", "413", "415", "503",
            ],
        ),
        (
            "/v1/profiles/{slug}",
            "get",
            &["200", "401", "403", "404", "408", "409", "503"],
        ),
        (
            "/v1/profiles/{slug}/disable",
            "post",
            &[
                "200", "401", "403", "404", "408", "409", "413", "415", "503",
            ],
        ),
        ("/v1/principals", "get", &["200", "410"]),
        ("/v1/tokens", "get", &["200", "410"]),
        ("/v1/nodes", "get", &["200", "410"]),
        ("/v1/events", "get", &["200", "410"]),
        ("/v1/events/stream", "get", &["200", "410", "429"]),
    ] {
        for status in statuses {
            let response = &paths[path][method]["responses"][status];
            assert!(
                response.is_object(),
                "missing response {status} for {method} {path}"
            );
            if status.starts_with(['4', '5']) {
                assert_eq!(
                    response["content"]["application/problem+json"]["schema"]["$ref"],
                    "#/components/schemas/ProblemDetails",
                    "missing ProblemDetails for {status} {method} {path}"
                );
            }
        }
    }
    let handshake = &paths["/v1/bridge/connect"]["get"];
    assert!(handshake["security"][0]["node_bearer"].is_array());
    let stream = &paths["/v1/events/stream"]["get"];
    assert!(stream["security"][0]["api_bearer"].is_array());
    assert_eq!(
        stream["responses"]["200"]["content"]["application/x-ndjson"]["schema"]["$ref"],
        "#/components/schemas/EventStreamFrame"
    );
    assert!(stream["responses"]["200"]["headers"]["X-Accel-Buffering"].is_object());
    for path in ["/v1/events", "/v1/events/stream"] {
        let description = paths[path]["get"]["responses"]["410"]["description"]
            .as_str()
            .ok_or("missing resynchronization description")?;
        for part in [
            "resync_required",
            "extensions",
            "oldest_available_seq",
            "latest_seq",
        ] {
            assert!(description.contains(part), "{path}: missing {part}");
        }
        let parameters = paths[path]["get"]["parameters"]
            .as_array()
            .ok_or("missing parameters")?;
        let kinds = parameters
            .iter()
            .find(|param| param["name"] == "kinds")
            .ok_or("missing kinds")?;
        assert_eq!(kinds["style"], "form");
        assert_eq!(kinds["explode"], false);
        assert_eq!(
            kinds["schema"]["items"]["$ref"],
            "#/components/schemas/EventKind"
        );
    }
    Ok(())
}

#[test]
fn openapi_preserves_typed_pages_and_cursor_positions() -> TestResult {
    let doc: Value = serde_json::from_slice(&efferian_hub::openapi_bytes()?)?;
    let paths = &doc["paths"];
    let schemas = &doc["components"]["schemas"];
    for (resource, item) in [
        ("principals", "Principal"),
        ("tokens", "TokenMetadata"),
        ("nodes", "NodeSummary"),
    ] {
        let path = format!("/v1/{resource}");
        let page = format!("Page_{item}");
        let op = &paths[path.as_str()]["get"];
        assert_eq!(
            op["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
            format!("#/components/schemas/{page}")
        );
        let properties = &schemas[page.as_str()]["properties"];
        assert_eq!(properties["items"]["type"], "array");
        assert!(schemas[item].is_object());
        assert_eq!(
            properties["items"]["items"]["$ref"],
            format!("#/components/schemas/{item}")
        );
        assert_eq!(properties["next_cursor"]["type"], json!(["string", "null"]));
        check_cursor(&properties["next_cursor"]);
        let params = op["parameters"].as_array().ok_or("parameters missing")?;
        let limit = params
            .iter()
            .find(|param| param["name"] == "limit")
            .ok_or("page limit is missing")?;
        assert_eq!(limit["schema"]["minimum"], 1);
        assert_eq!(limit["schema"]["maximum"], 200);
        assert!(
            params.iter().any(|param| param["name"] == "cursor"),
            "page cursor is missing for {path}"
        );
    }

    for name in ["MintToken", "CurrentTokenScope", "TokenMetadata"] {
        let properties = &schemas[name]["properties"];
        assert_eq!(
            properties["limits"]["maxItems"],
            efferian_protocol::MAX_TOKEN_LIMITS,
            "{name}"
        );
        assert!(properties.get("allowed_profiles").is_none(), "{name}");
        assert!(properties.get("allowed_nodes").is_none(), "{name}");
    }

    // Review metadata reports the frozen I/O mode, while authored process
    // specs below split text and JSON so each mode can enforce its own bounds.
    assert_eq!(schemas["IoMode"]["enum"], json!(["text", "json"]));
    let desc_schema = &schemas["ToolDefinition"]["properties"]["description"];
    assert_eq!(desc_schema["pattern"], "[^\\s\\u0085]");
    let desc_validator = jsonschema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .offline()
        .build(desc_schema)?;
    for (sample, expected) in [
        ("", false),
        ("   \t\n", false),
        ("\u{0085}", false),
        ("\u{FEFF}", false),
        ("\u{0085}\u{FEFF} ", false),
        ("ok", true),
        ("\u{FEFF}ok", true),
    ] {
        assert_eq!(
            desc_validator.is_valid(&json!(sample)),
            expected,
            "ToolDefinition.description schema parity for {sample:?}"
        );
    }
    let spec_variants = schemas["ToolSpec"]["oneOf"]
        .as_array()
        .ok_or("ToolSpec.oneOf missing")?;
    assert_eq!(spec_variants.len(), 7);
    for kind in ["command", "script"] {
        for (io, expected_max_items, expected_min_output) in
            [("text", None, 0i64), ("json", Some(0i64), 1i64)]
        {
            let variant = spec_variants
                .iter()
                .find(|v| {
                    v["properties"]["kind"]["enum"] == json!([kind])
                        && v["properties"]["io"]["enum"] == json!([io])
                })
                .ok_or_else(|| format!("missing ToolSpec variant {kind}/{io}"))?;
            assert_eq!(
                variant["properties"]["args"]
                    .get("maxItems")
                    .and_then(Value::as_i64),
                expected_max_items,
                "{kind}/{io} args.maxItems"
            );
            assert_eq!(
                variant["properties"]["max_output_bytes"]["minimum"].as_i64(),
                Some(expected_min_output),
                "{kind}/{io} max_output_bytes.minimum"
            );
        }
    }

    let required = |schema: &Value, field: &str| {
        schema["required"]
            .as_array()
            .is_some_and(|fields| fields.iter().any(|name| name == field))
    };
    let info = &schemas["HubInfo"];
    for field in ["hub_id", "history_id", "contract_version", "version"] {
        assert!(required(info, field), "missing HubInfo.{field}");
    }
    assert!(info["properties"].get("mode").is_none());
    assert_eq!(info["properties"]["contract_version"]["enum"], json!([2]));
    assert!(required(
        &schemas["ExecutionEventPayload"],
        "origin_history_id"
    ));
    let envelope_variants = schemas["EventEnvelope"]["oneOf"]
        .as_array()
        .ok_or("EventEnvelope.oneOf missing")?;
    for variant in envelope_variants {
        assert!(required(variant, "history_id"));
        assert!(!required(variant, "revision"));
    }
    for variant in &envelope_variants[..4] {
        assert_eq!(
            variant["properties"]["payload"]["$ref"],
            "#/components/schemas/ExecutionEventPayload"
        );
    }
    let frame = schemas["EventStreamFrame"]["oneOf"]
        .as_array()
        .and_then(|variants| variants.iter().find(|schema| required(schema, "event")))
        .ok_or("missing event stream frame")?;
    assert!(required(frame, "next_cursor"));
    check_cursor(&frame["properties"]["next_cursor"]);
    let events = &schemas["EventsPage"];
    assert!(required(events, "access_revision"));
    for field in ["next_cursor", "head_cursor"] {
        assert!(required(events, field));
        let schema = &events["properties"][field];
        assert_eq!(schema["type"], "string");
        check_cursor(schema);
    }
    assert!(events["properties"].get("next_seq").is_none());
    assert_eq!(events["properties"]["access_revision"]["type"], "integer");
    Ok(())
}

fn is_object_schema(schema: &Value) -> bool {
    schema["type"] == "object"
        || schema["type"]
            .as_array()
            .is_some_and(|types| types.iter().any(|t| t == "object"))
        || schema.get("properties").is_some()
        || schema.get("additionalProperties").is_some()
}

fn is_array_schema(schema: &Value) -> bool {
    schema["type"] == "array"
        || schema["type"]
            .as_array()
            .is_some_and(|types| types.iter().any(|t| t == "array"))
}

fn is_unconstrained_schema(schema: &Value) -> bool {
    if *schema == Value::Bool(true) {
        return true;
    }
    let Some(map) = schema.as_object() else {
        return false;
    };
    !["type", "$ref", "oneOf", "anyOf", "allOf", "enum", "const"]
        .iter()
        .any(|key| map.contains_key(*key))
}

fn is_arbitrary_json_object_field(component: Option<&str>, field: Option<&str>) -> bool {
    matches!(
        (component, field),
        (Some("ToolDefinition"), Some("input_schema"))
            | (Some("ManagedToolCandidate"), Some("example"))
            | (Some("ToolTestRequest"), Some("arguments"))
    )
}

fn is_arbitrary_json_value_field(component: Option<&str>, field: Option<&str>) -> bool {
    matches!((component, field), (Some("HttpBodyBinding"), Some("value")))
}

fn closed_input(
    schema: &Value,
    doc: &Value,
    visited: &mut BTreeSet<String>,
    component: Option<&str>,
    field: Option<&str>,
) -> bool {
    if is_unconstrained_schema(schema) {
        if is_object_schema(schema) || schema.get("items").is_some() {
            return false;
        }
        return is_arbitrary_json_value_field(component, field);
    }
    if let Some(reference) = schema["$ref"].as_str() {
        if !visited.insert(reference.to_owned()) {
            return true;
        }
        let target_component = reference.strip_prefix("#/components/schemas/");
        let ok = reference
            .strip_prefix('#')
            .and_then(|path| doc.pointer(path))
            .is_some_and(|resolved| closed_input(resolved, doc, visited, target_component, None));
        visited.remove(reference);
        return ok;
    }
    for combinator in ["oneOf", "anyOf", "allOf"] {
        if let Some(variants) = schema[combinator].as_array()
            && (variants.is_empty()
                || !variants
                    .iter()
                    .all(|variant| closed_input(variant, doc, visited, component, field)))
        {
            return false;
        }
    }
    if is_array_schema(schema) {
        let Some(items) = schema.get("items") else {
            return false;
        };
        if !closed_input(items, doc, visited, component, None) {
            return false;
        }
    } else if let Some(items) = schema.get("items")
        && !closed_input(items, doc, visited, component, None)
    {
        return false;
    }
    if is_object_schema(schema) {
        let additional = &schema["additionalProperties"];
        let is_closed = *additional == false;
        let is_allowed_arbitrary_object =
            is_unconstrained_schema(additional) && is_arbitrary_json_object_field(component, field);
        let is_typed_map = additional.is_object() && !is_unconstrained_schema(additional);
        if !is_closed && !is_allowed_arbitrary_object && !is_typed_map {
            return false;
        }
        if is_typed_map && !closed_input(additional, doc, visited, component, None) {
            return false;
        }
        if let Some(properties) = schema.get("properties").and_then(Value::as_object) {
            for (name, prop) in properties {
                if !closed_input(prop, doc, visited, component, Some(name.as_str())) {
                    return false;
                }
            }
        }
    }
    true
}

fn assert_schema_references(value: &Value, doc: &Value) {
    fn collect_refs(value: &Value, doc: &Value, seen: &mut BTreeSet<String>) {
        match value {
            Value::Object(map) => {
                if let Some(reference) = map.get("$ref").and_then(Value::as_str) {
                    let target = reference
                        .strip_prefix('#')
                        .and_then(|path| doc.pointer(path));
                    assert!(target.is_some(), "unresolved OpenAPI reference {reference}");
                    if let (Some(target), Some(name)) =
                        (target, reference.strip_prefix("#/components/schemas/"))
                        && seen.insert(name.to_owned())
                    {
                        collect_refs(target, doc, seen);
                    }
                }
                for child in map.values() {
                    collect_refs(child, doc, seen);
                }
            }
            Value::Array(items) => {
                for item in items {
                    collect_refs(item, doc, seen);
                }
            }
            _ => {}
        }
    }

    let mut reachable = BTreeSet::new();
    collect_refs(&doc["paths"], doc, &mut reachable);
    // Also verify every reference inside components itself resolves.
    let mut all_refs = reachable.clone();
    collect_refs(value, doc, &mut all_refs);
    if let Some(schemas) = doc
        .pointer("/components/schemas")
        .and_then(Value::as_object)
    {
        let unused: Vec<_> = schemas
            .keys()
            .filter(|name| !reachable.contains(*name))
            .cloned()
            .collect();
        assert!(
            unused.is_empty(),
            "unreachable OpenAPI component schemas: {unused:?}"
        );
    }
}

const METHODS: &[&str] = &[
    "get", "put", "post", "delete", "patch", "head", "options", "trace",
];

const OPERATIONS: &str = "get /v1/health
get /v1/info
get /v1/openapi.json
get /v1/me
get /v1/admin/status
get /v1/principals
get /v1/principals/{principal_ref}
put /v1/principals/{principal_ref}
delete /v1/principals/{principal_ref}
post /v1/principals/{id}/disable
post /v1/principals/{id}/enable
get /v1/tokens
post /v1/tokens
post /v1/tokens/{id}/revoke
post /v1/enrollment/tokens
post /v1/nodes/{id}/reenroll-tokens
post /v1/enrollment/exchange
get /v1/nodes
get /v1/nodes/{id}
post /v1/nodes/{id}/revoke
delete /v1/nodes/{id}
get /v1/bridge/connect
get /v1/events
get /v1/events/stream
get /v1/accounts/{slug}
put /v1/accounts/{slug}
post /v1/tools/{slug}/plan
put /v1/tools/{slug}
post /v1/tools/{slug}/test
get /v1/executions/{id}
get /v1/upstreams/{slug}
put /v1/upstreams/{slug}
post /v1/upstreams/{slug}/discover
get /v1/profiles/{slug}
post /v1/profiles/{slug}/plan
post /v1/profiles/{slug}/publish
post /v1/profiles/{slug}/disable";

fn check_cursor(schema: &Value) {
    assert_eq!(schema["maxLength"], 512);
    assert_eq!(schema["pattern"], "^cur2_[A-Za-z0-9_-]{1,507}$");
}

fn check_admission(method: &str, path: &str, operation: &Value) -> TestResult {
    let bridge = path == "/v1/bridge/connect";
    let public = matches!(path, "/v1/health" | "/v1/info" | "/v1/openapi.json");
    let pins = method != "get"
        || bridge
        || matches!(
            path,
            "/v1/accounts/{slug}"
                | "/v1/upstreams/{slug}"
                | "/v1/profiles/{slug}"
                | "/v1/executions/{id}"
        );
    let params = operation["parameters"]
        .as_array()
        .ok_or("parameters missing")?;
    for (name, required, expected_schema) in [
        (
            "X-Efferian-Contract",
            !public,
            json!({"type":"integer", "enum":[2]}),
        ),
        (
            "X-Efferian-Hub",
            pins,
            json!({"$ref":"#/components/schemas/HubId"}),
        ),
        (
            "X-Efferian-History",
            pins,
            json!({"$ref":"#/components/schemas/HistoryId"}),
        ),
    ] {
        let mut headers = params
            .iter()
            .filter(|p| p["name"] == name && p["in"] == "header");
        let header = headers.next().ok_or("contract header missing")?;
        assert!(
            headers.next().is_none(),
            "{method} {path}: duplicate {name}"
        );
        assert_eq!(header["required"], required, "{method} {path}: {name}");
        assert_eq!(header["schema"], expected_schema, "{method} {path}: {name}");
    }
    let responses = &operation["responses"];
    for (status, code) in [
        ("400", "invalid_input"),
        ("409", "hub_identity_mismatch"),
        ("409", "history_changed"),
        ("426", "incompatible_contract"),
        ("426", "extensions.expected_contract_version"),
    ] {
        let response = &responses[status];
        assert!(
            response["description"]
                .as_str()
                .is_some_and(|desc| desc.contains(code)),
            "{method} {path}: missing {status} {code}"
        );
        assert_eq!(
            response["content"]["application/problem+json"]["schema"]["$ref"],
            "#/components/schemas/ProblemDetails"
        );
    }
    let upgrade = &responses["426"];
    assert_eq!(upgrade["headers"]["Connection"]["schema"]["type"], "string");
    assert_eq!(
        upgrade["headers"]["Connection"]["schema"]["pattern"],
        "^(?:[A-Za-z0-9!#$%&'*+.^_`|~-]+,\\s*)*Upgrade(?:\\s*,\\s*[A-Za-z0-9!#$%&'*+.^_`|~-]+)*$"
    );
    assert!(
        upgrade["headers"]["Connection"]["schema"]
            .get("enum")
            .is_none()
    );
    let allowed = &upgrade["headers"]["Upgrade"]["schema"]["enum"];
    if bridge {
        assert_eq!(allowed, &json!(["efferian-v2", "websocket"]));
        assert!(upgrade["headers"]["Sec-WebSocket-Version"].is_object());
        assert!(
            upgrade["description"]
                .as_str()
                .is_some_and(|desc| desc.contains("invalid_input"))
        );
    } else {
        assert_eq!(allowed, &json!(["efferian-v2"]));
        assert!(upgrade["headers"].get("Sec-WebSocket-Version").is_none());
    }
    assert_eq!(
        responses.get("401").is_some(),
        !public,
        "{method} {path}: 401 response presence"
    );
    if !public {
        assert_eq!(
            responses["401"]["headers"]["WWW-Authenticate"]["schema"]["enum"],
            json!(["Bearer"]),
            "{method} {path}: 401 WWW-Authenticate header"
        );
    }
    let expects_timeout = pins && !bridge;
    assert_eq!(
        responses.get("408").is_some(),
        expects_timeout,
        "{method} {path}: 408 response presence"
    );
    if expects_timeout {
        assert_eq!(
            responses["408"]["headers"]["Connection"]["schema"]["enum"],
            json!(["close"]),
            "{method} {path}: 408 Connection header"
        );
    }
    let live_only = pins && !matches!(path, "/v1/tokens" | "/v1/tokens/{id}/revoke");
    assert_eq!(
        responses["503"]["description"]
            .as_str()
            .is_some_and(|desc| desc.contains("admission_closed")),
        live_only,
        "{method} {path}: recovery admission"
    );
    if method == "get"
        && matches!(
            path,
            "/v1/events" | "/v1/events/stream" | "/v1/principals" | "/v1/tokens" | "/v1/nodes"
        )
    {
        let key = if path.starts_with("/v1/events") {
            "after"
        } else {
            "cursor"
        };
        let cursor = params
            .iter()
            .find(|p| p["name"] == key && p["in"] == "query")
            .ok_or("missing cursor")?;
        assert_eq!(cursor["required"], false);
        assert_eq!(cursor["schema"]["type"], "string");
        check_cursor(&cursor["schema"]);
        assert!(
            responses["410"]["description"]
                .as_str()
                .is_some_and(|desc| desc.contains("resync_required"))
        );
    }
    Ok(())
}

#[test]
fn exchange_requires_the_exact_enrollment_intent() -> TestResult {
    let doc: Value = serde_json::from_slice(&efferian_hub::openapi_bytes()?)?;
    let op = &doc["paths"]["/v1/enrollment/exchange"]["post"];
    let body = &op["requestBody"];
    assert_eq!(body["required"], true);
    assert!(op["security"][0]["enrollment_bearer"].is_array());
    assert!(
        op["responses"]["409"]["description"]
            .as_str()
            .is_some_and(|desc| desc.contains("enrollment_target_mismatch"))
    );
    let schema = &body["content"]["application/json"]["schema"]["$ref"];
    assert_eq!(schema, "#/components/schemas/ExchangeEnrollment");
    let validator = jsonschema::validator_for(&json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": schema,
        "components": doc["components"],
    }))
    .map_err(|error| error.to_string())?;
    let node_id = efferian_protocol::NodeId::new();
    assert!(validator.is_valid(&json!({"kind":"new"})));
    assert!(validator.is_valid(&json!({"kind":"rotate","expected_node_id":node_id})));
    for invalid in [
        json!({}),
        json!([]),
        json!({"kind":"new","expected_node_id":node_id}),
        json!({"kind":"rotate"}),
        json!({"kind":"rotate","expected_node_id":"invalid"}),
        json!({"kind":"rotate","expected_node_id":node_id,"extra":false}),
    ] {
        assert!(
            !validator.is_valid(&invalid),
            "unexpected valid exchange: {invalid}"
        );
    }
    Ok(())
}

fn component(doc: &Value, name: &str) -> Result<jsonschema::Validator, String> {
    jsonschema::validator_for(&json!({
        "$schema":"https://json-schema.org/draft/2020-12/schema",
        "$ref": format!("#/components/schemas/{name}"),
        "components":doc["components"],
    }))
    .map_err(|error| error.to_string())
}

#[test]
fn managed_candidates_exclude_upstream_and_require_explicit_process_io() -> TestResult {
    let doc: Value = serde_json::from_slice(&efferian_hub::openapi_bytes()?)?;
    let schemas = &doc["components"]["schemas"];
    for method in ["get", "put"] {
        let parameters = doc["paths"]["/v1/accounts/{slug}"][method]["parameters"]
            .as_array()
            .ok_or("parameters missing")?;
        let visibility = parameters
            .iter()
            .find(|p| p["name"] == "visibility")
            .ok_or("missing visibility")?;
        assert_eq!(visibility["required"], true);
        assert_eq!(visibility["schema"]["enum"], json!(["shared"]));
    }
    assert_eq!(schemas["SecretString"]["writeOnly"], true);
    let variants = schemas["ToolSpec"]["oneOf"]
        .as_array()
        .ok_or("missing tool kinds")?;
    let kinds: BTreeSet<_> = variants
        .iter()
        .filter_map(|s| s["properties"]["kind"]["enum"][0].as_str())
        .collect();
    assert_eq!(kinds, BTreeSet::from(["command", "script", "http", "ssh"]));

    let node = efferian_protocol::NodeId::new();
    let candidate = json!({
        "kind": "managed",
        "definition": {
            "description":"Inspect a sample", "input_schema":{"type":"object","properties":{"a":{}}},
            "spec":{"kind":"command","io":"json","program":"sample","args":[],"env":{},
                "cwd":"/work","target_selector":{"kind":"fixed","node_ids":[node]},
                "runtime_ms":100,"max_output_bytes":8}
        },
        "example":{"a":{"list":[null, 0, true]}}
    });
    let planned = component(&doc, "ToolCandidate")?;
    assert!(planned.is_valid(&candidate));
    for (key, value) in [
        ("/definition/input_schema", json!({"type":"string"})),
        ("/definition/description", json!("")),
        ("/definition/spec/io", json!("auto")),
        ("/definition/spec/target_selector/node_ids", json!([])),
        ("/example", json!([])),
    ] {
        let mut bad = candidate.clone();
        *bad.pointer_mut(key).ok_or("missing candidate field")? = value;
        assert!(!planned.is_valid(&bad), "{key}");
    }
    for (object, key) in [
        ("/definition", "input_schema"),
        ("/definition", "description"),
        ("/definition/spec", "io"),
    ] {
        let mut bad = candidate.clone();
        bad.pointer_mut(object)
            .and_then(Value::as_object_mut)
            .ok_or("missing object")?
            .remove(key);
        assert!(!planned.is_valid(&bad), "{key}");
    }
    Ok(())
}

#[test]
fn managed_requests_and_results_keep_json_values_distinct_from_their_envelopes() -> TestResult {
    use efferian_protocol::{HistoryId, HubId, NodeId, PrincipalId, RequestId, ToolId};

    let doc: Value = serde_json::from_slice(&efferian_hub::openapi_bytes()?)?;
    let fields = &doc["components"]["schemas"]["ExecutionDetail"]["properties"];
    assert_eq!(fields["invoke_kind"]["enum"], json!(["tool_test"]));
    assert_eq!(fields["preview_truncated"]["enum"], json!([false]));
    let test = component(&doc, "ToolTestRequest")?;
    let request = json!({
        "hub_id":HubId::new(), "history_id":HistoryId::new(),
        "caller_principal_id":PrincipalId::new_user(), "request_id":RequestId::new(),
        "tool_id":ToolId::new(),"tool_version":1,"definition_digest":"f".repeat(64),
        "node_id":NodeId::new(),"arguments":{"nested":[{},false,null]},"wait_ms":25000
    });
    assert!(test.is_valid(&request));
    for (key, value) in [
        ("arguments", json!(false)),
        ("wait_ms", json!(25001)),
        ("tool_version", json!(0)),
        ("definition_digest", json!("latest")),
        ("account", Value::Null),
        ("profile_id", json!("extra")),
    ] {
        let mut invalid = request.clone();
        invalid[key] = value;
        assert!(!test.is_valid(&invalid), "{key}");
    }

    let literal = component(&doc, "HttpBodyBinding")?;
    let output = component(&doc, "StoredResult")?;
    for value in [
        Value::Null,
        json!(false),
        json!(4),
        json!("data"),
        json!([]),
        json!({"a":1}),
    ] {
        assert!(literal.is_valid(&json!({"kind":"literal_json","value":value})));
        assert_eq!(
            literal.is_valid(&json!({"kind":"literal_text","value":value})),
            value.is_string(),
            "literal_text value must require a string: {value}"
        );
        assert!(
            output.is_valid(&json!({"kind":"json_value_and_stderr","value":value,"stderr":""}))
        );
    }
    assert!(output.is_valid(&json!({"kind":"json_value_and_stderr","stderr":"diagnostics"})));
    assert!(!output.is_valid(&json!({"kind":"managed","stdout":"data","stderr":""})));
    assert!(!output.is_valid(&json!({"kind":"http","body":"","extra":0})));

    // OpenAPI enforces static SSH port bounds, non-empty secret_kv entries, and
    // rejects unlisted open objects or empty schemas in closed_input.
    let secret = component(&doc, "AccountSecretPayload")?;
    assert!(!secret.is_valid(&json!({"kind":"secret_kv","entries":{}})));
    assert!(secret.is_valid(&json!({"kind":"secret_kv","entries":{"k":"v"}})));
    let ssh_tool = component(&doc, "ToolDefinition")?;
    let make_ssh = |port: u64| {
        json!({
            "description": "ssh",
            "input_schema": {"type": "object"},
            "spec": {
                "kind": "ssh", "host": "example.com", "port": port, "user": "u",
                "command": "echo", "args": [], "known_hosts_file": "/etc/hosts",
                "identity_file": "/keys/id",
                "target_selector": {"kind": "fixed", "node_ids": [NodeId::new()]},
                "runtime_ms": 1000, "max_output_bytes": 1024
            }
        })
    };
    assert!(!ssh_tool.is_valid(&make_ssh(0)));
    assert!(ssh_tool.is_valid(&make_ssh(22)));
    assert!(ssh_tool.is_valid(&make_ssh(65_535)));
    assert!(!ssh_tool.is_valid(&make_ssh(65_536)));
    let mut ssh_neither = make_ssh(22);
    ssh_neither["spec"]
        .as_object_mut()
        .ok_or("spec")?
        .remove("identity_file");
    assert!(
        !ssh_tool.is_valid(&ssh_neither),
        "SSH spec with neither identity_file nor account_id must be rejected"
    );
    let mut ssh_account_only = ssh_neither.clone();
    ssh_account_only["spec"]
        .as_object_mut()
        .ok_or("spec")?
        .insert(
            "account_id".into(),
            json!(efferian_protocol::AccountId::new()),
        );
    assert!(
        ssh_tool.is_valid(&ssh_account_only),
        "SSH spec with account_id only must be accepted"
    );
    let mut ssh_both = make_ssh(22);
    ssh_both["spec"].as_object_mut().ok_or("spec")?.insert(
        "account_id".into(),
        json!(efferian_protocol::AccountId::new()),
    );
    assert!(
        !ssh_tool.is_valid(&ssh_both),
        "SSH spec with both identity_file and account_id must be rejected"
    );
    assert!(doc["components"]["schemas"].get("InvokeKind").is_none());

    let fake_open_obj = json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "leak": { "type": "object", "additionalProperties": {} }
        }
    });
    assert!(!closed_input(
        &fake_open_obj,
        &doc,
        &mut BTreeSet::new(),
        Some("MintToken"),
        None
    ));
    let fake_empty_field = json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "any_value": {}
        }
    });
    assert!(!closed_input(
        &fake_empty_field,
        &doc,
        &mut BTreeSet::new(),
        Some("PutPrincipal"),
        None
    ));
    for bad in [
        // Documented serde_json::Value generates {"description": "..."} under utoipa 5.
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": { "any_value": { "description": "Any JSON value" } }
        }),
        // Annotated unconstrained additionalProperties must not pass as a typed map.
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "leak": {
                    "type": "object",
                    "additionalProperties": { "description": "Any map value" }
                }
            }
        }),
        // Array without items or object without type must be rejected.
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": { "list": { "type": "array" } }
        }),
        json!({
            "properties": { "x": { "type": "string" } },
            "additionalProperties": false
        }),
    ] {
        assert!(
            !closed_input(&bad, &doc, &mut BTreeSet::new(), Some("PutPrincipal"), None),
            "expected rejection for {bad}"
        );
    }
    // Allowlisted documented arbitrary value field remains accepted.
    assert!(closed_input(
        &json!({ "description": "Any JSON value" }),
        &doc,
        &mut BTreeSet::new(),
        Some("HttpBodyBinding"),
        Some("value")
    ));
    Ok(())
}
