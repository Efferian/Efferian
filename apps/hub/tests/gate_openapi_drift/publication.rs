use std::collections::BTreeSet;

use efferian_protocol::{
    AccountId, EditionId, HistoryId, HubId, ProfileId, RESERVED_CONTROL_TOOL_NAMES, ToolId,
    UpstreamId,
};
use serde_json::{Value, json};

use super::{TestResult, component};

#[test]
fn publication_operations_document_their_exact_inputs_and_outputs() -> TestResult {
    let doc: Value = serde_json::from_slice(&efferian_hub::openapi_bytes()?)?;
    for (path, method, input, output, created) in [
        ("/v1/upstreams/{slug}", "get", None, "UpstreamDetail", false),
        (
            "/v1/upstreams/{slug}",
            "put",
            Some("UpstreamPutRequest"),
            "UpstreamPutResponse",
            true,
        ),
        (
            "/v1/upstreams/{slug}/discover",
            "post",
            Some("UpstreamDiscoverRequest"),
            "UpstreamDetail",
            false,
        ),
        (
            "/v1/profiles/{slug}/plan",
            "post",
            Some("ProfilePlanRequest"),
            "ProfilePlan",
            false,
        ),
        (
            "/v1/profiles/{slug}/publish",
            "post",
            Some("Publication"),
            "PublishResponse",
            true,
        ),
        ("/v1/profiles/{slug}", "get", None, "ProfileState", false),
        (
            "/v1/profiles/{slug}/disable",
            "post",
            Some("DisableProfileRequest"),
            "DisableProfileResponse",
            false,
        ),
    ] {
        let op = &doc["paths"][path][method];
        assert_eq!(op["security"], json!([{"api_bearer":[]}]));
        if let Some(name) = input {
            assert_eq!(op["requestBody"]["required"], true, "{method} {path}");
            assert_eq!(
                op["requestBody"]["content"]["application/json"]["schema"]["$ref"],
                format!("#/components/schemas/{name}"),
            );
        } else {
            assert!(op.get("requestBody").is_none());
        }
        let successes: BTreeSet<_> = op["responses"]
            .as_object()
            .ok_or("missing responses")?
            .keys()
            .map(String::as_str)
            .filter(|status| status.starts_with('2'))
            .collect();
        let mut expected = BTreeSet::from(["200"]);
        if created {
            expected.insert("201");
        }
        assert_eq!(successes, expected, "{method} {path}");
        for status in successes {
            assert_eq!(
                op["responses"][status]["content"]["application/json"]["schema"]["$ref"],
                format!("#/components/schemas/{output}"),
            );
        }
        let query: Vec<_> = op["parameters"]
            .as_array()
            .ok_or("missing parameters")?
            .iter()
            .filter(|param| param["in"] == "query")
            .collect();
        if path == "/v1/profiles/{slug}" {
            assert_eq!(query.len(), 1);
            assert_eq!(query[0]["name"], "edition_id");
            assert_eq!(query[0]["required"], false);
            assert_eq!(query[0]["schema"]["$ref"], "#/components/schemas/EditionId");
        } else {
            assert!(query.is_empty());
        }
    }
    Ok(())
}

#[test]
fn profile_bases_dependencies_and_binding_modes_are_closed() -> TestResult {
    let doc: Value = serde_json::from_slice(&efferian_hub::openapi_bytes()?)?;
    let publication = component(&doc, "Publication")?;
    let plan = component(&doc, "ProfilePlanRequest")?;
    let binding = json!({
        "public_name":"a.B-1", "execution_mode":"auto",
        "tool_id":ToolId::new(), "tool_version":1, "definition_digest":"f".repeat(64)
    });
    let request = json!({
        "discovery_mode":"full", "ordered_bindings":[binding],
        "dependencies":{"static_accounts":[], "selected_upstreams":[]},
    });
    assert!(plan.is_valid(&request));
    let mut creation = request.clone();
    creation["hub_id"] = json!(HubId::new());
    creation["history_id"] = json!(HistoryId::new());
    creation["slug"] = json!("p");
    creation["access_revision"] = json!(0);
    creation["expected"] = json!({"kind":"absent"});
    assert!(publication.is_valid(&creation));
    assert!(!publication.is_valid(&request));
    assert!(!plan.is_valid(&creation));

    let mut update = creation.clone();
    update["expected"] = json!({"kind":"existing","profile_id":ProfileId::new()});
    assert!(!publication.is_valid(&update));
    update["expected"] = json!({"kind":"existing","edition_id":EditionId::new()});
    assert!(!publication.is_valid(&update));
    update["expected"] = json!({
        "kind":"existing","profile_id":ProfileId::new(),"edition_id":EditionId::new()
    });
    assert!(publication.is_valid(&update));
    creation["expected"] = json!({"kind":"absent","edition_id":EditionId::new()});
    assert!(!publication.is_valid(&creation));

    for (key, value) in [
        ("ordered_bindings", json!([])),
        ("ordered_bindings", json!(vec![binding.clone(); 1025])),
        ("access_revision", json!(i64::MAX as u64 + 1)),
        ("dependencies", json!({"static_accounts":[]})),
        ("dependencies", json!({"selected_upstreams":[]})),
        (
            "dependencies",
            json!({"static_accounts":[], "selected_upstreams":null}),
        ),
        ("slug", json!("Bad!")),
        ("version", json!(1)),
        ("draft", Value::Null),
    ] {
        let mut invalid = update.clone();
        invalid[key] = value;
        assert!(!publication.is_valid(&invalid), "{key}");
    }

    let dependency = json!({"account_id":AccountId::new(), "secret_version":1});
    update["dependencies"]["static_accounts"] = json!([dependency, dependency]);
    assert!(!publication.is_valid(&update));
    let binding_schema = component(&doc, "PublicationBinding")?;
    let mut asynchronous = binding.clone();
    asynchronous["execution_mode"] = json!("async");
    assert!(binding_schema.is_valid(&asynchronous));
    asynchronous["inline_wait_ms"] = json!(0);
    assert!(!binding_schema.is_valid(&asynchronous));
    for name in RESERVED_CONTROL_TOOL_NAMES
        .into_iter()
        .chain([".", "..", "Bad!", ""])
    {
        let mut invalid = binding.clone();
        invalid["public_name"] = json!(name);
        assert!(
            !binding_schema.is_valid(&invalid),
            "reserved or malformed name {name:?}"
        );
    }
    for (key, value) in [
        ("inline_wait_ms", Value::Null),
        ("inline_wait_ms", json!(25_001)),
        ("description_override", Value::Null),
        ("description_override", json!(" \t ")),
        ("description_override", json!("\u{FEFF}")),
        ("tool_version", json!(0)),
        ("tool_version", json!(i64::MAX as u64 + 1)),
        ("definition_digest", json!("F".repeat(64))),
        ("node_ids", json!([])),
    ] {
        let mut invalid = binding.clone();
        invalid[key] = value;
        assert!(!binding_schema.is_valid(&invalid), "{key}");
    }
    Ok(())
}

#[test]
fn review_metadata_uses_one_based_positions_and_bounded_fingerprints() -> TestResult {
    let doc: Value = serde_json::from_slice(&efferian_hub::openapi_bytes()?)?;
    let schemas = &doc["components"]["schemas"];
    let position = &schemas["BindingReview"]["properties"]["position"];
    assert_eq!(position["minimum"], 1);
    assert_eq!(position["maximum"], efferian_protocol::MAX_PROFILE_BINDINGS);
    let fields = &schemas["RevisionReview"]["properties"];
    assert_eq!(fields["runtime_ms"]["minimum"], 1);
    assert_eq!(
        fields["runtime_ms"]["maximum"],
        efferian_protocol::MAX_RUNTIME_MS
    );
    assert_eq!(
        fields["max_output_bytes"]["maximum"],
        efferian_protocol::MAX_OUTPUT_BYTES
    );
    assert_eq!(
        fields["node_ids"]["maxItems"],
        efferian_protocol::MAX_FIXED_TARGET_NODES
    );
    let details = component(&doc, "RevisionDetails")?;
    let script = json!({
        "kind":"script","interpreter":"/bin/sh","cwd":"/work","io":"text",
        "code_sha256":"a".repeat(64),
    });
    assert!(details.is_valid(&script));
    for (field, invalid) in [("code_sha256", "invalid"), ("code", "echo script")] {
        let mut bad = script.clone();
        bad[field] = json!(invalid);
        assert!(!details.is_valid(&bad));
    }
    let mut ssh = json!({
        "kind":"ssh","host":"node.example","port":22,"user":"runner",
        "known_hosts_file":"/etc/known_hosts","identity_file":null,
    });
    assert!(details.is_valid(&ssh));
    ssh["command"] = json!("echo script");
    assert!(!details.is_valid(&ssh));
    let mut service = json!({
        "kind":"upstream_ref","upstream_id":UpstreamId::new(),"address":"https://catalog.example/",
        "tool_name":"read","account_mode":"none","output_schema_sha256":null,
        "destination_digest":"1".repeat(64),"contract_digest":"e".repeat(64),
    });
    assert!(details.is_valid(&service));
    service["output_schema_sha256"] = json!("2".repeat(64));
    assert!(details.is_valid(&service));
    for field in [
        "contract_digest",
        "destination_digest",
        "output_schema_sha256",
    ] {
        let mut bad = service.clone();
        bad[field] = json!("latest");
        assert!(!details.is_valid(&bad));
    }
    Ok(())
}

#[test]
fn upstream_candidates_require_the_exact_mode_target_and_pins() -> TestResult {
    let doc: Value = serde_json::from_slice(&efferian_hub::openapi_bytes()?)?;
    let register = component(&doc, "UpstreamPutRequest")?;
    assert_eq!(
        doc["components"]["schemas"]["UpstreamPutRequest"]["properties"]["headers"]["maxProperties"],
        efferian_protocol::MAX_UPSTREAM_HEADERS,
    );
    let discover = component(&doc, "UpstreamDiscoverRequest")?;
    let put_account = component(&doc, "AccountPutRequest")?;
    let candidate_schema = component(&doc, "ToolCandidate")?;
    let stage = component(&doc, "ToolPutRequest")?;
    let id = UpstreamId::new();
    let pin = json!({"account_id":AccountId::new(), "kind":"http_auth", "secret_version":1});
    let mut registration = json!({
        "url":"https://service.example/mcp", "registration_mode":"streamable_http",
        "expected":{"kind":"absent"}, "context_approved":false,
    });
    assert!(register.is_valid(&registration));
    registration["registration_mode"] = json!("stdio");
    assert!(!register.is_valid(&registration));
    registration
        .as_object_mut()
        .ok_or("registration")?
        .remove("registration_mode");
    assert!(!register.is_valid(&registration));
    let mut refresh = json!({"upstream_id":id, "config_version":1, "account":pin});
    assert!(discover.is_valid(&refresh));
    refresh["account"]["kind"] = json!("ssh_key");
    assert!(!discover.is_valid(&refresh));
    let mut account = json!({
        "expected":{"kind":"absent"},
        "secret":{"kind":"secret_kv","entries":{"key":"value"}},
    });
    assert!(!put_account.is_valid(&account));
    account["target"] = json!({"kind":"managed"});
    assert!(put_account.is_valid(&account));
    account["target"] = json!({"kind":"upstream","upstream_id":id});
    assert!(!put_account.is_valid(&account));
    account["secret"] = json!({"kind":"http_auth","auth":{"kind":"bearer","token":"token"}});
    assert!(put_account.is_valid(&account));

    let mut candidate = json!({
        "kind":"upstream", "contract_digest":"e".repeat(64),
        "definition":{"spec":{"kind":"upstream_ref","upstream_id":id,
            "upstream_tool_name":"read","account_mode":"none","runtime_ms":300_000}}
    });
    assert!(candidate_schema.is_valid(&candidate));
    for (field, value) in [
        ("kind", json!("managed")),
        ("example", json!({})),
        ("account", pin.clone()),
        ("contract_digest", json!("latest")),
        ("pinned_node_ids", json!([efferian_protocol::NodeId::new()])),
    ] {
        let mut bad = candidate.clone();
        bad[field] = value;
        assert!(!candidate_schema.is_valid(&bad), "{field}");
    }
    for (key, value) in [
        ("shared_account_id", pin["account_id"].clone()),
        ("upstream_tool_name", json!(".")),
        ("upstream_tool_name", json!("..")),
        ("runtime_ms", json!(300_001)),
        ("kind", json!("http")),
        ("account_mode", json!("shared_account")),
    ] {
        let mut bad = candidate.clone();
        bad["definition"]["spec"][key] = value;
        assert!(!candidate_schema.is_valid(&bad), "{key}");
    }
    let mut bad = candidate.clone();
    bad["definition"]["input_schema"] = json!({"type":"object"});
    assert!(!candidate_schema.is_valid(&bad));
    candidate["definition"]["spec"]["account_mode"] = json!("caller_bound");
    assert!(candidate_schema.is_valid(&candidate));
    candidate["definition"]["spec"]["account_mode"] = json!("shared_account");
    candidate["definition"]["spec"]["shared_account_id"] = pin["account_id"].clone();
    assert!(!candidate_schema.is_valid(&candidate));
    candidate["account"] = pin.clone();
    assert!(candidate_schema.is_valid(&candidate));
    let mut body = json!({
        "candidate":candidate,"expected":{"kind":"absent"},
        "pins":{"kind":"upstream","upstream_id":id,"contract_digest":"e".repeat(64),"account":pin}
    });
    assert!(!stage.is_valid(&body));
    body["proposed_version"] = json!(1);
    assert!(stage.is_valid(&body));
    let mut mixed = body.clone();
    mixed["pins"] = json!({"kind":"managed","node_ids":[efferian_protocol::NodeId::new()]});
    assert!(!stage.is_valid(&mixed));
    for missing in ["candidate", "pins"] {
        let mut bad = body.clone();
        bad[missing]
            .as_object_mut()
            .ok_or("expected object")?
            .remove("kind");
        assert!(!stage.is_valid(&bad));
    }
    for version in [0, i64::MAX as u64 + 1] {
        body["proposed_version"] = json!(version);
        assert!(!stage.is_valid(&body));
    }
    Ok(())
}
