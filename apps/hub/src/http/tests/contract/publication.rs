use super::*;

const TOOL: &str = "/v1/tools/stock";
const PROFILE: &str = "/v1/profiles/reports";
const PLAN: &str = "/v1/profiles/reports/plan";
const PUBLISH: &str = "/v1/profiles/reports/publish";
const DISABLE: &str = "/v1/profiles/reports/disable";
const UPSTREAM: &str = "/v1/upstreams/ci";

#[tokio::test]
async fn catalog_requests_obey_bounded_json_admission() {
    let fixture = Fixture::new();
    let hub = router(fixture.state.clone(), 8101).unwrap();
    for (method, path) in publication_routes() {
        let (polls, body) = counted_body();
        let mut req = fixture.request(method.clone(), path, Some(&fixture.api), body);
        req.headers_mut()
            .insert(CONTENT_TYPE, value("application/json"));
        req.headers_mut()
            .insert(CONTENT_LENGTH, value(&(API_LIMIT + 1).to_string()));
        problem(
            send(hub.clone(), req).await,
            StatusCode::PAYLOAD_TOO_LARGE,
            code::BODY_TOO_LARGE,
        )
        .await;
        assert_eq!(polls.load(Ordering::Relaxed), 0, "{path}");
        let mut streamed = fixture.request(
            method.clone(),
            path,
            Some(&fixture.api),
            json_body(API_LIMIT + 1, true),
        );
        streamed
            .headers_mut()
            .insert(TRANSFER_ENCODING, value("chunked"));
        streamed
            .headers_mut()
            .insert(CONTENT_TYPE, value("application/json"));
        if method == Method::GET {
            problem(
                send(hub.clone(), streamed).await,
                StatusCode::BAD_REQUEST,
                code::INVALID_INPUT,
            )
            .await;
        } else {
            problem(
                send(hub.clone(), streamed).await,
                StatusCode::PAYLOAD_TOO_LARGE,
                code::BODY_TOO_LARGE,
            )
            .await;
        }
    }
    fixture.finish().await;
}

fn check_schema(doc: &Value, schema: &str, body: &Value) {
    let validator = jsonschema::validator_for(&json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": format!("#/components/schemas/{schema}"),
        "components": doc["components"],
    }))
    .unwrap();
    assert!(validator.is_valid(body), "invalid {schema}: {body}");
}

async fn accepted(
    fixture: &Fixture,
    hub: &Router,
    method: Method,
    path: &str,
    body: &Value,
    status: StatusCode,
) -> Value {
    let response = send(hub.clone(), json_request(fixture, method, path, body)).await;
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    let body = json_response(response, status).await;
    assert!(!body.to_string().contains("hidden-input"));
    body
}

async fn check_head(fixture: &Fixture, hub: &Router, path: &str) {
    let req = fixture.request(Method::HEAD, path, Some(&fixture.api), Body::empty());
    let response = send(hub.clone(), req).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    assert_eq!(response.headers()[CONTENT_TYPE], "application/json");
    assert!(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );
}

#[tokio::test]
async fn serialized_review_and_edition_responses_conform_to_the_contract() {
    let fixture = Fixture::new();
    let hub = router(fixture.state.clone(), 8101).unwrap();
    let doc = get_admin(&fixture, &hub, "/v1/openapi.json").await;
    let node = get_admin(&fixture, &hub, "/v1/nodes").await["items"][0]["node_id"].clone();
    let candidate = json!({
        "kind":"managed",
        "definition": {
            "description":"Inspect stock", "input_schema":{"type":"object"},
            "spec":{"kind":"script","io":"text","interpreter":"/bin/sh",
                "code":"echo hidden-input","args":[],"env":{}, "cwd":"/work",
                "target_selector":{"kind":"fixed","node_ids":[node]},
                "runtime_ms":100,"max_output_bytes":1024},
        },
        "example":{"item":"hidden-input"},
    });
    let planned = accepted(
        &fixture,
        &hub,
        Method::POST,
        "/v1/tools/stock/plan",
        &json!({"candidate":candidate}),
        StatusCode::OK,
    )
    .await;
    check_schema(&doc, "ToolPlan", &planned);
    let put = json!({
        "candidate":candidate, "pins":planned["pins"], "expected":planned["expected"],
        "proposed_version":planned["proposed_version"],
    });
    for (object, key) in [
        ("", "proposed_version"),
        ("/candidate", "kind"),
        ("/pins", "kind"),
    ] {
        let mut bad = put.clone();
        bad.pointer_mut(object)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove(key);
        let req = json_request(&fixture, Method::PUT, TOOL, &bad);
        problem(
            send(hub.clone(), req).await,
            StatusCode::BAD_REQUEST,
            code::INVALID_INPUT,
        )
        .await;
    }
    let staged = accepted(&fixture, &hub, Method::PUT, TOOL, &put, StatusCode::CREATED).await;
    check_schema(&doc, "ToolPutResponse", &staged);
    let mut composition = json!({
        "discovery_mode":"full", "ordered_bindings":[{
            "tool_id":staged["tool_id"],"tool_version":staged["tool_version"],
            "definition_digest":staged["definition_digest"],"execution_mode":"auto","public_name":"read"
        }],
        "dependencies":{"static_accounts":[], "selected_upstreams":[]},
    });
    let mut invalid = composition.clone();
    invalid["draft"] = Value::Null;
    let req = json_request(&fixture, Method::POST, PLAN, &invalid);
    problem(
        send(hub.clone(), req).await,
        StatusCode::BAD_REQUEST,
        code::INVALID_INPUT,
    )
    .await;
    // The wire request fits exactly. Adding the expected base, defaults and
    // identity fields must fail before returning an unpublishable plan.
    let mut expanded = composition.clone();
    expanded["ordered_bindings"][0]["description_override"] = json!("");
    let remaining = API_LIMIT - expanded.to_string().len();
    expanded["ordered_bindings"][0]["description_override"] = json!("d".repeat(remaining));
    let req = json_request(&fixture, Method::POST, PLAN, &expanded);
    problem(
        send(hub.clone(), req).await,
        StatusCode::PAYLOAD_TOO_LARGE,
        code::BODY_TOO_LARGE,
    )
    .await;
    let mut editions = Vec::new();
    for (name, outcome) in [("read", "created"), ("inspect", "updated")] {
        composition["ordered_bindings"][0]["public_name"] = json!(name);
        let review = accepted(
            &fixture,
            &hub,
            Method::POST,
            PLAN,
            &composition,
            StatusCode::OK,
        )
        .await;
        check_schema(&doc, "ProfilePlan", &review);
        assert_eq!(review["outcome"], outcome);
        let publication = &review["publication"];
        assert_eq!(publication["ordered_bindings"][0]["inline_wait_ms"], 15_000);
        for (field, wrong, code) in [
            ("hub_id", json!(HubId::new()), code::HUB_IDENTITY_MISMATCH),
            ("history_id", json!(HistoryId::new()), code::HISTORY_CHANGED),
        ] {
            let mut foreign = publication.clone();
            foreign[field] = wrong;
            let req = json_request(&fixture, Method::POST, PUBLISH, &foreign);
            problem(send(hub.clone(), req).await, StatusCode::CONFLICT, code).await;
        }
        let result = accepted(
            &fixture,
            &hub,
            Method::POST,
            PUBLISH,
            publication,
            StatusCode::CREATED,
        )
        .await;
        check_schema(&doc, "PublishResponse", &result);
        assert_eq!(result["outcome"], outcome);
        let mut equivalent = publication.clone();
        equivalent["ordered_bindings"][0]
            .as_object_mut()
            .unwrap()
            .remove("inline_wait_ms");
        let replay = accepted(
            &fixture,
            &hub,
            Method::POST,
            PUBLISH,
            &equivalent,
            StatusCode::OK,
        )
        .await;
        assert_eq!(replay["edition_id"], result["edition_id"]);
        assert_eq!(replay["outcome"], "unchanged");
        editions.push(result["edition_id"].as_str().unwrap().to_owned());
    }
    let active = get_admin(&fixture, &hub, PROFILE).await;
    check_head(&fixture, &hub, PROFILE).await;
    check_schema(&doc, "ProfileState", &active);
    assert_eq!(active["edition"]["edition_id"], editions[1]);
    let path = format!(
        "{PROFILE}?edition_id={}",
        efferian_protocol::EditionId::new()
    );
    let req = fixture.request(Method::GET, &path, Some(&fixture.api), Body::empty());
    problem(
        send(hub.clone(), req).await,
        StatusCode::NOT_FOUND,
        code::NOT_FOUND,
    )
    .await;
    let disable = json!({
        "profile_id":active["profile_id"], "edition_id":active["active_edition_id"],
        "access_revision":active["access_revision"],
    });
    let disabled = accepted(
        &fixture,
        &hub,
        Method::POST,
        DISABLE,
        &disable,
        StatusCode::OK,
    )
    .await;
    check_schema(&doc, "DisableProfileResponse", &disabled);
    let req = json_request(&fixture, Method::POST, DISABLE, &disable);
    problem(
        send(hub.clone(), req).await,
        StatusCode::CONFLICT,
        code::REVISION_CONFLICT,
    )
    .await;
    let inactive = get_admin(&fixture, &hub, PROFILE).await;
    check_schema(&doc, "ProfileState", &inactive);
    assert_eq!(inactive["active_edition_id"], Value::Null);
    assert_eq!(inactive["edition"], Value::Null);
    let archive = get_admin(
        &fixture,
        &hub,
        &format!("{PROFILE}?edition_id={}", editions[0]),
    )
    .await;
    check_schema(&doc, "ProfileState", &archive);
    assert_eq!(
        archive["edition"]["ordered_bindings"][0]["public_name"],
        "read"
    );
    assert_eq!(archive["edition"]["edition_id"], editions[0]);
    assert!(archive["edition"]["archive_expires_at_ms"].is_number());
    fixture.finish().await;
}

#[tokio::test]
async fn upstream_registration_requires_explicit_scope_and_never_echoes_credentials() {
    let fixture = Fixture::new();
    let hub = router(fixture.state.clone(), 8101).unwrap();
    let doc = get_admin(&fixture, &hub, "/v1/openapi.json").await;
    let registration = json!({
        "expected":{"kind":"absent"}, "url":"https://catalog.example/mcp?team=hidden-input",
        "registration_mode":"streamable_http", "context_approved":false,
        "headers":{"X-Team":"hidden-input"},
    });
    let result = accepted(
        &fixture,
        &hub,
        Method::PUT,
        UPSTREAM,
        &registration,
        StatusCode::CREATED,
    )
    .await;
    check_schema(&doc, "UpstreamPutResponse", &result);
    let catalog = get_admin(&fixture, &hub, UPSTREAM).await;
    check_head(&fixture, &hub, UPSTREAM).await;
    check_schema(&doc, "UpstreamDetail", &catalog);
    assert_eq!(catalog["upstream"], result["upstream"]);
    assert_eq!(catalog["tools"], json!([]));
    let path = "/v1/accounts/reader?visibility=shared";
    let mut account = json!({"expected":{"kind":"absent"},
        "secret":{"kind":"http_auth","auth":{"kind":"bearer","token":"hidden-input"}}});
    let req = json_request(&fixture, Method::PUT, path, &account);
    let error = problem(
        send(hub.clone(), req).await,
        StatusCode::BAD_REQUEST,
        code::INVALID_INPUT,
    )
    .await;
    assert!(
        !serde_json::to_string(&error)
            .unwrap()
            .contains("hidden-input")
    );
    account["target"] = json!({"kind":"upstream","upstream_id":result["upstream"]["upstream_id"]});
    let created = accepted(
        &fixture,
        &hub,
        Method::PUT,
        path,
        &account,
        StatusCode::CREATED,
    )
    .await;
    check_schema(&doc, "AccountPutResponse", &created);
    assert_eq!(created["account"]["target"], account["target"]);
    for (kind, status, code) in [
        ("secret_kv", StatusCode::BAD_REQUEST, code::INVALID_INPUT),
        ("http_auth", StatusCode::CONFLICT, code::REVISION_CONFLICT),
    ] {
        let body = json!({
            "upstream_id":result["upstream"]["upstream_id"],
            "config_version":result["upstream"]["config_version"],
            "account":{
                "account_id":created["account"]["account_id"], "kind":kind,
                "secret_version":2,
            },
        });
        let req = json_request(&fixture, Method::POST, "/v1/upstreams/ci/discover", &body);
        problem(send(hub.clone(), req).await, status, code).await;
    }
    fixture.finish().await;
}
