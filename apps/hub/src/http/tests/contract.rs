use efferian_protocol::{HistoryId, PageCursor, ProfileId};
use http::header::{CONNECTION, SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_VERSION, UPGRADE};
use serde_json::{Value, json};

use super::*;

fn publication_routes() -> [(Method, &'static str); 7] {
    [
        (Method::GET, "/v1/profiles/demo"),
        (Method::POST, "/v1/profiles/demo/plan"),
        (Method::POST, "/v1/profiles/demo/publish"),
        (Method::POST, "/v1/profiles/demo/disable"),
        (Method::GET, "/v1/upstreams/ci"),
        (Method::PUT, "/v1/upstreams/ci"),
        (Method::POST, "/v1/upstreams/ci/discover"),
    ]
}

async fn json_response(response: Response, expected: StatusCode) -> Value {
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(status, expected, "{body}");
    body
}

async fn get_admin(fixture: &Fixture, router: &Router, path: &str) -> Value {
    let req = fixture.request(Method::GET, path, Some(&fixture.api), Body::empty());
    json_response(send(router.clone(), req).await, StatusCode::OK).await
}

fn json_request(fixture: &Fixture, method: Method, path: &str, body: &Value) -> Request {
    let mut req = fixture.request(
        method,
        path,
        Some(&fixture.api),
        Body::from(body.to_string()),
    );
    req.headers_mut()
        .insert(CONTENT_TYPE, value("application/json"));
    req
}

async fn incompatible(response: Response) {
    assert_eq!(response.headers()[CONNECTION], "Upgrade");
    assert_eq!(response.headers()[UPGRADE], "efferian-v2");
    assert!(!response.headers().contains_key(SEC_WEBSOCKET_VERSION));
    let error = problem(
        response,
        StatusCode::UPGRADE_REQUIRED,
        code::INCOMPATIBLE_CONTRACT,
    )
    .await;
    assert!(!error.retryable);
    assert_eq!(error.extensions["expected_contract_version"], 2);
}

#[tokio::test]
async fn contract_header_enforcement() {
    let fixture = Fixture::new();
    let hub = router(fixture.state.clone(), 8101).unwrap();
    for path in ["/v1/health", "/v1/info", "/v1/openapi.json"] {
        let req = Request::builder()
            .uri(path)
            .header(HOST, "localhost:8101")
            .body(Body::empty())
            .unwrap();
        let body = json_response(send(hub.clone(), req).await, StatusCode::OK).await;
        if path == "/v1/info" {
            assert_eq!(
                body,
                json!({
                    "hub_id": fixture.state.storage.hub_id(),
                    "history_id": fixture.state.storage.history_id(),
                    "contract_version": 2,
                    "version": env!("CARGO_PKG_VERSION"),
                })
            );
        }
        let mut req = fixture.request(Method::GET, path, None, Body::empty());
        req.headers_mut().insert(CONTRACT, value("1"));
        incompatible(send(hub.clone(), req).await).await;
    }
    for (method, path) in [
        (Method::GET, "/v1/me"),
        (Method::POST, "/v1/tokens"),
        (Method::PUT, "/v1/principals/new"),
        (Method::GET, "/v1/bridge/connect"),
        (Method::POST, "/v1/health"),
        (Method::GET, "/v1/info/"),
    ] {
        for version in [None, Some("0"), Some("1"), Some("4294967295")] {
            let (polls, body) = counted_body();
            let mut req = fixture.request(method.clone(), path, None, body);
            req.headers_mut().remove(CONTRACT);
            req.headers_mut().remove(HUB);
            req.headers_mut().remove(HISTORY);
            if let Some(version) = version {
                req.headers_mut().insert(CONTRACT, value(version));
            }
            incompatible(send(hub.clone(), req).await).await;
            assert_eq!(polls.load(Ordering::Relaxed), 0);
        }
    }
    for invalid in ["", "abc", "+2", "02", "-1", "4294967296", "2,2", " 2", "2 "] {
        let mut req = fixture.request(Method::GET, "/v1/me", None, Body::empty());
        req.headers_mut().insert(CONTRACT, value(invalid));
        problem(
            send(hub.clone(), req).await,
            StatusCode::BAD_REQUEST,
            code::INVALID_INPUT,
        )
        .await;
    }
    for name in [CONTRACT, HUB, HISTORY] {
        let mut req = fixture.request(Method::GET, "/v1/info", None, Body::empty());
        let duplicate = req.headers()[&name].clone();
        req.headers_mut().append(name, duplicate);
        problem(
            send(hub.clone(), req).await,
            StatusCode::BAD_REQUEST,
            code::INVALID_INPUT,
        )
        .await;
    }
    // Host and Origin checks take precedence over even a missing contract.
    for (name, invalid) in [(HOST, "other.example"), (ORIGIN, "null")] {
        let mut req = fixture.request(Method::POST, "/v1/tokens", None, Body::empty());
        req.headers_mut().remove(CONTRACT);
        req.headers_mut().insert(name, value(invalid));
        problem(
            send(hub.clone(), req).await,
            StatusCode::FORBIDDEN,
            code::FORBIDDEN,
        )
        .await;
    }
    // Host, Origin, and contract checks run before method routing, so
    // disallowed methods on registered paths must not leak an `Allow` header
    // on pre-routing 403/426 rejections, while valid-header requests still
    // receive 405 with `Allow`.
    let mut bad_host_disallowed =
        fixture.request(Method::POST, "/v1/admin/status", None, Body::empty());
    bad_host_disallowed.headers_mut().remove(CONTRACT);
    bad_host_disallowed
        .headers_mut()
        .insert(HOST, value("evil.example:9999"));
    let res = send(hub.clone(), bad_host_disallowed).await;
    assert!(
        !res.headers().contains_key(http::header::ALLOW),
        "pre-routing 403 must not include Allow header"
    );
    problem(res, StatusCode::FORBIDDEN, code::FORBIDDEN).await;

    let mut missing_contract_disallowed =
        fixture.request(Method::DELETE, "/v1/tools/foo", None, Body::empty());
    missing_contract_disallowed.headers_mut().remove(CONTRACT);
    let res = send(hub.clone(), missing_contract_disallowed).await;
    assert!(
        !res.headers().contains_key(http::header::ALLOW),
        "pre-routing 426 must not include Allow header"
    );
    problem(
        res,
        StatusCode::UPGRADE_REQUIRED,
        code::INCOMPATIBLE_CONTRACT,
    )
    .await;

    let valid_disallowed = fixture.request(Method::POST, "/v1/admin/status", None, Body::empty());
    let res = send(hub.clone(), valid_disallowed).await;
    assert!(
        res.headers().contains_key(http::header::ALLOW),
        "valid-header 405 must still include Allow header"
    );
    problem(
        res,
        StatusCode::METHOD_NOT_ALLOWED,
        code::METHOD_NOT_ALLOWED,
    )
    .await;

    let mut head = fixture.request(Method::HEAD, "/v1/health", None, Body::empty());
    head.headers_mut().remove(CONTRACT);
    let res = send(hub.clone(), head).await;
    assert_eq!(res.status(), StatusCode::UPGRADE_REQUIRED);
    assert_eq!(res.headers()[CONNECTION], "Upgrade");
    assert_eq!(res.headers()[UPGRADE], "efferian-v2");
    let mut req = fixture.request(Method::GET, "/v1/me", Some(&fixture.api), Body::empty());
    req.headers_mut().remove(HUB);
    req.headers_mut().remove(HISTORY);
    assert_eq!(send(hub, req).await.status(), StatusCode::OK);
    fixture.finish().await;
}

#[tokio::test]
async fn websocket_upgrade_error_is_distinct_from_the_contract_error() {
    let fixture = Fixture::new();
    let hub = router(fixture.state.clone(), 8101).unwrap();
    // Router calls have no transport upgrade state, even with valid WS headers.
    let mut req = fixture.request(
        Method::GET,
        "/v1/bridge/connect",
        Some(&fixture.node),
        Body::empty(),
    );
    req.headers_mut().insert(CONNECTION, value("upgrade"));
    req.headers_mut().insert(UPGRADE, value("websocket"));
    req.headers_mut().insert(SEC_WEBSOCKET_VERSION, value("13"));
    req.headers_mut()
        .insert(SEC_WEBSOCKET_KEY, value("AAAAAAAAAAAAAAAAAAAAAA=="));
    let res = send(hub, req).await;
    assert_eq!(res.headers()[CONNECTION], "Upgrade");
    assert_eq!(res.headers()[UPGRADE], "websocket");
    assert_eq!(res.headers()[SEC_WEBSOCKET_VERSION], "13");
    problem(res, StatusCode::UPGRADE_REQUIRED, code::INVALID_INPUT).await;
    fixture.finish().await;
}

#[tokio::test]
async fn history_header_enforcement_on_mutations() {
    let fixture = Fixture::new();
    let hub = router(fixture.state.clone(), 8101).unwrap();
    for (method, path, body, list) in [
        (
            Method::PUT,
            "/v1/principals/p1",
            json!({"kind":"member"}),
            "/v1/principals",
        ),
        (
            Method::POST,
            "/v1/tokens",
            json!({"principal_id":fixture.admin_id,"label":"second"}),
            "/v1/tokens",
        ),
    ] {
        let before = get_admin(&fixture, &hub, list).await;
        for (name, pin, status, code) in [
            (HUB, None, StatusCode::BAD_REQUEST, code::INVALID_INPUT),
            (HISTORY, None, StatusCode::BAD_REQUEST, code::INVALID_INPUT),
            (
                HUB,
                Some("bad".to_owned()),
                StatusCode::BAD_REQUEST,
                code::INVALID_INPUT,
            ),
            (
                HISTORY,
                Some("bad".to_owned()),
                StatusCode::BAD_REQUEST,
                code::INVALID_INPUT,
            ),
            (
                HUB,
                Some(HubId::new().to_string()),
                StatusCode::CONFLICT,
                code::HUB_IDENTITY_MISMATCH,
            ),
            (
                HISTORY,
                Some(HistoryId::new().to_string()),
                StatusCode::CONFLICT,
                code::HISTORY_CHANGED,
            ),
        ] {
            let mut req = json_request(&fixture, method.clone(), path, &body);
            req.headers_mut().remove(&name);
            if let Some(pin) = pin {
                req.headers_mut().insert(name, value(&pin));
            }
            assert!(
                !problem(send(hub.clone(), req).await, status, code)
                    .await
                    .retryable
            );
        }
        assert_eq!(before, get_admin(&fixture, &hub, list).await);
        let req = json_request(&fixture, method, path, &body);
        json_response(send(hub.clone(), req).await, StatusCode::CREATED).await;
        assert_eq!(
            get_admin(&fixture, &hub, list).await["items"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }
    for (method, path) in [
        (Method::GET, "/v1/bridge/connect"),
        (Method::POST, "/v1/enrollment/exchange"),
        (Method::DELETE, "/v1/nodes/id"),
        (Method::PATCH, "/v1/nodes/id"),
    ] {
        for name in [HUB, HISTORY] {
            let mut req = fixture.request(method.clone(), path, None, Body::empty());
            req.headers_mut().remove(name);
            problem(
                send(hub.clone(), req).await,
                StatusCode::BAD_REQUEST,
                code::INVALID_INPUT,
            )
            .await;
        }
    }
    for path in ["/v1/info", "/v1/events", "/v1/events/stream"] {
        let mut req = fixture.request(Method::GET, path, None, Body::empty());
        req.headers_mut()
            .insert(HISTORY, value(&HistoryId::new().to_string()));
        problem(
            send(hub.clone(), req).await,
            StatusCode::CONFLICT,
            code::HISTORY_CHANGED,
        )
        .await;
    }
    let mut req = fixture.request(Method::POST, "/v1/tokens", None, Body::empty());
    req.headers_mut()
        .insert(HUB, value(&HubId::new().to_string()));
    req.headers_mut().insert(HISTORY, value("invalid"));
    problem(
        send(hub, req).await,
        StatusCode::CONFLICT,
        code::HUB_IDENTITY_MISMATCH,
    )
    .await;
    fixture.finish().await;
}

#[tokio::test]
async fn unfinished_routes_and_mcp_closed() {
    let fixture = Fixture::new();
    let hub = router(fixture.state.clone(), 8101).unwrap();
    let scoped = format!(
        "/mcp/{}/{}/{}",
        fixture.state.storage.hub_id(),
        fixture.state.storage.history_id(),
        ProfileId::new()
    );
    for (method, path) in [
        (Method::POST, "/mcp/ci"),
        (Method::GET, "/mcp/ci"),
        (Method::POST, "/mcp/ci/v/1"),
        (Method::POST, scoped.as_str()),
        (Method::GET, "/v1/profiles"),
        (Method::POST, "/v1/profiles/ci/enable"),
        (Method::POST, "/v1/profiles/ci/versions/1/disable"),
        (Method::GET, "/v1/profiles/ci/versions"),
        (Method::POST, "/v1/profiles/ci/draft"),
        (Method::POST, "/v1/profiles/ci/invoke"),
        (Method::GET, "/v1/tools"),
        (Method::GET, "/v1/upstreams"),
        (Method::GET, "/v1/accounts"),
        (Method::GET, "/v1/account-bindings"),
        (Method::GET, "/v1/grants"),
        (Method::GET, "/v1/executions"),
        (
            Method::GET,
            "/v1/executions/by-request/history/caller/request",
        ),
        (Method::POST, "/v1/executions/id/cancel"),
        (Method::POST, "/v1/tools/stock/enable"),
        (Method::POST, "/v1/tools/stock/invoke"),
        (Method::PUT, "/v1/account-bindings/me/service"),
    ] {
        let (polls, body) = counted_body();
        let req = fixture.request(method, path, None, body);
        problem(
            send(hub.clone(), req).await,
            StatusCode::NOT_FOUND,
            code::NOT_FOUND,
        )
        .await;
        assert_eq!(polls.load(Ordering::Relaxed), 0);
    }
    for version in [true, false] {
        let mut req = fixture.request(Method::POST, "/mcp/ci", None, Body::empty());
        req.headers_mut().remove(HUB);
        req.headers_mut().remove(HISTORY);
        if version {
            problem(
                send(hub.clone(), req).await,
                StatusCode::BAD_REQUEST,
                code::INVALID_INPUT,
            )
            .await;
        } else {
            req.headers_mut().remove(CONTRACT);
            incompatible(send(hub.clone(), req).await).await;
        }
    }

    for (method, path, allowed) in [
        (Method::PUT, "/v1/profiles/ci", &["GET", "HEAD"][..]),
        (Method::DELETE, "/v1/profiles/ci", &["GET", "HEAD"]),
        (Method::DELETE, "/v1/upstreams/ci", &["GET", "HEAD", "PUT"]),
    ] {
        for (invalid, status, code) in [
            (
                None,
                StatusCode::METHOD_NOT_ALLOWED,
                code::METHOD_NOT_ALLOWED,
            ),
            (
                Some((ORIGIN, "null")),
                StatusCode::FORBIDDEN,
                code::FORBIDDEN,
            ),
            (
                Some((CONTRACT, "1")),
                StatusCode::UPGRADE_REQUIRED,
                code::INCOMPATIBLE_CONTRACT,
            ),
        ] {
            let (polls, body) = counted_body();
            let mut req = fixture.request(method.clone(), path, Some(&fixture.api), body);
            if let Some((header, bad)) = invalid {
                req.headers_mut().insert(header, value(bad));
            }
            let response = send(hub.clone(), req).await;
            if status == StatusCode::METHOD_NOT_ALLOWED {
                let mut actual: Vec<_> = response.headers()[ALLOW]
                    .to_str()
                    .unwrap()
                    .split(',')
                    .map(str::trim)
                    .collect();
                actual.sort_unstable();
                assert_eq!(actual, allowed);
            } else {
                assert!(!response.headers().contains_key(ALLOW));
            }
            problem(response, status, code).await;
            assert_eq!(polls.load(Ordering::Relaxed), 0);
        }
    }

    let edition = efferian_protocol::EditionId::new();
    let duplicate = format!("/v1/profiles/ci?edition_id={edition}&edition_id={edition}");
    for (method, path) in [
        (Method::GET, duplicate.as_str()),
        (Method::GET, "/v1/profiles/ci?edition_id="),
        (Method::GET, "/v1/profiles/ci?edition_id=1"),
        (Method::GET, "/v1/profiles/ci?version=1"),
        (Method::GET, "/v1/profiles/ci?visibility=private"),
        (Method::POST, "/v1/profiles/ci/publish?version=1"),
        (Method::POST, "/v1/profiles/ci/disable?version=1"),
        (Method::GET, "/v1/upstreams/ci?visibility=private"),
        (Method::PUT, "/v1/upstreams/ci?visibility=private"),
        (Method::POST, "/v1/upstreams/ci/discover?account=personal"),
    ] {
        let (polls, body) = counted_body();
        let req = fixture.request(method, path, Some(&fixture.api), body);
        problem(
            send(hub.clone(), req).await,
            StatusCode::BAD_REQUEST,
            code::INVALID_INPUT,
        )
        .await;
        assert_eq!(polls.load(Ordering::Relaxed), 0, "{path}");
    }

    for raw in ["", "{}", "[]", "null", r#"{"slug":"ci","version":1}"#] {
        let mut req = fixture.request(
            Method::POST,
            "/v1/profiles/ci/publish",
            Some(&fixture.api),
            Body::from(raw),
        );
        req.headers_mut()
            .insert(CONTENT_TYPE, value("application/json"));
        problem(
            send(hub.clone(), req).await,
            StatusCode::BAD_REQUEST,
            code::INVALID_INPUT,
        )
        .await;
    }
    fixture.finish().await;
}

#[tokio::test]
async fn recovery_admits_only_inspection_and_token_management() {
    let fixture = Fixture::with_mode(HubMode::Recovery);
    let hub = router(fixture.state.clone(), 8101).unwrap();
    // In recovery there are no usable enrollment or Node credentials.
    for (method, path) in [
        (Method::POST, "/v1/enrollment/exchange"),
        (Method::GET, "/v1/bridge/connect"),
    ] {
        let mut stale = fixture.request(method.clone(), path, None, Body::empty());
        stale
            .headers_mut()
            .insert(HISTORY, value(&HistoryId::new().to_string()));
        problem(
            send(hub.clone(), stale).await,
            StatusCode::CONFLICT,
            code::HISTORY_CHANGED,
        )
        .await;
        let (polls, body) = counted_body();
        let req = fixture.request(method, path, None, body);
        let res = send(hub.clone(), req).await;
        assert!(
            !problem(res, StatusCode::SERVICE_UNAVAILABLE, code::ADMISSION_CLOSED)
                .await
                .retryable
        );
        assert_eq!(polls.load(Ordering::Relaxed), 0);
    }
    let member_id = PrincipalId::new_for_kind(PrincipalKind::Member);
    let member_token_id = TokenId::new_for_kind(PrincipalKind::Member);
    let member_issued = fixture.state.vault.issue_token(member_token_id).unwrap();
    let narrowed_token_id = TokenId::new_for_kind(PrincipalKind::Admin);
    let narrowed_issued = fixture.state.vault.issue_token(narrowed_token_id).unwrap();
    let admin_id = fixture.admin_id;
    let member_verifier = member_issued.verifier.clone();
    let narrowed_verifier = narrowed_issued.verifier.clone();
    fixture
        .state
        .storage
        .execute_work(0, move |tx| {
            let now = tx.now_ms();
            tx.conn().execute(
                "INSERT INTO principals(principal_id, name, kind, created_at_ms, updated_at_ms)
                 VALUES (?1, 'member', 'member', ?2, ?2)",
                params![member_id.to_string(), now],
            )?;
            tx.conn().execute(
                "INSERT INTO auth_tokens(token_id, principal_id, created_by, label, verifier_hmac, created_at_ms)
                 VALUES (?1, ?2, ?3, 'member-tok', ?4, ?5)",
                params![
                    member_token_id.to_string(),
                    member_id.to_string(),
                    admin_id.to_string(),
                    member_verifier.as_str(),
                    now,
                ],
            )?;
            tx.conn().execute(
                "INSERT INTO auth_tokens(token_id, principal_id, created_by, label, verifier_hmac, limits_json, created_at_ms)
                 VALUES (?1, ?2, ?2, 'narrowed-admin', ?3, '[]', ?4)",
                params![
                    narrowed_token_id.to_string(),
                    admin_id.to_string(),
                    narrowed_verifier.as_str(),
                    now,
                ],
            )?;
            Ok::<_, crate::storage::WriteTxError<Infallible>>(())
        })
        .await
        .unwrap();
    let member_bearer =
        HeaderValue::from_str(&format!("Bearer {}", member_issued.secret.expose_secret())).unwrap();
    let narrowed_bearer = HeaderValue::from_str(&format!(
        "Bearer {}",
        narrowed_issued.secret.expose_secret()
    ))
    .unwrap();

    // Keep the sole application permit occupied through the response body.
    let held = send(
        hub.clone(),
        fixture.request(Method::GET, "/v1/me", Some(&fixture.api), Body::empty()),
    )
    .await;
    assert_eq!(held.status(), StatusCode::OK);
    let req = fixture.request(Method::GET, "/v1/me", Some(&fixture.api), Body::empty());
    problem(
        send(hub.clone(), req).await,
        StatusCode::SERVICE_UNAVAILABLE,
        code::OVERLOADED,
    )
    .await;
    for (method, path) in [
        (Method::PUT, "/v1/principals/new"),
        (Method::POST, "/v1/principals/id/enable"),
        (Method::POST, "/v1/principals/id/disable"),
        (Method::DELETE, "/v1/principals/id"),
        (Method::POST, "/v1/enrollment/tokens"),
        (Method::POST, "/v1/nodes/id/reenroll-tokens"),
        (Method::POST, "/v1/nodes/id/revoke"),
        (Method::DELETE, "/v1/nodes/id"),
        (Method::GET, "/v1/accounts/reader?visibility=shared"),
        (Method::PUT, "/v1/accounts/reader?visibility=shared"),
        (Method::POST, "/v1/tools/stock/plan"),
        (Method::PUT, "/v1/tools/stock"),
        (Method::POST, "/v1/tools/stock/test"),
        (Method::GET, "/v1/executions/id?sensitive=true"),
    ]
    .into_iter()
    .chain(publication_routes())
    {
        // Members are eligible at the route level for SubjectOperator routes
        // (`/v1/principals/*`), so Recovery stops them with 503 admission_closed
        // while rejecting all Admin and NodeOperator routes with 403 ahead of 503.
        let (member_status, member_code) = if path.starts_with("/v1/principals/") {
            (StatusCode::SERVICE_UNAVAILABLE, code::ADMISSION_CLOSED)
        } else if path == "/v1/enrollment/tokens"
            || path == "/v1/nodes/id/revoke"
            || (method == Method::DELETE && path == "/v1/nodes/id")
        {
            (StatusCode::FORBIDDEN, code::FORBIDDEN)
        } else {
            (StatusCode::FORBIDDEN, code::ADMIN_HUMAN_REQUIRED)
        };
        for (bearer, status, code) in [
            (None, StatusCode::UNAUTHORIZED, code::UNAUTHENTICATED),
            (Some(&member_bearer), member_status, member_code),
            (
                Some(&narrowed_bearer),
                StatusCode::FORBIDDEN,
                code::TOKEN_NARROWED,
            ),
            (
                Some(&fixture.api),
                StatusCode::SERVICE_UNAVAILABLE,
                code::ADMISSION_CLOSED,
            ),
        ] {
            let (polls, body) = counted_body();
            let req = fixture.request(method.clone(), path, bearer, body);
            assert!(
                !problem(send(hub.clone(), req).await, status, code)
                    .await
                    .retryable
            );
            assert_eq!(polls.load(Ordering::Relaxed), 0);
        }
    }
    drop(held);
    for path in ["/v1/profiles/demo", "/v1/upstreams/ci"] {
        let (polls, body) = counted_body();
        let req = fixture.request(Method::HEAD, path, Some(&fixture.api), body);
        assert_eq!(
            send(hub.clone(), req).await.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(polls.load(Ordering::Relaxed), 0);
    }
    for path in [
        "/v1/me",
        "/v1/tokens",
        "/v1/principals",
        "/v1/nodes",
        "/v1/events",
    ] {
        get_admin(&fixture, &hub, path).await;
    }
    let status = get_admin(&fixture, &hub, "/v1/admin/status").await;
    assert_eq!(status["mode"], "recovery");
    assert_eq!(status["access_revision"], 0);
    assert_eq!(status["history_floor_seq"], 0);
    assert_eq!(status["hub_id"], json!(fixture.state.storage.hub_id()));
    assert_eq!(
        status["history_id"],
        json!(fixture.state.storage.history_id())
    );
    let req = json_request(
        &fixture,
        Method::POST,
        "/v1/tokens",
        &json!({
            "principal_id":fixture.admin_id,"label":"recovery"
        }),
    );
    let token = json_response(send(hub.clone(), req).await, StatusCode::CREATED).await;
    let path = format!("/v1/tokens/{}/revoke", token["token_id"].as_str().unwrap());
    let req = fixture.request(Method::POST, &path, Some(&fixture.api), Body::empty());
    assert_eq!(
        send(hub.clone(), req).await.status(),
        StatusCode::NO_CONTENT
    );
    let req = fixture.request(
        Method::GET,
        "/v1/events/stream",
        Some(&fixture.api),
        Body::empty(),
    );
    let stream = send(hub, req).await;
    assert_eq!(stream.status(), StatusCode::OK);
    assert_eq!(stream.headers()["x-accel-buffering"], "no");
    let mut body = stream.into_body();
    let chunk = tokio::time::timeout(Duration::from_secs(3), body.frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    let frame: Value = serde_json::from_slice(&chunk).unwrap();
    assert_eq!(frame["event"]["kind"], "auth.revoked");
    assert_eq!(frame["event"]["history_id"], status["history_id"]);
    assert!(frame["next_cursor"].as_str().unwrap().starts_with("cur2_"));
    let doc = serde_json::to_value(openapi_doc().unwrap()).unwrap();
    let validator = jsonschema::validator_for(&json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": "#/components/schemas/EventStreamFrame",
        "components": doc["components"],
    }))
    .unwrap();
    assert!(validator.is_valid(&frame), "{frame}");
    drop(body);
    fixture.finish().await;
}

#[tokio::test]
async fn pagination_real_continuations() {
    let fixture = Fixture::new();
    let hub = router(fixture.state.clone(), 8101).unwrap();
    let req = json_request(
        &fixture,
        Method::PUT,
        "/v1/principals/operator",
        &json!({"kind":"member"}),
    );
    let created = json_response(send(hub.clone(), req).await, StatusCode::CREATED).await;
    let req = json_request(
        &fixture,
        Method::POST,
        "/v1/tokens",
        &json!({
            "principal_id": created["principal"]["principal_id"], "label":"member"
        }),
    );
    let issued = json_response(send(hub.clone(), req).await, StatusCode::CREATED).await;
    let mut member = value(&format!("Bearer {}", issued["token"].as_str().unwrap()));
    member.set_sensitive(true);
    let mut exchange = json_request(
        &fixture,
        Method::POST,
        "/v1/enrollment/exchange",
        &json!({"kind":"new"}),
    );
    exchange
        .headers_mut()
        .insert(AUTHORIZATION, fixture.enrollment.clone());
    json_response(send(hub.clone(), exchange).await, StatusCode::OK).await;

    for (resource, field, other) in [
        ("principals", "principal_id", "nodes"),
        ("tokens", "token_id", "principals"),
        ("nodes", "node_id", "tokens"),
    ] {
        let path = format!("/v1/{resource}");
        let first = get_admin(&fixture, &hub, &format!("{path}?limit=1")).await;
        assert_eq!(first["items"].as_array().unwrap().len(), 1);
        let token = first["next_cursor"].as_str().unwrap();
        let cursor = PageCursor::parse(token).unwrap();
        assert_eq!(cursor.after_id, first["items"][0][field]);
        let continuation = format!("{path}?limit=2&cursor={token}");
        let second = get_admin(&fixture, &hub, &continuation).await;
        assert_eq!(second["items"].as_array().unwrap().len(), 1);
        assert_ne!(first["items"][0][field], second["items"][0][field]);
        assert_eq!(second.get("next_cursor"), Some(&Value::Null));

        if resource == "principals" {
            let req = fixture.request(Method::GET, &continuation, Some(&member), Body::empty());
            problem(
                send(hub.clone(), req).await,
                StatusCode::GONE,
                code::RESYNC_REQUIRED,
            )
            .await;
        }
        let mut stale = vec![format!("/v1/{other}?cursor={token}")];
        for changed in [
            PageCursor {
                history_id: HistoryId::new(),
                ..cursor.clone()
            },
            PageCursor {
                hub_id: HubId::new(),
                ..cursor.clone()
            },
            PageCursor {
                subject: PrincipalId::new_user(),
                ..cursor.clone()
            },
        ] {
            stale.push(format!("{path}?cursor={}", changed.encode().unwrap()));
        }
        if resource == "tokens" {
            stale.push(format!("{continuation}&principal_id={}", fixture.admin_id));
        }
        for uri in stale {
            let req = fixture.request(Method::GET, &uri, Some(&fixture.api), Body::empty());
            problem(
                send(hub.clone(), req).await,
                StatusCode::GONE,
                code::RESYNC_REQUIRED,
            )
            .await;
        }
        let wrong_type = PageCursor {
            after_id: GrantId::new().to_string(),
            ..cursor.clone()
        };
        for bad in [cursor.after_id, wrong_type.encode().unwrap()] {
            let req = fixture.request(
                Method::GET,
                &format!("{path}?cursor={bad}"),
                Some(&fixture.api),
                Body::empty(),
            );
            problem(
                send(hub.clone(), req).await,
                StatusCode::BAD_REQUEST,
                code::INVALID_INPUT,
            )
            .await;
        }
    }
    fixture.finish().await;
}

#[tokio::test]
async fn catalog_routes_check_authority_and_both_pins_before_the_body() {
    let fixture = Fixture::new();
    let hub = router(fixture.state.clone(), 8101).unwrap();
    let mut bearers = Vec::new();
    for (name, spec, expected_code) in [
        (
            "member",
            json!({"kind":"member"}),
            code::ADMIN_HUMAN_REQUIRED,
        ),
        ("agent", json!({"kind":"agent"}), code::ADMIN_HUMAN_REQUIRED),
        (
            "service",
            json!({"kind":"service","is_orchestrator":true}),
            code::ADMIN_HUMAN_REQUIRED,
        ),
        ("narrow", Value::Null, code::TOKEN_NARROWED),
    ] {
        let principal = if spec.is_null() {
            json!(fixture.admin_id)
        } else {
            let req = json_request(
                &fixture,
                Method::PUT,
                &format!("/v1/principals/{name}"),
                &spec,
            );
            let created = json_response(send(hub.clone(), req).await, StatusCode::CREATED).await;
            created["principal"]["principal_id"].clone()
        };
        let req = json_request(
            &fixture,
            Method::POST,
            "/v1/tokens",
            &json!({
                "principal_id": principal, "label":name, "withhold_sensitive":name=="narrow"
            }),
        );
        let issued = json_response(send(hub.clone(), req).await, StatusCode::CREATED).await;
        let mut bearer = value(&format!("Bearer {}", issued["token"].as_str().unwrap()));
        bearer.set_sensitive(true);
        bearers.push((bearer, expected_code));
    }

    // Both the global and per-principal application slots are occupied.
    // A denied caller must never reach either limit.
    let held = send(
        hub.clone(),
        fixture.request(Method::GET, "/v1/me", Some(&fixture.api), Body::empty()),
    )
    .await;
    assert_eq!(held.status(), StatusCode::OK);
    for (method, path) in [
        (Method::GET, "/v1/accounts/reader?visibility=shared"),
        (Method::PUT, "/v1/accounts/reader?visibility=shared"),
        (Method::POST, "/v1/tools/stock/plan"),
        (Method::PUT, "/v1/tools/stock"),
        (Method::POST, "/v1/tools/stock/test"),
        (Method::GET, "/v1/executions/id?sensitive=true"),
    ]
    .into_iter()
    .chain(publication_routes())
    {
        for (bearer, expected_code) in &bearers {
            let (polls, body) = counted_body();
            let req = fixture.request(method.clone(), path, Some(bearer), body);
            problem(
                send(hub.clone(), req).await,
                StatusCode::FORBIDDEN,
                expected_code,
            )
            .await;
            assert_eq!(polls.load(Ordering::Relaxed), 0);
        }
        for header in [HUB, HISTORY] {
            let (polls, body) = counted_body();
            let mut req = fixture.request(method.clone(), path, Some(&fixture.api), body);
            req.headers_mut().remove(header);
            problem(
                send(hub.clone(), req).await,
                StatusCode::BAD_REQUEST,
                code::INVALID_INPUT,
            )
            .await;
            assert_eq!(polls.load(Ordering::Relaxed), 0);
        }
    }
    for (method, path) in publication_routes() {
        for (header, replacement, status, code) in [
            (
                CONTRACT,
                "1".into(),
                StatusCode::UPGRADE_REQUIRED,
                code::INCOMPATIBLE_CONTRACT,
            ),
            (
                HUB,
                HubId::new().to_string(),
                StatusCode::CONFLICT,
                code::HUB_IDENTITY_MISMATCH,
            ),
            (
                HISTORY,
                HistoryId::new().to_string(),
                StatusCode::CONFLICT,
                code::HISTORY_CHANGED,
            ),
        ] {
            let (polls, body) = counted_body();
            let mut req = fixture.request(method.clone(), path, None, body);
            req.headers_mut().insert(header, value(&replacement));
            problem(send(hub.clone(), req).await, status, code).await;
            assert_eq!(polls.load(Ordering::Relaxed), 0);
        }
        let (polls, body) = counted_body();
        let req = fixture.request(method, path, None, body);
        problem(
            send(hub.clone(), req).await,
            StatusCode::UNAUTHORIZED,
            code::UNAUTHENTICATED,
        )
        .await;
        assert_eq!(polls.load(Ordering::Relaxed), 0);
    }
    for path in ["/v1/profiles/demo", "/v1/upstreams/ci"] {
        for pin in [HUB, HISTORY] {
            let (polls, body) = counted_body();
            let mut req = fixture.request(Method::HEAD, path, Some(&fixture.api), body);
            req.headers_mut().remove(pin);
            assert_eq!(
                send(hub.clone(), req).await.status(),
                StatusCode::BAD_REQUEST
            );
            assert_eq!(polls.load(Ordering::Relaxed), 0);
        }
        let (polls, body) = counted_body();
        let req = fixture.request(Method::HEAD, path, Some(&bearers[0].0), body);
        assert_eq!(send(hub.clone(), req).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(polls.load(Ordering::Relaxed), 0);
    }
    // Profile removal uses control capacity even when application work is full.
    let req = json_request(
        &fixture,
        Method::POST,
        "/v1/profiles/demo/disable",
        &json!({
            "profile_id": ProfileId::new(),
            "edition_id": efferian_protocol::EditionId::new(),
            "access_revision": 0,
        }),
    );
    problem(
        send(hub.clone(), req).await,
        StatusCode::NOT_FOUND,
        code::NOT_FOUND,
    )
    .await;
    drop(held);
    fixture.finish().await;
}

#[tokio::test]
async fn managed_requests_require_explicit_scope_and_report_only_safe_locations() {
    let fixture = Fixture::new();
    let hub = router(fixture.state.clone(), 8101).unwrap();
    for path in [
        "/v1/accounts/reader",
        "/v1/accounts/reader?visibility=private",
        "/v1/accounts/reader?visibility=shared&visibility=shared",
        "/v1/accounts/reader?visibility=shared&secret=true",
    ] {
        for method in [Method::GET, Method::PUT] {
            let (polls, body) = counted_body();
            let req = fixture.request(method, path, Some(&fixture.api), body);
            problem(
                send(hub.clone(), req).await,
                StatusCode::BAD_REQUEST,
                code::INVALID_INPUT,
            )
            .await;
            assert_eq!(polls.load(Ordering::Relaxed), 0);
        }
    }

    let path = "/v1/accounts/reader?visibility=shared";
    let req = fixture.request(Method::GET, path, Some(&fixture.api), Body::from("{}"));
    problem(
        send(hub.clone(), req).await,
        StatusCode::BAD_REQUEST,
        code::INVALID_INPUT,
    )
    .await;
    for (method, path, data, location) in [
        (
            Method::PUT,
            path,
            json!({
                "expected":{"kind":"absent"},
                "target":{"kind":"managed"},
                "secret":{"kind":"secret_kv","entries":{"opaque-marker":["opaque-marker"]}}
            }),
            "/secret",
        ),
        (
            Method::POST,
            "/v1/tools/stock/plan",
            json!({
                "candidate":{"kind":"managed","example":"opaque-marker"}
            }),
            "/candidate/example",
        ),
        (
            Method::POST,
            "/v1/tools/stock/test",
            json!({"wait_ms":null}),
            "/wait_ms",
        ),
        (
            Method::POST,
            "/v1/tools/stock/test",
            json!({"tool_version":0}),
            "/tool_version",
        ),
        (
            Method::POST,
            "/v1/tools/stock/test",
            json!({
                "hub_id": fixture.state.storage.hub_id(),
                "history_id": fixture.state.storage.history_id(),
                "caller_principal_id": fixture.admin_id,
                "request_id": efferian_protocol::RequestId::new(),
                "tool_id": efferian_protocol::ToolId::new(),
                "tool_version": (i64::MAX as u64) + 1,
                "definition_digest": "a".repeat(64),
                "node_id": efferian_protocol::NodeId::new(),
                "arguments": {}
            }),
            "/tool_version",
        ),
        (
            Method::POST,
            "/v1/tools/stock/plan",
            json!({
                "candidate": {
                    "kind": "managed",
                    "definition": {
                        "description": "d",
                        "input_schema": {"type": "object"},
                        "spec": {
                            "runtime_ms": "fast",
                            "kind": "command",
                            "program": "echo",
                            "io": "text",
                            "args": [],
                            "cwd": "/work",
                            "env": {},
                            "target_selector": {"kind": "tag", "tag": "a"},
                            "max_output_bytes": 1024
                        }
                    },
                    "example": {}
                }
            }),
            "/candidate/definition/spec/runtime_ms",
        ),
        (
            Method::POST,
            "/v1/tools/stock/plan",
            json!({
                "candidate": {
                    "kind": "managed",
                    "definition": {
                        "description": "d",
                        "input_schema": {"type": "object"},
                        "spec": {
                            "kind": "command",
                            "program": "echo",
                            "io": "text",
                            "args": [{"kind": "arg", "name": 123}],
                            "cwd": "/work",
                            "env": {},
                            "target_selector": {"kind": "tag", "tag": "a"},
                            "runtime_ms": 1000,
                            "max_output_bytes": 1024
                        }
                    },
                    "example": {}
                }
            }),
            "/candidate/definition/spec/args/0/name",
        ),
        (
            Method::POST,
            "/v1/tools/stock/plan",
            json!({
                "candidate": {
                    "kind": "managed",
                    "definition": {
                        "description": "d",
                        "input_schema": {"type": "object"},
                        "spec": {
                            "kind": "upstream_ref",
                            "upstream_id": efferian_protocol::UpstreamId::new(),
                            "upstream_tool_name": "x",
                            "account_mode": "none",
                            "runtime_ms": 1000
                        }
                    },
                    "example": {}
                }
            }),
            "/candidate/definition/spec/kind",
        ),
        (
            Method::PUT,
            "/v1/tools/stock",
            json!({
                "expected": {"kind": "existing", "tool_id": "bad", "last_version": 1},
                "pins": {"kind":"managed", "node_ids": [efferian_protocol::NodeId::new()]},
                "proposed_version": 1,
                "candidate": {
                    "kind": "managed",
                    "definition": {
                        "description": "d",
                        "input_schema": {"type": "object"},
                        "spec": {
                            "kind": "command",
                            "program": "echo",
                            "io": "text",
                            "args": [],
                            "cwd": "/work",
                            "env": {},
                            "target_selector": {"kind": "tag", "tag": "a"},
                            "runtime_ms": 1000,
                            "max_output_bytes": 1024
                        }
                    },
                    "example": {}
                }
            }),
            "/expected/tool_id",
        ),
    ] {
        let req = json_request(&fixture, method, path, &data);
        let error = problem(
            send(hub.clone(), req).await,
            StatusCode::BAD_REQUEST,
            code::INVALID_INPUT,
        )
        .await;
        assert!(
            !serde_json::to_string(&error)
                .unwrap()
                .contains("opaque-marker")
        );
        assert_eq!(error.extensions["path"], location);
    }

    // Strict RFC 9110 Content-Type validation rejects malformed tokens and params.
    for bad_ct in [
        "application/ +json",
        "application/foo bar+json",
        "application/foo/bar+json",
        "application/xml, application/problem+json",
        "application/(bad)+json",
        "application/json; bogus",
        "application/json; =val",
        "application/json; a=\"unterm",
        "application/json;",
        "application/json; a=b c",
    ] {
        let mut req = fixture.request(
            Method::POST,
            "/v1/tools/stock/plan",
            Some(&fixture.api),
            Body::from("{}"),
        );
        req.headers_mut().insert(CONTENT_TYPE, value(bad_ct));
        let _ = problem(
            send(hub.clone(), req).await,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            code::UNSUPPORTED_MEDIA_TYPE,
        )
        .await;
    }

    // Valid quoted parameter with embedded semicolon passes MIME check.
    let mut valid_ct_req = fixture.request(
        Method::POST,
        "/v1/tools/stock/plan",
        Some(&fixture.api),
        Body::from("{}"),
    );
    valid_ct_req.headers_mut().insert(
        CONTENT_TYPE,
        value("application/vnd.test+json; profile=\"a;b\""),
    );
    let _ = problem(
        send(hub.clone(), valid_ct_req).await,
        StatusCode::BAD_REQUEST,
        code::INVALID_INPUT,
    )
    .await;

    // Lossy JSON numbers fail 400 with exact path, while /secret never leaks key names.
    for (path, raw, expected_loc) in [
        (
            "/v1/tools/stock/test",
            format!(
                "{{\"hub_id\":\"{}\",\"history_id\":\"{}\",\"caller_principal_id\":\"{}\",\"request_id\":\"{}\",\"tool_id\":\"{}\",\"tool_version\":1,\"definition_digest\":\"{}\",\"node_id\":\"{}\",\"arguments\":{{\"id\":18446744073709551617}}}}",
                fixture.state.storage.hub_id(),
                fixture.state.storage.history_id(),
                fixture.admin_id,
                efferian_protocol::RequestId::new(),
                efferian_protocol::ToolId::new(),
                "a".repeat(64),
                efferian_protocol::NodeId::new(),
            ),
            "/arguments/id",
        ),
        (
            "/v1/accounts/secret-num?visibility=shared",
            r#"{"expected":{"kind":"absent"},"target":{"kind":"managed"},"secret":{"kind":"secret_kv","entries":{"SECRET_KEY_NAME":1e-500}}}"#.to_owned(),
            "/secret",
        ),
    ] {
        let mut req = fixture.request(
            if path.contains("/accounts/") {
                Method::PUT
            } else {
                Method::POST
            },
            path,
            Some(&fixture.api),
            Body::from(raw),
        );
        req.headers_mut()
            .insert(CONTENT_TYPE, value("application/json"));
        let error = problem(
            send(hub.clone(), req).await,
            StatusCode::BAD_REQUEST,
            code::INVALID_INPUT,
        )
        .await;
        assert_eq!(error.extensions["path"], expected_loc);
        assert!(
            !serde_json::to_string(&error)
                .unwrap()
                .contains("SECRET_KEY_NAME")
        );
    }

    // Unknown string tag and unknown field inside RejectTagMap report exact paths;
    // version fields > i64::MAX fail 400 invalid_input with exact paths;
    // 64-deep valid payload does not overwrite sibling error path in StrictDoc.
    let overflow = (i64::MAX as u64) + 1;
    // `arguments` object is container level 1, so 63 nested arrays reach exact depth 64.
    let deep63 = format!("{}{}", "[".repeat(63), "]".repeat(63));
    for (method, path, raw, expected_loc) in [
        (
            Method::POST,
            "/v1/tools/stock/plan",
            // All three tags come last. Each embedded JSON payload has its own depth budget.
            r#"{"candidate":{"definition":{"description":"d","input_schema":{"type":"object","x":$deep},"spec":{"body":{"value":[$deep],"kind":"literal_json"},"runtime_ms":"bad","kind":"http"}},"example":{},"kind":"managed"}}"#.replace("$deep", &deep63),
            "/candidate/definition/spec/runtime_ms",
        ),
        (
            Method::POST,
            "/v1/tools/stock/plan",
            r#"{"candidate":{"kind":"managed","definition":{"description":"d","input_schema":{"type":"object"},"spec":{"kind":"bogus"}},"example":{}}}"#.to_owned(),
            "/candidate/definition/spec/kind",
        ),
        (
            Method::POST,
            "/v1/tools/stock/plan",
            format!(
                r#"{{"candidate":{{"kind":"managed","definition":{{"description":"d","input_schema":{{"type":"object"}},"spec":{{"kind":"command","program":"echo","cwd":"/tmp","io":"text","args":[{{"kind":"bogus"}}],"env":{{}},"target_selector":{{"kind":"fixed","node_ids":["{}"]}},"runtime_ms":1000,"max_output_bytes":1024}}}},"example":{{}}}}}}"#,
                efferian_protocol::NodeId::new(),
            ),
            "/candidate/definition/spec/args/0/kind",
        ),
        (
            Method::POST,
            "/v1/tools/stock/plan",
            format!(
                r#"{{"candidate":{{"kind":"managed","definition":{{"description":"d","input_schema":{{"type":"object"}},"spec":{{"kind":"command","program":"echo","cwd":"/tmp","io":"text","args":[{{"kind":"literal","value":"a","extra":1}}],"env":{{}},"target_selector":{{"kind":"fixed","node_ids":["{}"]}},"runtime_ms":1000,"max_output_bytes":1024}}}},"example":{{}}}}}}"#,
                efferian_protocol::NodeId::new(),
            ),
            "/candidate/definition/spec/args/0/extra",
        ),
        (
            Method::POST,
            "/v1/tools/stock/plan",
            format!(
                r#"{{"candidate":{{"kind":"managed","definition":{{"description":"d","input_schema":{{"type":"object"}},"spec":{{"kind":"command","program":"echo","cwd":"/tmp","io":"text","args":[],"env":{{"FOO":{{"kind":"literal","value":"a","extra":1}}}},"target_selector":{{"kind":"fixed","node_ids":["{}"]}},"runtime_ms":1000,"max_output_bytes":1024}}}},"example":{{}}}}}}"#,
                efferian_protocol::NodeId::new(),
            ),
            "/candidate/definition/spec/env/FOO/extra",
        ),
        (
            Method::PUT,
            "/v1/accounts/acct-ovf?visibility=shared",
            format!(
                r#"{{"expected":{{"kind":"existing","account_id":"{}","secret_version":{overflow}}},"target":{{"kind":"managed"}},"secret":{{"kind":"secret_kv","entries":{{"k":"v"}}}}}}"#,
                efferian_protocol::AccountId::new(),
            ),
            "/expected/secret_version",
        ),
        (
            Method::PUT,
            "/v1/accounts/acct-out-of-order?visibility=shared",
            r#"{"expected":{"account_id":"bad","kind":"existing","secret_version":1},"target":{"kind":"managed"},"secret":{"kind":"secret_kv","entries":{"TOP_SECRET_KEY":"TOP_SECRET_VALUE"}}}"#.to_owned(),
            "/expected/account_id",
        ),
        (
            Method::POST,
            "/v1/tools/stock/test",
            format!(
                r#"{{"hub_id":"{}","history_id":"{}","caller_principal_id":"{}","request_id":"{}","tool_id":"{}","tool_version":1,"definition_digest":"{}","node_id":"{}","arguments":{{"x":{deep63}}},"wait_ms":"bad"}}"#,
                fixture.state.storage.hub_id(),
                fixture.state.storage.history_id(),
                fixture.admin_id,
                efferian_protocol::RequestId::new(),
                efferian_protocol::ToolId::new(),
                "a".repeat(64),
                efferian_protocol::NodeId::new(),
            ),
            "/wait_ms",
        ),
    ] {
        let mut req = fixture.request(method, path, Some(&fixture.api), Body::from(raw));
        req.headers_mut()
            .insert(CONTENT_TYPE, value("application/json"));
        let error = problem(
            send(hub.clone(), req).await,
            StatusCode::BAD_REQUEST,
            code::INVALID_INPUT,
        )
        .await;
        assert_eq!(error.extensions["path"], expected_loc, "path={path}");
        let encoded = serde_json::to_string(&error).unwrap();
        assert!(!encoded.contains("TOP_SECRET_KEY"));
        assert!(!encoded.contains("TOP_SECRET_VALUE"));
    }

    fixture.finish().await;
}

mod publication;
