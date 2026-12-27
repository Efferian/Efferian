use std::sync::Arc;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use efferian_protocol::{
    GrantId, HEADER_CONTRACT_VERSION, HEADER_HISTORY_ID, HEADER_HUB_ID, MAX_TOKEN_LIMITS, NodeId,
    ProfileId,
};
use serde_json::{Value, json};
use tower_service::Service;

use super::*;
use crate::config::Config;
use crate::test_support::{TestHub, TestResult};

struct Fixture {
    hub: TestHub,
}

impl Fixture {
    async fn start(max_active_tokens: usize) -> TestResult<Self> {
        let mut config = Config::default();
        config.max_active_tokens_per_principal = max_active_tokens;
        let hub = TestHub::start("access", config, 10_000).await?;
        Ok(Self { hub })
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        token: &str,
        json: Option<Value>,
    ) -> TestResult<(StatusCode, Value)> {
        self.hub.request(method, path, token, json).await
    }

    async fn request_admin(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> TestResult<(StatusCode, Value)> {
        self.hub.request_admin(method, path, body).await
    }

    async fn seed_principal(
        &self,
        name: &'static str,
        kind: PrincipalKind,
        owner: Option<PrincipalId>,
        manager: Option<PrincipalId>,
        is_orchestrator: bool,
    ) -> TestResult<SeededPrincipal> {
        self.seed_principal_with(name, kind, owner, manager, is_orchestrator, false)
            .await
    }

    async fn seed_principal_with(
        &self,
        name: &'static str,
        kind: PrincipalKind,
        owner: Option<PrincipalId>,
        manager: Option<PrincipalId>,
        is_orchestrator: bool,
        narrowed: bool,
    ) -> TestResult<SeededPrincipal> {
        use std::convert::Infallible;
        let principal_id = PrincipalId::new_for_kind(kind);
        let token_id = TokenId::new_for_kind(kind);
        let IssuedCredential {
            key_id,
            verifier,
            secret,
        } = self.hub.state.vault.issue_token(token_id)?;
        let verifier = verifier.as_str().to_owned();
        let admin = self.hub.admin_id;
        self.hub.state.storage.execute_work::<_, Infallible, _>(name.len(), move |tx| {
            tx.conn().execute(
                "INSERT INTO principals (principal_id, kind, name, owner_principal_id, managed_by_principal_id,
                 is_orchestrator, created_at_ms, updated_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
                params![principal_id.to_string(), scalar_text(kind)?, name,
                    owner.map(|id| id.to_string()), manager.map(|id| id.to_string()), is_orchestrator, tx.now_ms()],
            )?;
            tx.conn().execute(
                "INSERT INTO auth_tokens (token_id, principal_id, created_by, label, key_id,
                 verifier_hmac, withhold_sensitive, created_at_ms)
                 VALUES (?1, ?2, ?3, 'fixture', ?4, ?5, ?6, ?7)",
                params![token_id.to_string(), principal_id.to_string(), admin.to_string(), key_id, verifier, narrowed, tx.now_ms()],
            )?;
            Ok(())
        }).await?;
        Ok(SeededPrincipal {
            principal_id,
            token_id,
            secret,
        })
    }

    async fn finish(self) {
        self.hub.shutdown().await;
    }
}

struct SeededPrincipal {
    principal_id: PrincipalId,
    token_id: TokenId,
    secret: SecretString,
}

fn field<'a>(value: &'a Value, name: &str) -> TestResult<&'a str> {
    value[name]
        .as_str()
        .ok_or_else(|| format!("response lacks string field {name}").into())
}

#[tokio::test]
async fn quota_and_idempotent_token_revocation_through_router() -> TestResult {
    let fixture = Fixture::start(2).await?;
    let mint = || {
        fixture.request_admin(
            Method::POST,
            "/v1/tokens",
            Some(json!({
                "principal_id": fixture.hub.admin_id, "label": "cli"
            })),
        )
    };
    let (first, second) = tokio::join!(mint(), mint());
    let mut results = [first?, second?];
    results.sort_by_key(|(status, _)| *status);
    let [(status, created), (rejection, reason)] = results;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(rejection, StatusCode::CONFLICT);
    assert_eq!(reason["code"], error_codes::QUOTA_EXCEEDED);
    let token_id = field(&created, "token_id")?;
    let bearer = field(&created, "token")?;

    let (status, page) = fixture
        .request(Method::GET, "/v1/tokens", bearer, None)
        .await?;
    assert_eq!(status, StatusCode::OK);
    let items = page["items"].as_array().ok_or("expected a token page")?;
    assert_eq!(items.len(), 2);
    assert!(
        items
            .iter()
            .all(|item| item.get("token").is_none() && item.get("verifier_hmac").is_none())
    );

    let position = || {
        fixture.hub.state.storage.read_snapshot(|conn| {
            conn.query_row(
                "SELECT events_head_seq, access_revision FROM hub_meta WHERE id = 1",
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )
            .map_err(crate::storage::StorageError::from)
        })
    };
    assert_eq!(position().await?, (0, 0));
    let revoke_path = format!("/v1/tokens/{token_id}/revoke");
    for _ in 0..2 {
        assert_eq!(
            fixture
                .request_admin(Method::POST, &revoke_path, None)
                .await?
                .0,
            StatusCode::NO_CONTENT,
        );
    }
    assert_eq!(position().await?, (1, 0));
    assert_eq!(
        fixture
            .request(Method::GET, "/v1/tokens", bearer, None)
            .await?
            .0,
        StatusCode::UNAUTHORIZED,
    );
    let (status, reason) = fixture
        .request_admin(
            Method::POST,
            "/v1/tokens",
            Some(json!({
                "principal_id": fixture.hub.admin_id, "label": "bad\nlabel",
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(reason["code"], error_codes::INVALID_INPUT);
    fixture.finish().await;
    Ok(())
}

#[tokio::test]
async fn token_pages_filter_before_binary_cursor_and_treat_purging_as_missing() -> TestResult {
    use std::convert::Infallible;

    let fixture = Fixture::start(64).await?;
    let service = fixture
        .seed_principal("svc", PrincipalKind::Service, None, None, false)
        .await?;
    let member = fixture
        .seed_principal("member", PrincipalKind::Member, None, None, false)
        .await?;
    let agent = fixture
        .seed_principal(
            "owned",
            PrincipalKind::Agent,
            Some(member.principal_id),
            Some(member.principal_id),
            false,
        )
        .await?;
    let purging = fixture
        .seed_principal(
            "retired",
            PrincipalKind::Agent,
            Some(member.principal_id),
            Some(member.principal_id),
            false,
        )
        .await?;
    let purging_id = purging.principal_id;
    fixture
        .hub
        .state
        .storage
        .execute_work::<_, Infallible, _>(0, move |tx| {
            tx.conn().execute(
                "UPDATE principals SET name = ?1, disabled_at_ms = ?2 WHERE principal_id = ?3",
                params![
                    format!("~purging:{purging_id}"),
                    tx.now_ms(),
                    purging_id.to_string()
                ],
            )?;
            tx.conn().execute(
                "UPDATE hub_meta SET gc_purging_principal_id = ?1 WHERE id = 1",
                [purging_id.to_string()],
            )?;
            Ok(())
        })
        .await?;

    let mut ids = Vec::new();
    let mut path = "/v1/tokens?limit=1".to_owned();
    for index in 0..4 {
        let (status, page) = fixture.request_admin(Method::GET, &path, None).await?;
        assert_eq!(status, StatusCode::OK);
        ids.push(field(&page["items"][0], "token_id")?.to_owned());
        if index < 3 {
            let cursor = field(&page, "next_cursor")?;
            path = format!("/v1/tokens?limit=1&cursor={cursor}");
        } else {
            assert!(page["next_cursor"].is_null());
        }
    }
    assert_eq!(ids[0], service.token_id.to_string());
    assert!(ids.windows(2).all(|pair| pair[0] < pair[1]));

    let (status, page) = fixture
        .request(
            Method::GET,
            "/v1/tokens?limit=1",
            member.secret.expose_secret(),
            None,
        )
        .await?;
    assert_eq!(status, StatusCode::OK);
    let mut expected = [agent.token_id.to_string(), member.token_id.to_string()];
    expected.sort();
    assert_eq!(page["items"][0]["token_id"], expected[0]);
    let cursor = field(&page, "next_cursor")?;
    assert!(cursor.starts_with("cur2_"));
    let (status, rest) = fixture
        .request(
            Method::GET,
            &format!("/v1/tokens?limit=2&cursor={cursor}"),
            member.secret.expose_secret(),
            None,
        )
        .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rest["items"][0]["token_id"], expected[1]);
    assert!(rest["next_cursor"].is_null());
    let (status, page) = fixture
        .request(
            Method::GET,
            &format!("/v1/tokens?principal_id={}", agent.principal_id),
            member.secret.expose_secret(),
            None,
        )
        .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["items"].as_array().ok_or("expected items")?.len(), 1);
    assert_eq!(page["items"][0]["token_id"], agent.token_id.to_string());
    assert!(page["next_cursor"].is_null());
    for hidden in [purging_id, service.principal_id, PrincipalId::new_service()] {
        let (status, problem) = fixture
            .request(
                Method::GET,
                &format!("/v1/tokens?principal_id={hidden}"),
                member.secret.expose_secret(),
                None,
            )
            .await?;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(problem["code"], error_codes::FORBIDDEN);
    }
    assert_eq!(
        fixture
            .request_admin(
                Method::GET,
                &format!("/v1/tokens?principal_id={purging_id}"),
                None
            )
            .await?
            .0,
        StatusCode::NOT_FOUND,
    );
    fixture.finish().await;
    Ok(())
}

#[tokio::test]
async fn a_token_revoked_while_the_request_body_is_pending_cannot_mint() -> TestResult {
    use std::convert::Infallible;
    use std::time::Duration;

    use bytes::Bytes;
    use futures_util::stream;
    use tokio::sync::Notify;

    let fixture = Fixture::start(8).await?;
    let (status, issued) = fixture
        .request_admin(
            Method::POST,
            "/v1/tokens",
            Some(json!({"principal_id": fixture.hub.admin_id, "label": "pending-caller"})),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED);
    let token_id = field(&issued, "token_id")?;
    let bearer = field(&issued, "token")?;
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let payload = Bytes::from(serde_json::to_vec(&json!({
        "principal_id": fixture.hub.admin_id,
        "label": "after-revoke",
    }))?);
    let body = Body::from_stream(stream::once({
        let started = Arc::clone(&started);
        let release = Arc::clone(&release);
        async move {
            started.notify_one();
            release.notified().await;
            Ok::<_, Infallible>(payload)
        }
    }));
    let request = Request::builder()
        .method(Method::POST)
        .uri("/v1/tokens")
        .header("host", "localhost:8080")
        .header(HEADER_CONTRACT_VERSION, "2")
        .header(
            HEADER_HUB_ID,
            fixture.hub.state.storage.hub_id().to_string(),
        )
        .header(
            HEADER_HISTORY_ID,
            fixture.hub.state.storage.history_id().to_string(),
        )
        .header("authorization", format!("Bearer {bearer}"))
        .header("content-type", "application/json")
        .body(body)?;
    let mut router = fixture.hub.router.clone();
    let pending = tokio::spawn(async move { router.call(request).await });

    tokio::time::timeout(Duration::from_secs(5), started.notified()).await?;
    let (status, _) = fixture
        .request_admin(Method::POST, &format!("/v1/tokens/{token_id}/revoke"), None)
        .await?;
    assert_eq!(status, StatusCode::NO_CONTENT);
    release.notify_one();
    let response = tokio::time::timeout(Duration::from_secs(5), pending).await???;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let (_, tokens) = fixture
        .request_admin(Method::GET, "/v1/tokens", None)
        .await?;
    assert_eq!(tokens["items"].as_array().map(Vec::len), Some(2));
    fixture.finish().await;
    Ok(())
}

#[tokio::test]
async fn restricted_callers_cannot_distinguish_foreign_and_missing_tokens() -> TestResult {
    let fixture = Fixture::start(64).await?;
    let narrow_admin = fixture
        .seed_principal_with(
            "narrow-admin",
            PrincipalKind::Admin,
            None,
            None,
            false,
            true,
        )
        .await?;
    let plain_admin = fixture
        .seed_principal_with(
            "plain-admin",
            PrincipalKind::Admin,
            None,
            None,
            false,
            false,
        )
        .await?;
    let narrow_member = fixture
        .seed_principal_with(
            "narrow-member",
            PrincipalKind::Member,
            None,
            None,
            false,
            true,
        )
        .await?;
    let narrow_orch = fixture
        .seed_principal_with(
            "narrow-orch",
            PrincipalKind::Service,
            None,
            None,
            true,
            true,
        )
        .await?;
    let member_agent = fixture
        .seed_principal(
            "member-agent",
            PrincipalKind::Agent,
            Some(narrow_member.principal_id),
            Some(narrow_member.principal_id),
            false,
        )
        .await?;
    let orch_agent = fixture
        .seed_principal(
            "orch-agent",
            PrincipalKind::Agent,
            None,
            Some(narrow_orch.principal_id),
            false,
        )
        .await?;
    let admin_id = fixture.hub.admin_id;
    let na_id = narrow_admin.principal_id;
    fixture
        .hub
        .write(move |conn| {
            conn.execute(
                "INSERT INTO grants (grant_id, principal_id, capability, created_by, created_at_ms)
                 VALUES (?1, ?2, 'admin', ?3, 1000)",
                params![
                    GrantId::new().to_string(),
                    na_id.to_string(),
                    admin_id.to_string()
                ],
            )?;
            Ok(())
        })
        .await?;
    for caller in [&narrow_admin, &narrow_member, &narrow_orch] {
        for tok in [
            member_agent.token_id,
            orch_agent.token_id,
            TokenId::new_user_or_agent(),
        ] {
            let (status, err) = fixture
                .request(
                    Method::POST,
                    &format!("/v1/tokens/{tok}/revoke"),
                    caller.secret.expose_secret(),
                    None,
                )
                .await?;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert_eq!(err["code"], error_codes::TOKEN_NARROWED);
        }
    }
    for caller in [&narrow_admin, &plain_admin] {
        for subject in [member_agent.principal_id, PrincipalId::new_agent()] {
            let (status, err) = fixture
                .request(
                    Method::GET,
                    &format!("/v1/tokens?principal_id={subject}"),
                    caller.secret.expose_secret(),
                    None,
                )
                .await?;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert_eq!(err["code"], error_codes::FORBIDDEN);
        }
    }
    // Plain admin (no global grant) gets uniform forbidden on foreign/missing revocations.
    for tok in [member_agent.token_id, TokenId::new_user_or_agent()] {
        let (status, err) = fixture
            .request(
                Method::POST,
                &format!("/v1/tokens/{tok}/revoke"),
                plain_admin.secret.expose_secret(),
                None,
            )
            .await?;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(err["code"], error_codes::FORBIDDEN);
    }

    fixture.finish().await;
    Ok(())
}

#[tokio::test]
async fn token_labels_are_trimmed_and_bounded() -> TestResult {
    let fixture = Fixture::start(64).await?;
    let (status, err) = fixture
        .request_admin(
            Method::POST,
            "/v1/tokens",
            Some(json!({"principal_id": fixture.hub.admin_id, "label": "   "})),
        )
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["code"], error_codes::INVALID_INPUT);
    let exact_128 = "x".repeat(128);
    let (status, minted) = fixture
        .request_admin(
            Method::POST,
            "/v1/tokens",
            Some(
                json!({"principal_id": fixture.hub.admin_id, "label": format!("  {exact_128}  ")}),
            ),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED);
    let minted_id = field(&minted, "token_id")?;
    let (_, listed) = fixture
        .request_admin(
            Method::GET,
            &format!("/v1/tokens?principal_id={}", fixture.hub.admin_id),
            None,
        )
        .await?;
    let stored = listed["items"]
        .as_array()
        .ok_or("expected items")?
        .iter()
        .find(|item| item["token_id"] == minted_id)
        .ok_or("missing minted token in listing")?;
    assert_eq!(stored["label"], exact_128);
    let (status, err) = fixture
        .request_admin(
            Method::POST,
            "/v1/tokens",
            Some(json!({"principal_id": fixture.hub.admin_id, "label": "x".repeat(129)})),
        )
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["code"], error_codes::INVALID_INPUT);

    fixture.finish().await;
    Ok(())
}

#[tokio::test]
async fn token_limits_preserve_null_and_empty_and_reject_unsupported_inputs() -> TestResult {
    let hub = TestHub::start("token-limits", Config::default(), 10_000).await?;
    let admin = hub.admin_id;
    let mint = |body| hub.request_admin(Method::POST, "/v1/tokens", Some(body));
    let limit = json!({
        "profile_id": ProfileId::new(),
        "edition": {"kind": "follow"},
        "target": {"kind": "node", "node_id": NodeId::new()},
        "capability": "invoke"
    });
    let _: Limit = serde_json::from_value(limit.clone())?;
    for (name, value) in [
        ("allowed_profiles", json!([])),
        ("allowed_nodes", json!([])),
        ("limits", json!([limit])),
        ("limits", json!(vec![limit; MAX_TOKEN_LIMITS + 1])),
    ] {
        let mut body = json!({"principal_id": admin, "label": "rejected"});
        body[name] = value;
        let (status, problem) = mint(body).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(problem["code"], error_codes::INVALID_INPUT);
    }
    let duplicate =
        format!(r#"{{"principal_id":"{admin}","label":"rejected","limits":[],"limits":null}}"#);
    let (status, problem) = hub
        .request_bytes(
            Method::POST,
            "/v1/tokens",
            &hub.admin_token,
            duplicate.into_bytes(),
        )
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(problem["code"], error_codes::INVALID_INPUT);

    for limits in [Value::Null, json!([])] {
        let (status, minted) =
            mint(json!({"principal_id": admin, "label": "test", "limits": limits})).await?;
        assert_eq!(status, StatusCode::CREATED);
        let token = field(&minted, "token")?;
        let (status, me) = hub.request(Method::GET, "/v1/me", token, None).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(me["token_scope"].get("limits"), Some(&limits));
        assert_eq!(me["caller_bound_upstreams"], json!([]));
        let (status, detail) = hub
            .request(Method::GET, "/v1/admin/status", token, None)
            .await?;
        if limits.is_null() {
            assert_eq!(status, StatusCode::OK);
            assert_eq!(detail["access_revision"], 0);
        } else {
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert_eq!(detail["code"], error_codes::TOKEN_NARROWED);
        }
        let (_, page) = hub.request_admin(Method::GET, "/v1/tokens", None).await?;
        let metadata = page["items"]
            .as_array()
            .ok_or("expected items")?
            .iter()
            .find(|row| row["token_id"] == minted["token_id"])
            .ok_or("missing token")?;
        assert_eq!(metadata.get("limits"), Some(&limits));
        for old in ["allowed_nodes", "allowed_profiles"] {
            assert!(metadata.get(old).is_none());
            assert!(me["token_scope"].get(old).is_none());
        }
    }
    let (_, page) = hub.request_admin(Method::GET, "/v1/tokens", None).await?;
    assert_eq!(page["items"].as_array().map(Vec::len), Some(3));
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn orchestrator_cannot_delegate_beyond_its_token_limits() -> TestResult {
    let fixture = Fixture::start(64).await?;
    let manager = fixture
        .seed_principal("manager", PrincipalKind::Service, None, None, true)
        .await?;
    let agent = fixture
        .seed_principal(
            "worker",
            PrincipalKind::Agent,
            None,
            Some(manager.principal_id),
            false,
        )
        .await?;
    let (status, restricted) = fixture
        .request_admin(
            Method::POST,
            "/v1/tokens",
            Some(
                json!({"principal_id": manager.principal_id, "label": "no targets", "limits": []}),
            ),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED);
    let bearer = field(&restricted, "token")?;
    for (token, expected) in [
        (manager.secret.expose_secret(), Value::Null),
        (bearer, json!([])),
    ] {
        let (status, me) = fixture.request(Method::GET, "/v1/me", token, None).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(me["token_scope"].get("limits"), Some(&expected));
    }

    let child = json!({
        "principal_id": agent.principal_id,
        "label": "delegated",
        "max_capability": "invoke",
        "expires_at_ms": 70_000,
    });
    let mint = |body| fixture.request(Method::POST, "/v1/tokens", bearer, Some(body));
    let mut request = child.clone();
    request["limits"] = Value::Null;
    for wider in [child.clone(), request.clone()] {
        let (status, problem) = mint(wider).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(problem["code"], error_codes::TOKEN_AMPLIFICATION);
    }
    request["limits"] = json!([]);
    let (status, narrow) = mint(request.clone()).await?;
    assert_eq!(status, StatusCode::CREATED);
    let (status, me) = fixture
        .request(Method::GET, "/v1/me", field(&narrow, "token")?, None)
        .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["token_scope"]["limits"], json!([]));
    let (status, _) = fixture
        .request(
            Method::POST,
            "/v1/tokens",
            manager.secret.expose_secret(),
            Some(child),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED);

    let mut path = format!("/v1/tokens?limit=1&principal_id={}", agent.principal_id);
    let mut ids = Vec::new();
    for index in 0..3 {
        let (status, page) = fixture.request_admin(Method::GET, &path, None).await?;
        assert_eq!(status, StatusCode::OK);
        let row = &page["items"][0];
        assert_eq!(row["principal_id"], agent.principal_id.to_string());
        ids.push(field(row, "token_id")?.to_owned());
        if index < 2 {
            let cursor = field(&page, "next_cursor")?;
            path = format!(
                "/v1/tokens?limit=1&principal_id={}&cursor={cursor}",
                agent.principal_id
            );
            for scope in [
                String::new(),
                format!("&principal_id={}", manager.principal_id),
            ] {
                let (status, problem) = fixture
                    .request_admin(
                        Method::GET,
                        &format!("/v1/tokens?cursor={cursor}{scope}"),
                        None,
                    )
                    .await?;
                assert_eq!(status, StatusCode::GONE);
                assert_eq!(problem["code"], error_codes::RESYNC_REQUIRED);
            }
        } else {
            assert!(page["next_cursor"].is_null());
        }
    }
    assert!(ids.windows(2).all(|pair| pair[0] < pair[1]));

    let mut unknown = request.clone();
    unknown["principal_id"] = json!(PrincipalId::new_agent());
    let (status, problem) = mint(unknown).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(problem["code"], error_codes::FORBIDDEN);
    let (status, _) = fixture
        .request_admin(
            Method::POST,
            &format!("/v1/principals/{}/disable", agent.principal_id),
            None,
        )
        .await?;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, problem) = mint(request).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(problem["code"], error_codes::PRINCIPAL_DISABLED);
    fixture.finish().await;
    Ok(())
}
