mod deletion;
mod exchange;

use std::sync::Arc;

use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use efferian_protocol::{NodeId, PrincipalId, PrincipalKind, TokenId, error_codes};
use rusqlite::{Connection, params};
use serde_json::{Value, json};

use crate::config::Config;
use crate::node_bridge::{BridgeCloseReason, NodeDispatcher};
use crate::test_support::{ClosedSession, TestHub, TestResult, pause_writer, wait_for_queue};
use crate::vault::auth::{CredentialError, authenticate_node};

const EXCHANGE: &str = "/v1/enrollment/exchange";

struct Fixture {
    hub: TestHub,
}

impl Fixture {
    async fn new(config: Config) -> TestResult<Self> {
        Ok(Self {
            hub: TestHub::start("nodes", config, 10_000).await?,
        })
    }

    async fn request(
        &self,
        method: Method,
        uri: &str,
        token: &str,
        json: Option<Value>,
    ) -> TestResult<(StatusCode, Value)> {
        self.hub.request(method, uri, token, json).await
    }

    async fn mint(&self, token: &str, name: &str) -> TestResult<String> {
        let (status, body) = self
            .request(
                Method::POST,
                "/v1/enrollment/tokens",
                token,
                Some(json!({"target_node_name": name, "tags": ["sandbox", "alpha", "sandbox"]})),
            )
            .await?;
        assert_eq!(status, StatusCode::CREATED);
        self.assert_installation(&body);
        json_string(&body, "enrollment_token")
    }

    async fn rotate(&self, node_id: NodeId, ttl_ms: i64) -> TestResult<(String, i64)> {
        let (status, body) = self
            .request(
                Method::POST,
                &format!("/v1/nodes/{node_id}/reenroll-tokens"),
                &self.hub.admin_token,
                Some(json!({"ttl_ms": ttl_ms})),
            )
            .await?;
        assert_eq!(status, StatusCode::CREATED);
        self.assert_installation(&body);
        let expires = body["expires_at_ms"].as_i64().ok_or("missing expiration")?;
        Ok((json_string(&body, "enrollment_token")?, expires))
    }

    fn assert_installation(&self, body: &Value) {
        assert_eq!(body["hub_id"], self.hub.state.storage.hub_id().to_string());
        assert_eq!(
            body["history_id"],
            self.hub.state.storage.history_id().to_string()
        );
    }

    async fn exchange(&self, token: &str) -> TestResult<(StatusCode, Value)> {
        self.exchange_with(token, json!({"kind": "new"})).await
    }

    async fn exchange_rotation(
        &self,
        token: &str,
        expected: NodeId,
    ) -> TestResult<(StatusCode, Value)> {
        self.exchange_with(
            token,
            json!({"kind": "rotate", "expected_node_id": expected}),
        )
        .await
    }

    async fn exchange_with(&self, token: &str, body: Value) -> TestResult<(StatusCode, Value)> {
        let reply = self
            .request(Method::POST, EXCHANGE, token, Some(body))
            .await?;
        if reply.0 == StatusCode::OK {
            self.assert_installation(&reply.1);
        }
        Ok(reply)
    }

    async fn revision(&self) -> TestResult<u64> {
        Ok(self
            .hub
            .state
            .storage
            .status_snapshot()
            .await?
            .access_revision)
    }

    async fn empty_events_page(&self, after: &str) -> TestResult<Value> {
        let (status, page) = self
            .hub
            .request_admin(Method::GET, &format!("/v1/events?after={after}"), None)
            .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(page["items"], json!([]));
        assert_eq!(page["next_cursor"], after);
        assert_eq!(page["head_cursor"], after);
        Ok(page)
    }

    async fn read(&self, node: NodeId, token: &str) -> TestResult<(StatusCode, Value)> {
        self.request(Method::GET, &format!("/v1/nodes/{node}"), token, None)
            .await
    }

    async fn revoke(&self, node: NodeId, token: &str) -> TestResult<(StatusCode, Value)> {
        self.request(
            Method::POST,
            &format!("/v1/nodes/{node}/revoke"),
            token,
            None,
        )
        .await
    }

    async fn delete(&self, node: NodeId) -> TestResult<(StatusCode, Value)> {
        self.request(
            Method::DELETE,
            &format!("/v1/nodes/{node}"),
            &self.hub.admin_token,
            None,
        )
        .await
    }

    async fn token_active(&self, token: &str) -> TestResult<bool> {
        let vault = Arc::clone(&self.hub.state.vault);
        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {token}"))?,
        );
        let bearer = crate::vault::auth::ParsedBearer::from_headers(&headers)?;
        self.hub
            .state
            .storage
            .read_snapshot(move |conn| match authenticate_node(&vault, conn, bearer) {
                Ok(_) => Ok(true),
                Err(CredentialError::Unauthenticated) => Ok(false),
                Err(error) => Err(error),
            })
            .await
            .map_err(Into::into)
    }

    async fn write(
        &self,
        f: impl FnOnce(&Connection) -> rusqlite::Result<()> + Send + 'static,
    ) -> TestResult {
        self.hub.write(f).await
    }

    // Queue a change ahead of this request while its read snapshot still sees
    // the old data. Only the writer recheck can catch the new state.
    async fn change_after_read(
        &self,
        request: impl Future<Output = TestResult<(StatusCode, Value)>>,
        change: impl FnOnce(&Connection) -> rusqlite::Result<()> + Send + 'static,
    ) -> TestResult<(StatusCode, Value)> {
        let storage = &self.hub.state.storage;
        let (release, paused) = pause_writer(storage).await?;
        let mut write = std::pin::pin!(self.write(change));
        assert!(futures_util::poll!(write.as_mut()).is_pending());
        tokio::pin!(request);
        tokio::select! {
            _ = &mut request => return Err("request completed before its writer recheck".into()),
            ready = wait_for_queue(storage, 2) => ready?,
        }
        release.send(()).map_err(|()| "writer dropped the pause")?;
        paused.await?;
        write.await?;
        request.await
    }

    async fn orchestrator(&self) -> TestResult<(PrincipalId, String)> {
        self.orchestrator_with("orchestrator", false).await
    }

    async fn orchestrator_with(
        &self,
        name: &'static str,
        narrowed: bool,
    ) -> TestResult<(PrincipalId, String)> {
        let kind = PrincipalKind::Service;
        let principal = PrincipalId::new_for_kind(kind);
        let token_id = TokenId::new_for_kind(kind);
        let issued = self.hub.state.vault.issue_token(token_id)?;
        let verifier = issued.verifier.as_str().to_owned();
        let raw = issued.secret.expose_secret().to_owned();
        self.write(move |conn| {
            conn.execute(
                "INSERT INTO principals
                    (principal_id, kind, name, is_orchestrator, allowed_node_tags_json, created_at_ms, updated_at_ms)
                 VALUES (?1, 'service', ?2, 1, '[\"alpha\",\"sandbox\"]', 1, 1)",
                params![principal.to_string(), name],
            )?;
            conn.execute(
                "INSERT INTO auth_tokens (token_id, principal_id, created_by, label, key_id,
                                          verifier_hmac, withhold_sensitive, created_at_ms)
                 VALUES (?1, ?2, ?2, 'orchestrator', ?3, ?4, ?5, 1)",
                params![token_id.to_string(), principal.to_string(), issued.key_id, verifier, narrowed],
            )?;
            Ok(())
        }).await?;
        Ok((principal, raw))
    }

    async fn shutdown(self) {
        self.hub.shutdown().await;
    }
}

fn json_string(value: &Value, name: &str) -> TestResult<String> {
    Ok(value[name]
        .as_str()
        .ok_or_else(|| format!("missing response field {name}"))?
        .to_owned())
}

fn response_node(value: &Value) -> TestResult<NodeId> {
    Ok(json_string(value, "node_id")?.parse()?)
}

#[tokio::test]
async fn revoke_and_reenroll_preserve_identity_with_a_commit_fenced_session() -> TestResult {
    let hub = Fixture::new(Config::default()).await?;
    let initial_revision = hub.revision().await?;
    let (status, mut page) = hub
        .hub
        .request_admin(Method::GET, "/v1/events", None)
        .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["access_revision"], initial_revision);
    assert_eq!(page["latest_seq"], 0);
    let start = json_string(&page, "next_cursor")?;
    let first_ticket = hub.mint(&hub.hub.admin_token, "release-node").await?;
    let (status, body) = hub
        .request(
            Method::POST,
            "/v1/enrollment/exchange",
            &first_ticket,
            Some(json!([])),
        )
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], error_codes::INVALID_INPUT);

    assert_eq!(hub.revision().await?, initial_revision);
    let (status, first) = hub.exchange(&first_ticket).await?;
    assert_eq!(status, StatusCode::OK);
    let node = response_node(&first)?;
    assert_eq!(hub.revision().await?, initial_revision + 1);
    // Admission changes visibility even when the event position does not move.
    page["access_revision"] = json!(initial_revision + 1);
    assert_eq!(hub.empty_events_page(&start).await?, page);
    let old_token = json_string(&first, "node_token")?;
    assert!(hub.token_active(&old_token).await?);
    hub.hub.bridge.sessions().insert(node, 0);

    let (before_revoke, _) = hub.rotate(node, 9).await?;
    assert_eq!(
        hub.revoke(node, &hub.hub.admin_token).await?.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        hub.exchange_rotation(&before_revoke, node).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(hub.revision().await?, initial_revision + 2);
    assert!(!hub.token_active(&old_token).await?);
    let (status, summary) = hub.read(node, &hub.hub.admin_token).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(summary["live_status"], "offline");
    let (between_revokes, _) = hub.rotate(node, 9).await?;
    assert_eq!(
        hub.revoke(node, &hub.hub.admin_token).await?.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        hub.exchange_rotation(&between_revokes, node).await?.0,
        StatusCode::UNAUTHORIZED
    );

    assert_eq!(hub.revision().await?, initial_revision + 2);
    let (ticket, expires) = hub.rotate(node, 1).await?;
    assert_eq!(expires, 10_001);
    let (_, revoked) = hub
        .hub
        .request_admin(Method::GET, "/v1/events", None)
        .await?;
    let head = json_string(&revoked, "head_cursor")?;
    let mut page = hub.empty_events_page(&head).await?;
    assert_eq!(page["access_revision"], initial_revision + 2);
    let (status, second) = hub.exchange_rotation(&ticket, node).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response_node(&second)?, node);
    assert_eq!(
        hub.read(node, &hub.hub.admin_token).await?.1["tags"],
        json!(["alpha", "sandbox"])
    );
    assert!(!hub.token_active(&old_token).await?);
    assert!(
        hub.token_active(&json_string(&second, "node_token")?)
            .await?
    );
    assert_eq!(
        hub.exchange_rotation(&ticket, node).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(hub.revision().await?, initial_revision + 3);
    page["access_revision"] = json!(initial_revision + 3);
    assert_eq!(hub.empty_events_page(&head).await?, page);
    let closes = hub.hub.bridge.closes().clone();
    assert_eq!(
        closes,
        vec![
            ClosedSession {
                node_id: node,
                through_epoch: 0,
                reason: BridgeCloseReason::NodeRevoked,
                committed_epoch: Some(0),
                committed_revocation: Some(10_000)
            },
            ClosedSession {
                node_id: node,
                through_epoch: 0,
                reason: BridgeCloseReason::NodeRevoked,
                committed_epoch: Some(0),
                committed_revocation: Some(10_000)
            },
            ClosedSession {
                node_id: node,
                through_epoch: 0,
                reason: BridgeCloseReason::Superseded,
                committed_epoch: Some(1),
                committed_revocation: None
            },
        ],
    );
    hub.hub.bridge.sessions().insert(node, 1);
    hub.hub
        .bridge
        .close_session(node, 0, BridgeCloseReason::NodeRevoked);
    assert_eq!(
        hub.read(node, &hub.hub.admin_token).await?.1["live_status"],
        "ready"
    );

    assert_eq!(
        hub.revoke(node, &hub.hub.admin_token).await?.0,
        StatusCode::NO_CONTENT
    );
    hub.hub.clock.set(9000);
    let (ticket, expires) = hub.rotate(node, 1).await?;
    assert_eq!(expires, 9001);
    hub.hub.clock.set(9001);
    assert_eq!(
        hub.exchange_rotation(&ticket, node).await?.0,
        StatusCode::UNAUTHORIZED
    );
    let (ticket, _) = hub.rotate(node, 1).await?;
    let (status, body) = hub.exchange_rotation(&ticket, node).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response_node(&body)?, node);

    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn simultaneous_exchanges_and_active_name_conflict_are_atomic() -> TestResult {
    let hub = Fixture::new(Config::default()).await?;
    let ticket = hub.mint(&hub.hub.admin_token, "runner").await?;
    let alternate = hub.mint(&hub.hub.admin_token, "runner").await?;
    let (first, second) = tokio::join!(hub.exchange(&ticket), hub.exchange(&ticket));
    let (first, second) = (first?, second?);
    let (accepted, rejected) = if first.0 == StatusCode::OK {
        (first, second)
    } else {
        (second, first)
    };
    assert_eq!(accepted.0, StatusCode::OK);
    assert_eq!(rejected.0, StatusCode::UNAUTHORIZED);
    let node = response_node(&accepted.1)?;
    let (status, response) = hub.exchange(&alternate).await?;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(response["code"], error_codes::NODE_NAME_IN_USE);
    assert_eq!(
        hub.revoke(node, &hub.hub.admin_token).await?.0,
        StatusCode::NO_CONTENT
    );
    let (reenroll, _) = hub.rotate(node, 15_000).await?;
    let (status, response) = hub.exchange(&alternate).await?;
    assert_eq!(status, StatusCode::OK);
    let replacement = response_node(&response)?;
    assert_ne!(replacement, node);
    let (status, response) = hub.exchange_rotation(&reenroll, node).await?;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(response["code"], error_codes::NODE_NAME_IN_USE);
    let (status, response) = hub
        .request(
            Method::POST,
            &format!("/v1/nodes/{node}/reenroll-tokens"),
            &hub.hub.admin_token,
            Some(json!({})),
        )
        .await?;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(response["code"], error_codes::NODE_NAME_IN_USE);
    assert_eq!(
        hub.revoke(replacement, &hub.hub.admin_token).await?.0,
        StatusCode::NO_CONTENT
    );
    let (status, response) = hub.exchange_rotation(&reenroll, node).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response_node(&response)?, node);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn node_visibility_and_quota_apply_before_returning_metadata() -> TestResult {
    let mut config = Config::default();
    config.max_active_nodes_per_orchestrator = 1;
    config.max_pending_enrollments_per_issuer = 2;
    let hub = Fixture::new(config).await?;
    let (orchestrator, credential) = hub.orchestrator().await?;
    let first = hub.mint(&credential, "orchestrated-one").await?;
    let second = hub.mint(&credential, "orchestrated-two").await?;
    let (status, problem) = hub
        .request(
            Method::POST,
            "/v1/enrollment/tokens",
            &credential,
            Some(json!({"target_node_name":"orchestrated-three"})),
        )
        .await?;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(problem["code"], error_codes::QUOTA_EXCEEDED);

    let (first, second) = tokio::join!(hub.exchange(&first), hub.exchange(&second));
    let (first, second) = (first?, second?);
    let (success, conflict) = if first.0 == StatusCode::OK {
        (first, second)
    } else {
        (second, first)
    };
    assert_eq!(success.0, StatusCode::OK);
    assert_eq!(conflict.0, StatusCode::CONFLICT);
    assert_eq!(conflict.1["code"], error_codes::QUOTA_EXCEEDED);
    let own = response_node(&success.1)?;
    let foreign = hub.mint(&hub.hub.admin_token, "admin-node").await?;
    let (status, response) = hub.exchange(&foreign).await?;
    assert_eq!(status, StatusCode::OK);
    let foreign = response_node(&response)?;

    let (status, page) = hub
        .request(Method::GET, "/v1/nodes?limit=1", &credential, None)
        .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["next_cursor"], Value::Null);
    assert_eq!(page["items"].as_array().map(Vec::len), Some(1));
    assert_eq!(response_node(&page["items"][0])?, own);
    assert_eq!(
        page["items"][0]["managed_by_principal_id"],
        orchestrator.to_string()
    );
    assert_eq!(
        hub.read(foreign, &credential).await?.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        hub.read(NodeId::new(), &credential).await?.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        hub.read(NodeId::new(), &hub.hub.admin_token).await?.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        hub.revoke(foreign, &credential).await?.0,
        StatusCode::FORBIDDEN
    );

    hub.write(move |conn| {
        conn.execute(
            "UPDATE principals SET allowed_node_tags_json = '[]' WHERE principal_id = ?1",
            [orchestrator.to_string()],
        )?;
        Ok(())
    })
    .await?;
    let (status, problem) = hub
        .request(
            Method::POST,
            "/v1/enrollment/tokens",
            &credential,
            Some(json!({"target_node_name":"unapproved","tags":["sandbox"]})),
        )
        .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(problem["code"], error_codes::NODE_TAG_NOT_ALLOWED);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn narrowed_anti_oracle_live_rotation_at_quota_and_tags_cap() -> TestResult {
    let mut config = Config::default();
    config.max_active_nodes_per_orchestrator = 1;
    let hub = Fixture::new(config).await?;
    let (orch_id, orch_token) = hub.orchestrator_with("orch", false).await?;
    let (_, narrow_orch_token) = hub.orchestrator_with("narrow-orch", true).await?;

    // Mint a narrowed admin token.
    let (status, narrowed_admin) = hub
        .request(
            Method::POST,
            "/v1/tokens",
            &hub.hub.admin_token,
            Some(json!({
                "principal_id": hub.hub.admin_id,
                "label": "narrow-admin",
                "withhold_sensitive": true,
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED);
    let narrow_admin_token = json_string(&narrowed_admin, "token")?;

    // 1. Tags cap: 65 tags rejected with 400, 64 tags accepted.
    let tags_65: Vec<String> = (0..65).map(|i| format!("t-{i}")).collect();
    let (status, err) = hub
        .request(
            Method::POST,
            "/v1/enrollment/tokens",
            &hub.hub.admin_token,
            Some(json!({"target_node_name": "too-many", "tags": tags_65})),
        )
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["code"], error_codes::INVALID_INPUT);
    let tags_64: Vec<String> = (0..64).map(|i| format!("t-{i}")).collect();
    let (status, _) = hub
        .request(
            Method::POST,
            "/v1/enrollment/tokens",
            &hub.hub.admin_token,
            Some(json!({"target_node_name": "exact-64", "tags": tags_64})),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED);

    // 2. Live rotation of active orchestrator node at full quota preserves identity & bumps epoch.
    let ticket = hub.mint(&orch_token, "managed-one").await?;
    let (status, enrolled) = hub.exchange(&ticket).await?;
    assert_eq!(status, StatusCode::OK);
    let node = response_node(&enrolled)?;
    hub.hub.bridge.sessions().insert(node, 0);

    let (rotate_ticket, _) = hub.rotate(node, 15_000).await?;
    let (status, rotated) = hub.exchange_rotation(&rotate_ticket, node).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response_node(&rotated)?, node);
    let (_, summary) = hub.read(node, &hub.hub.admin_token).await?;
    assert_eq!(summary["name"], "managed-one");
    assert_eq!(summary["tags"], json!(["alpha", "sandbox"]));
    assert_eq!(summary["managed_by_principal_id"], orch_id.to_string());
    let closes = hub.hub.bridge.closes().clone();
    assert_eq!(closes.len(), 1);
    assert_eq!(closes[0].reason, BridgeCloseReason::Superseded);
    assert_eq!(closes[0].through_epoch, 0);
    assert_eq!(closes[0].committed_epoch, Some(1));

    // 3. Anti-oracle: narrowed admin & narrowed orchestrator get uniform token_narrowed on node ops.
    for token in [&narrow_admin_token, &narrow_orch_token] {
        for target in [node, NodeId::new()] {
            let (status, err) = hub.revoke(target, token).await?;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert_eq!(err["code"], error_codes::TOKEN_NARROWED);
            let (status, err) = hub
                .request(Method::DELETE, &format!("/v1/nodes/{target}"), token, None)
                .await?;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert_eq!(err["code"], error_codes::TOKEN_NARROWED);
        }
    }
    for target in [node, NodeId::new()] {
        let (status, err) = hub.read(target, &narrow_admin_token).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(err["code"], error_codes::FORBIDDEN);
        let (status, err) = hub
            .request(
                Method::POST,
                &format!("/v1/nodes/{target}/reenroll-tokens"),
                &narrow_admin_token,
                Some(json!({})),
            )
            .await?;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(err["code"], error_codes::TOKEN_NARROWED);
    }

    // 4. mint_reenrollment with active demoted service succeeds (201), disabled manager fails (403 managed_by_disabled).
    hub.write(move |conn| {
        conn.execute(
            "UPDATE principals SET is_orchestrator = 0, allowed_node_tags_json = '[]' WHERE principal_id = ?1",
            [orch_id.to_string()],
        )?;
        Ok(())
    })
    .await?;
    let (status, _) = hub
        .request(
            Method::POST,
            &format!("/v1/nodes/{node}/reenroll-tokens"),
            &hub.hub.admin_token,
            Some(json!({})),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED);
    hub.write(move |conn| {
        conn.execute(
            "UPDATE principals SET disabled_at_ms = 1000 WHERE principal_id = ?1",
            [orch_id.to_string()],
        )?;
        Ok(())
    })
    .await?;
    let (status, err) = hub
        .request(
            Method::POST,
            &format!("/v1/nodes/{node}/reenroll-tokens"),
            &hub.hub.admin_token,
            Some(json!({})),
        )
        .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(err["code"], error_codes::MANAGED_BY_DISABLED);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn orchestrator_limits_apply_before_pagination_and_on_resume() -> TestResult {
    let hub = Fixture::new(Config::default()).await?;
    let (manager, full) = hub.orchestrator().await?;
    let (status, token) = hub
        .hub
        .request_admin(
            Method::POST,
            "/v1/tokens",
            Some(json!({"principal_id": manager, "label": "no targets", "limits": []})),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED);
    let narrow = json_string(&token, "token")?;
    let foreign = hub.mint(&hub.hub.admin_token, "unmanaged").await?;
    assert_eq!(hub.exchange(&foreign).await?.0, StatusCode::OK);
    let mut owned = Vec::new();
    for name in ["managed-one", "managed-two"] {
        let ticket = hub.mint(&full, name).await?;
        let (status, reply) = hub.exchange(&ticket).await?;
        assert_eq!(status, StatusCode::OK);
        owned.push(response_node(&reply)?);
    }
    owned.sort_unstable();
    let first = "/v1/nodes?limit=1";
    let (status, page) = hub.request(Method::GET, first, &full, None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response_node(&page["items"][0])?, owned[0]);
    let cursor = json_string(&page, "next_cursor")?;
    assert!(cursor.starts_with("cur2_"));
    let next = format!("{first}&cursor={cursor}");
    let (status, page) = hub.request(Method::GET, &next, &full, None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response_node(&page["items"][0])?, owned[1]);
    assert!(page["next_cursor"].is_null());

    // A continuation is bound to the manager, but never grants the former token's scope.
    for path in [first, next.as_str()] {
        let (status, page) = hub.request(Method::GET, path, &narrow, None).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(page["items"], json!([]));
        assert!(page["next_cursor"].is_null());
    }
    for node in owned {
        assert_eq!(hub.read(node, &full).await?.0, StatusCode::OK);
        assert_eq!(hub.read(node, &narrow).await?.0, StatusCode::FORBIDDEN);
        assert_eq!(hub.revoke(node, &narrow).await?.0, StatusCode::FORBIDDEN);
        assert_eq!(hub.revoke(node, &full).await?.0, StatusCode::NO_CONTENT);
        let path = format!("/v1/nodes/{node}");
        assert_eq!(
            hub.request(Method::DELETE, &path, &narrow, None).await?.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            hub.request(Method::DELETE, &path, &full, None).await?.0,
            StatusCode::NO_CONTENT
        );
    }
    hub.shutdown().await;
    Ok(())
}
