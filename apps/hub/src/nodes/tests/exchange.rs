use efferian_protocol::HistoryId;

use super::*;
use crate::storage::StorageError;

fn assert_conflict((status, problem): (StatusCode, Value), code: &str) {
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(problem["code"], code);
    assert_eq!(problem["retryable"], false);
}

#[tokio::test]
async fn local_freeze_drains_an_enqueued_rotation_and_preserves_later_tickets() -> TestResult {
    use efferian_protocol::local::LocalId;

    let f = Fixture::new(Config::default()).await?;
    let ticket = f.mint(&f.hub.admin_token, "runner").await?;
    let (_, first) = f.exchange(&ticket).await?;
    let node = response_node(&first)?;
    let token = json_string(&first, "node_token")?;
    f.hub.bridge.sessions().insert(node, 0);
    let (rotate, _) = f.rotate(node, 10_000).await?;
    let (later, _) = f.rotate(node, 10_000).await?;
    let add = f.mint(&f.hub.admin_token, "extra").await?;
    let storage = &f.hub.state.storage;
    let (release, blocker) = pause_writer(storage).await?;
    let mut request = Box::pin(f.exchange_rotation(&rotate, node));
    tokio::select! {
        _ = &mut request => return Err("rotation missed the queue".into()),
        ready = wait_for_queue(storage, 1) => ready?,
    }
    drop(request);
    let attempt = LocalId::new();
    storage.freeze_admission(attempt)?;
    let mut barrier = Box::pin(storage.verify_quiescent(attempt));
    assert!(futures_util::poll!(barrier.as_mut()).is_pending());
    let responses = tokio::time::timeout(std::time::Duration::from_secs(3), async {
        tokio::join!(f.exchange_rotation(&later, node), f.exchange(&add))
    })
    .await?;
    for (status, error) in [responses.0?, responses.1?] {
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(error["code"], error_codes::OVERLOADED);
        assert_eq!(error["retryable"], true);
    }
    assert_eq!(storage.queued_work_count(), 2);
    assert!(f.hub.bridge.closes().is_empty());
    release.send(()).map_err(|()| "writer stopped")?;
    blocker.await?;
    assert!(barrier.await?);
    assert_eq!(f.hub.bridge.closes().len(), 1);
    assert_eq!(f.hub.bridge.closes()[0].committed_epoch, Some(1));
    assert!(!f.token_active(&token).await?);
    storage.resume_admission(attempt)?;
    assert_eq!(f.exchange_rotation(&later, node).await?.0, StatusCode::OK);
    assert_eq!(f.exchange(&add).await?.0, StatusCode::OK);
    f.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn ordinary_writes_leave_the_sqlite_reserve_for_revocation() -> TestResult {
    let f = Fixture::new(toml::from_str("max_page_count = 132")?).await?;
    let hub = &f.hub;
    let ticket = f.mint(&hub.admin_token, "pending").await?;
    let active = f.mint(&hub.admin_token, "active").await?;
    let node = response_node(&f.exchange(&active).await?.1)?;
    let (rotation, _) = f.rotate(node, 10_000).await?;
    let member = json!({"kind":"member"});
    let (status, created) = hub
        .request_admin(Method::PUT, "/v1/principals/tester", Some(member.clone()))
        .await?;
    assert_eq!(status, StatusCode::CREATED);
    let id = json_string(&created["principal"], "principal_id")?;

    // Cross the threshold with real API writes, using tags to fill a page quickly.
    let tags: Vec<_> = (0..64).map(|i| format!("tag{i:060}")).collect();
    let service = json!({"kind":"service","is_orchestrator":true,"allowed_node_tags":tags});
    for i in 0..64 {
        if hub.state.storage.status_snapshot().await?.used_percent >= 85 {
            break;
        }
        let path = format!("/v1/principals/service-{i}");
        let (status, _) = hub
            .request_admin(Method::PUT, &path, Some(service.clone()))
            .await?;
        assert_eq!(status, StatusCode::CREATED);
    }
    let before = hub.state.storage.status_snapshot().await?;
    assert!((85..100).contains(&before.used_percent));
    let check = |(status, problem): (StatusCode, Value)| {
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(problem["code"], error_codes::STORAGE_PRESSURE);
        assert_eq!(problem["retryable"], true);
    };
    for (method, path, body) in [
        (Method::PUT, "/v1/principals/new", member.clone()),
        (
            Method::POST,
            "/v1/tokens",
            json!({"principal_id":id,"label":"late"}),
        ),
        (
            Method::POST,
            "/v1/enrollment/tokens",
            json!({"target_node_name":"late"}),
        ),
        (
            Method::POST,
            &format!("/v1/nodes/{node}/reenroll-tokens"),
            json!({}),
        ),
    ] {
        check(hub.request_admin(method, path, Some(body)).await?);
    }
    // A repeat must still recognize the unspent ticket.
    for _ in 0..2 {
        check(f.exchange(&ticket).await?);
        check(f.exchange_rotation(&rotation, node).await?);
    }
    let (status, _) = hub
        .request_admin(Method::PUT, "/v1/principals/tester", Some(member))
        .await?;
    assert_eq!(status, StatusCode::OK);
    let enable_path = format!("/v1/principals/{id}/enable");
    // Enabling an already-active principal is a no-op and remains 204.
    assert_eq!(
        hub.request_admin(Method::POST, &enable_path, None).await?.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(hub.state.storage.status_snapshot().await?, before);

    assert_eq!(
        f.revoke(node, &hub.admin_token).await?.0,
        StatusCode::NO_CONTENT
    );
    let path = format!("/v1/principals/{id}/disable");
    assert_eq!(
        hub.request_admin(Method::POST, &path, None).await?.0,
        StatusCode::NO_CONTENT
    );
    let after = hub.state.storage.status_snapshot().await?;
    assert_eq!(after.access_revision, before.access_revision + 2);
    assert_eq!(after.events_head_seq, before.events_head_seq + 2);
    // Re-enabling a disabled principal under hard pressure is rejected so
    // disable/enable toggling cannot fill the emergency reserve with events.
    check(hub.request_admin(Method::POST, &enable_path, None).await?);
    assert_eq!(hub.state.storage.status_snapshot().await?, after);
    f.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn exchange_rechecks_live_mode_in_writer() -> TestResult {
    let f = Fixture::new(Config::default()).await?;
    let ticket = f.mint(&f.hub.admin_token, "late-mode").await?;
    let before = f.hub.state.storage.status_snapshot().await?;
    let (status, problem) = f
        .change_after_read(f.exchange(&ticket), |conn| {
            conn.execute("UPDATE hub_meta SET mode = 'recovery' WHERE id = 1", [])?;
            Ok(())
        })
        .await?;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(problem["code"], error_codes::ADMISSION_CLOSED);
    assert_eq!(problem["retryable"], false);
    assert_eq!(f.hub.state.storage.status_snapshot().await?, before);
    // Ticket stays unconsumed and no node was created.
    let (consumed, nodes): (i64, i64) = f
        .hub
        .state
        .storage
        .read_snapshot(|conn| {
            let consumed = conn.query_row(
                "SELECT count(*) FROM node_enrollments WHERE consumed_at_ms IS NOT NULL",
                [],
                |row| row.get(0),
            )?;
            let nodes = conn.query_row("SELECT count(*) FROM nodes", [], |row| row.get(0))?;
            Ok::<_, StorageError>((consumed, nodes))
        })
        .await?;
    assert_eq!((consumed, nodes), (0, 0));
    f.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn exchange_rejects_malformed_intent_without_consuming_the_ticket() -> TestResult {
    let hub = Fixture::new(Config::default()).await?;
    let ticket = hub.mint(&hub.hub.admin_token, "runner").await?;
    let node = NodeId::new();
    for invalid in [
        "".to_owned(),
        "{}".into(),
        "null".into(),
        "[]".into(),
        r#"{"kind":"replace"}"#.into(),
        r#"{"kind":"new","other":null}"#.into(),
        r#"{"kind":"new","kind":"new"}"#.into(),
        r#"{"kind":"rotate"}"#.into(),
        r#"{"kind":"rotate","expected_node_id":null}"#.into(),
        r#"{"kind":"rotate","expected_node_id":"invalid"}"#.into(),
        format!(r#"{{"kind":"new","expected_node_id":"{node}"}}"#),
        format!(r#"{{"kind":"rotate","expected_node_id":"{node}","expected_node_id":"{node}"}}"#),
    ] {
        let (status, problem) = hub
            .hub
            .request_bytes(Method::POST, EXCHANGE, &ticket, invalid.into_bytes())
            .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(problem["code"], error_codes::INVALID_INPUT);
    }
    assert_eq!(hub.exchange(&ticket).await?.0, StatusCode::OK);
    let (status, problem) = hub.exchange_with(&ticket, json!({})).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(problem["code"], error_codes::UNAUTHENTICATED);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn exchange_intent_before_consume() -> TestResult {
    let hub = Fixture::new(Config::default()).await?;
    let ticket_a = hub.mint(&hub.hub.admin_token, "first").await?;
    let ticket_b = hub.mint(&hub.hub.admin_token, "second").await?;
    let (_, first) = hub.exchange(&ticket_a).await?;
    let node_a = response_node(&first)?;
    let token_a = json_string(&first, "node_token")?;
    let mismatch = error_codes::ENROLLMENT_TARGET_MISMATCH;
    assert_conflict(hub.exchange_rotation(&ticket_b, node_a).await?, mismatch);
    let (_, second) = hub.exchange(&ticket_b).await?;
    let node_b = response_node(&second)?;
    let token_b = json_string(&second, "node_token")?;
    assert_ne!(node_a, node_b);
    hub.hub.bridge.sessions().extend([(node_a, 0), (node_b, 0)]);

    let (rotation, _) = hub.rotate(node_b, 10_000).await?;
    let before = hub.hub.state.storage.status_snapshot().await?;
    assert_conflict(hub.exchange(&rotation).await?, mismatch);
    assert_conflict(hub.exchange_rotation(&rotation, node_a).await?, mismatch);
    // The target may change between the read-only admission check and the write.
    let result = hub
        .change_after_read(hub.exchange_rotation(&rotation, node_b), move |conn| {
            assert_eq!(
                conn.execute(
                    "UPDATE node_enrollments SET target_node_id = ?1 WHERE target_node_id = ?2",
                    params![node_a.to_string(), node_b.to_string()],
                )?,
                1
            );
            Ok(())
        })
        .await?;
    assert_conflict(result, mismatch);

    let after = hub.hub.state.storage.status_snapshot().await?;
    assert_eq!(after.events_head_seq, before.events_head_seq);
    assert_eq!(after.access_revision, before.access_revision);
    assert!(hub.token_active(&token_a).await?);
    assert!(hub.token_active(&token_b).await?);
    assert!(hub.hub.bridge.closes().is_empty());
    assert_eq!(hub.hub.bridge.sessions().len(), 2);

    hub.write(move |conn| {
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM nodes WHERE session_epoch = 0 AND history_id =
                 (SELECT history_id FROM hub_meta WHERE id = 1)",
                [],
                |row| row.get::<_, usize>(0),
            )?,
            2
        );
        assert_eq!(
            conn.execute(
                "UPDATE node_enrollments SET target_node_id = ?1
             WHERE target_node_id = ?2 AND consumed_at_ms IS NULL",
                params![node_b.to_string(), node_a.to_string()],
            )?,
            1
        );
        Ok(())
    })
    .await?;
    let (status, rotated) = hub.exchange_rotation(&rotation, node_b).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response_node(&rotated)?, node_b);
    assert_eq!(hub.revision().await?, before.access_revision);
    assert!(hub.token_active(&token_a).await?);
    assert!(!hub.token_active(&token_b).await?);
    assert!(
        hub.token_active(&json_string(&rotated, "node_token")?)
            .await?
    );
    assert_eq!(hub.hub.bridge.sessions().len(), 1);
    assert!(hub.hub.bridge.sessions().contains_key(&node_a));
    assert_eq!(hub.hub.bridge.closes().len(), 1);
    assert_eq!(hub.hub.bridge.closes()[0].committed_epoch, Some(1));
    assert_eq!(
        hub.exchange_rotation(&rotation, node_b).await?.0,
        StatusCode::UNAUTHORIZED
    );
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn exchange_rechecks_ticket_and_target_history_in_the_writer() -> TestResult {
    let hub = Fixture::new(Config::default()).await?;
    let ticket = hub.mint(&hub.hub.admin_token, "bound").await?;
    let history = *hub.hub.state.storage.history_id();
    let stale = HistoryId::new();
    let result = hub
        .change_after_read(hub.exchange(&ticket), move |conn| {
            conn.execute(
                "UPDATE node_enrollments SET history_id = ?1",
                [stale.to_string()],
            )?;
            Ok(())
        })
        .await?;
    assert_conflict(result, error_codes::HISTORY_CHANGED);
    assert_conflict(hub.exchange(&ticket).await?, error_codes::HISTORY_CHANGED);
    hub.write(move |conn| {
        conn.execute(
            "UPDATE node_enrollments SET history_id = ?1",
            [history.to_string()],
        )?;
        Ok(())
    })
    .await?;
    let (status, reply) = hub.exchange(&ticket).await?;
    assert_eq!(status, StatusCode::OK);
    let node = response_node(&reply)?;
    let token = json_string(&reply, "node_token")?;
    let (ticket, _) = hub.rotate(node, 10_000).await?;
    let revision = hub.revision().await?;
    let result = hub
        .change_after_read(hub.exchange_rotation(&ticket, node), move |conn| {
            conn.execute("UPDATE nodes SET history_id = ?1", [stale.to_string()])?;
            Ok(())
        })
        .await?;
    assert_conflict(result, error_codes::HISTORY_CHANGED);
    assert_conflict(
        hub.exchange_rotation(&ticket, node).await?,
        error_codes::HISTORY_CHANGED,
    );
    hub.write(move |conn| {
        conn.execute("UPDATE nodes SET history_id = ?1", [history.to_string()])?;
        Ok(())
    })
    .await?;
    assert!(hub.token_active(&token).await?);
    assert_eq!(hub.revision().await?, revision);
    assert!(hub.hub.bridge.closes().is_empty());
    assert_eq!(
        hub.exchange_rotation(&ticket, node).await?.0,
        StatusCode::OK
    );
    assert_eq!(hub.hub.bridge.closes()[0].committed_epoch, Some(1));
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn overflow_rolls_back_exchange_without_closing_the_session() -> TestResult {
    let hub = Fixture::new(Config::default()).await?;
    let ticket = hub.mint(&hub.hub.admin_token, "overflow").await?;
    let original = hub.revision().await?;
    hub.write(|conn| {
        conn.execute("UPDATE hub_meta SET access_revision = ?1", [i64::MAX])?;
        Ok(())
    })
    .await?;
    assert_eq!(
        hub.exchange(&ticket).await?.0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    hub.write(move |conn| {
        conn.execute("UPDATE hub_meta SET access_revision = ?1", [original])?;
        Ok(())
    })
    .await?;
    let (status, reply) = hub.exchange(&ticket).await?;
    assert_eq!(status, StatusCode::OK);
    let node = response_node(&reply)?;
    let token = json_string(&reply, "node_token")?;
    let (rotation, _) = hub.rotate(node, 10_000).await?;
    hub.hub.bridge.sessions().insert(node, 0);
    hub.write(|conn| {
        conn.execute("UPDATE nodes SET session_epoch = ?1", [i64::MAX])?;
        Ok(())
    })
    .await?;
    assert_eq!(
        hub.exchange_rotation(&rotation, node).await?.0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert!(hub.token_active(&token).await?);
    assert!(hub.hub.bridge.sessions().contains_key(&node));
    assert!(hub.hub.bridge.closes().is_empty());
    assert_eq!(hub.revision().await?, original + 1);
    hub.write(|conn| {
        conn.execute("UPDATE nodes SET session_epoch = 0", [])?;
        Ok(())
    })
    .await?;
    assert_eq!(
        hub.exchange_rotation(&rotation, node).await?.0,
        StatusCode::OK
    );
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn revoked_managed_node_rejoins_only_when_its_quota_allows() -> TestResult {
    let mut config = Config::default();
    config.max_active_nodes_per_orchestrator = 1;
    let hub = Fixture::new(config).await?;
    let (_, manager) = hub.orchestrator().await?;
    let first = hub.mint(&manager, "original").await?;
    let (_, first) = hub.exchange(&first).await?;
    let original = response_node(&first)?;
    assert_eq!(
        hub.revoke(original, &manager).await?.0,
        StatusCode::NO_CONTENT
    );
    let (ticket, _) = hub.rotate(original, 10_000).await?;
    let second = hub.mint(&manager, "replacement").await?;
    let (_, second) = hub.exchange(&second).await?;
    let replacement = response_node(&second)?;
    let full = hub.revision().await?;
    assert_conflict(
        hub.exchange_rotation(&ticket, original).await?,
        error_codes::QUOTA_EXCEEDED,
    );
    assert_eq!(hub.revision().await?, full);
    assert_eq!(hub.hub.bridge.closes().len(), 1);
    assert!(
        !hub.token_active(&json_string(&first, "node_token")?)
            .await?
    );
    assert_eq!(
        hub.revoke(replacement, &manager).await?.0,
        StatusCode::NO_CONTENT
    );
    let (status, reply) = hub.exchange_rotation(&ticket, original).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response_node(&reply)?, original);
    assert_eq!(hub.revision().await?, full + 2);
    hub.shutdown().await;
    Ok(())
}
