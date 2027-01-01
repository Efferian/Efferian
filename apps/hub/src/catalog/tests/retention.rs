use std::convert::Infallible;
use std::time::Duration;

use efferian_protocol::{ActorId, Event};
use futures_util::poll;
use tokio::sync::oneshot;

use super::*;
use crate::{
    storage::{WriteError, WriteTxError},
    test_support::{pause_writer, wait_for_queue},
};

const EXPIRY: i64 = 1000 + 86_400_000;

async fn stage(hub: &TestHub, code: &str) -> TestResult<Value> {
    let candidate = script(code);
    let response = put(
        hub,
        &stage_request(&candidate, &plan(hub, &candidate).await?),
    )
    .await?;
    assert!(response.0.is_success(), "{response:?}");
    Ok(response.1)
}

async fn publication(hub: &TestHub, slug: &str, tool: &Value) -> TestResult<Value> {
    let body = json!({
        "discovery_mode": "full",
        "ordered_bindings": [{
            "tool_id": tool["tool_id"], "tool_version": tool["tool_version"],
            "definition_digest": tool["definition_digest"],
            "execution_mode": "auto", "public_name": "read"
        }],
        "dependencies": {"static_accounts": [], "selected_upstreams": []}
    });
    let (status, plan) = hub
        .request_admin(
            Method::POST,
            &format!("/v1/profiles/{slug}/plan"),
            Some(body),
        )
        .await?;
    assert_eq!(status, StatusCode::OK, "{plan}");
    Ok(plan["publication"].clone())
}

#[tokio::test]
async fn publishing_and_reclaiming_in_one_batch_never_dangle_a_binding() -> TestResult {
    for (publish_first, rollback) in [(true, false), (false, false), (true, true)] {
        let (hub, node) = fixture(Config::default()).await?;
        let storage = &hub.state.storage;
        let first = stage(&hub, "a").await?;
        stage(&hub, "b").await?;
        hub.clock.set(1001);
        let neighbor = stage(&hub, "c").await?;
        let target = publication(&hub, "target", &first).await?;
        let unrelated = publication(&hub, "unrelated", &neighbor).await?;
        hub.clock.set(EXPIRY);

        let (registered, before_read) = oneshot::channel();
        let (start_read, read) = oneshot::channel();
        let (ready, paused) = oneshot::channel();
        let (resume, wait) = oneshot::channel();
        let worker = storage.clone();
        let sweep = tokio::spawn(async move {
            worker
                .gated_revision_sweep(EXPIRY, (registered, read), (ready, wait))
                .await
        });
        tokio::time::timeout(Duration::from_secs(5), before_read).await??;
        let (status, body) = hub
            .request_admin(
                Method::POST,
                "/v1/profiles/unrelated/publish",
                Some(unrelated),
            )
            .await?;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        start_read.send(()).map_err(|()| "sweep stopped")?;
        tokio::time::timeout(Duration::from_secs(5), paused).await??;
        let admin = hub.admin_id;
        storage
            .execute_work(4096, move |tx| {
                for _ in 0..65 {
                    tx.append_event(ActorId::Principal(admin), Event::NodeConnected(node))?;
                }
                Ok::<_, WriteTxError<Infallible>>(())
            })
            .await?;
        let before = counts(&hub).await?;
        let (release, anchor) = pause_writer(storage).await?;
        let mut resume = Some(resume);
        if !publish_first {
            resume
                .take()
                .ok_or("sweep already resumed")?
                .send(())
                .map_err(|()| "sweep stopped")?;
            wait_for_queue(storage, 1).await?;
        }
        let mut publish =
            Box::pin(hub.request_admin(Method::POST, "/v1/profiles/target/publish", Some(target)));
        tokio::select! {
            result = &mut publish => return Err(format!("publication returned before the writer ran: {result:?}").into()),
            result = wait_for_queue(storage, if publish_first { 1 } else { 2 }) => result?,
        }
        if let Some(resume) = resume {
            resume.send(()).map_err(|()| "sweep stopped")?;
            wait_for_queue(storage, 2).await?;
        }
        let mut fatal = Box::pin(storage.execute_work(0, |tx| {
            tx.conn()
                .execute_batch("INSERT INTO missing_table VALUES(1)")?;
            Ok::<_, WriteTxError<Infallible>>(())
        }));
        if rollback {
            assert!(poll!(fatal.as_mut()).is_pending());
        }
        release.send(()).map_err(|()| "writer stopped")?;
        anchor.await?;
        let (status, result) = publish.await?;
        let collected = sweep.await?;
        let after = counts(&hub).await?;
        if rollback {
            assert!(matches!(
                fatal.as_mut().await,
                Err(WriteError::PreCommitAborted)
            ));
            assert!(status.is_server_error(), "{result}");
            assert!(collected.is_err());
            assert_eq!(before, after);
            storage.collect_catalog(EXPIRY).await?;
        } else {
            collected?;
            if publish_first {
                assert_eq!(status, StatusCode::CREATED, "{result}");
                assert_eq!(after[3], before[3] + 1);
                assert_eq!(after[6], before[6] + 1);
            } else {
                assert_conflict((status, result));
                assert_eq!(after[3..], before[3..]);
            }
        }
        drop(fatal);
        let versions = storage
            .read_snapshot(|conn| {
                Ok::<_, StorageError>(
                    conn.prepare("SELECT version FROM tool_revisions ORDER BY version")?
                        .query_map([], |row| row.get::<_, u64>(0))?
                        .collect::<rusqlite::Result<Vec<_>>>()?,
                )
            })
            .await?;
        let expected = if publish_first && !rollback {
            vec![1, 3]
        } else {
            vec![3]
        };
        assert_eq!(versions, expected);
        hub.shutdown().await;
    }
    Ok(())
}

#[tokio::test]
async fn physical_reclamation_releases_a_revoked_node_but_expiration_alone_does_not() -> TestResult
{
    let (hub, node) = fixture(Config::default()).await?;
    stage(&hub, "a").await?;
    let path = format!("/v1/nodes/{node}");
    let status = hub
        .request_admin(Method::POST, &format!("{path}/revoke"), None)
        .await?
        .0;
    assert_eq!(status, StatusCode::NO_CONTENT);
    hub.clock.set(EXPIRY);
    let (status, body) = hub.request_admin(Method::DELETE, &path, None).await?;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], error_codes::RESOURCE_IN_USE);
    hub.state.storage.collect_catalog(EXPIRY).await?;
    let (status, body) = hub.request_admin(Method::DELETE, &path, None).await?;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    hub.shutdown().await;
    Ok(())
}

async fn publish(hub: &TestHub, request: &Value, expected: StatusCode) -> TestResult<Value> {
    let path = format!(
        "/v1/profiles/{}/publish",
        request["slug"].as_str().ok_or("slug")?
    );
    let (status, data) = hub
        .request_admin(Method::POST, &path, Some(request.clone()))
        .await?;
    assert_eq!(status, expected, "{data}");
    if expected == StatusCode::SERVICE_UNAVAILABLE {
        assert_eq!(data["code"], error_codes::STORAGE_PRESSURE);
    }
    Ok(data)
}

async fn disable(hub: &TestHub, published: &Value) -> TestResult {
    let (status, data) = hub
        .request_admin(
            Method::POST,
            "/v1/profiles/target/disable",
            Some(json!({
                "profile_id": published["profile_id"],
                "edition_id": published["edition_id"],
                "access_revision": published["access_revision"],
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::OK, "{data}");
    Ok(())
}

#[tokio::test]
async fn exact_byte_quota_is_recovered_by_gc_but_names_and_numbers_stay_reserved() -> TestResult {
    let (hub, _) = fixture(toml::from_str(
        "max_catalog_bytes=4096\nmax_catalog_slugs=2",
    )?)
    .await?;
    let tool = stage(&hub, "a").await?;
    let mut request = publication(&hub, "target", &tool).await?;
    let revision_bytes = hub
        .state
        .storage
        .read_snapshot(|conn| {
            Ok::<_, StorageError>(conn.query_row(
                "SELECT octet_length(definition_json) FROM tool_revisions",
                [],
                |row| row.get::<_, usize>(0),
            )?)
        })
        .await?;
    request["ordered_bindings"][0]["description_override"] = json!("é");
    let remaining = 4096
        - revision_bytes
        - request["ordered_bindings"].to_string().len()
        - request["dependencies"].to_string().len();
    request["ordered_bindings"][0]["description_override"] =
        json!(format!("é{}", "x".repeat(remaining)));
    let first = publish(&hub, &request, StatusCode::CREATED).await?;
    let counts_before = counts(&hub).await?;
    let repeated = publish(&hub, &request, StatusCode::OK).await?;
    assert_eq!(first["edition_id"], repeated["edition_id"]);
    let changed = publication(&hub, "target", &tool).await?;
    publish(&hub, &changed, StatusCode::SERVICE_UNAVAILABLE).await?;
    assert_eq!(counts(&hub).await?, counts_before);
    disable(&hub, &first).await?;
    let expiry = 1000 + 30 * 86_400_000;
    hub.clock.set(expiry - 1);
    hub.state.storage.collect_catalog(expiry - 1).await?;
    assert_eq!(&counts(&hub).await?[0..4], &[1, 1, 0, 1]);
    hub.clock.set(expiry);
    hub.state.storage.collect_catalog(expiry).await?;
    assert_eq!(&counts(&hub).await?[0..4], &[1, 0, 0, 0]);
    let second_tool = stage(&hub, "a").await?;
    assert_eq!(second_tool["tool_id"], tool["tool_id"]);
    assert_eq!(second_tool["tool_version"], 2);
    let other = publication(&hub, "other", &second_tool).await?;
    publish(&hub, &other, StatusCode::SERVICE_UNAVAILABLE).await?;
    let next = publication(&hub, "target", &second_tool).await?;
    let second = publish(&hub, &next, StatusCode::CREATED).await?;
    assert_eq!(first["profile_id"], second["profile_id"]);
    assert_ne!(first["edition_id"], second["edition_id"]);
    assert_eq!(second["version"], 2);
    // Retrying v2 succeeds as unchanged even though archived v1 (pointed to by
    // `profiles.previous_edition_id`) was already collected by GC.
    let second_retry = publish(&hub, &next, StatusCode::OK).await?;
    assert_eq!(second_retry["outcome"], "unchanged");
    assert_eq!(second_retry["edition_id"], second["edition_id"]);
    // Publish v3 so v2 becomes archived while referenced by `previous_edition_id`,
    // advance past 30d archive TTL, collect v2 cleanly under FK checks, and
    // confirm retrying v3 (whose base is collected v2) still returns unchanged.
    let mut plan_v3 = publication(&hub, "target", &second_tool).await?;
    plan_v3["discovery_mode"] = json!("curated");
    let third = publish(&hub, &plan_v3, StatusCode::CREATED).await?;
    assert_eq!(third["version"], 3);
    let v2_expiry = expiry + 30 * 86_400_000;
    hub.clock.set(v2_expiry);
    hub.state.storage.collect_catalog(v2_expiry).await?;
    let v2_path = format!(
        "/v1/profiles/target?edition_id={}",
        second["edition_id"].as_str().ok_or("v2 edition_id")?
    );
    let (status, _) = hub.request_admin(Method::GET, &v2_path, None).await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let fk_violations: usize = hub
        .state
        .storage
        .read_snapshot(|conn| {
            let mut stmt = conn.prepare("PRAGMA foreign_key_check")?;
            let rows = stmt.query_map([], |_| Ok(()))?;
            Ok::<_, StorageError>(rows.count())
        })
        .await?;
    assert_eq!(fk_violations, 0);
    let third_retry = publish(&hub, &plan_v3, StatusCode::OK).await?;
    assert_eq!(third_retry["outcome"], "unchanged");
    assert_eq!(third_retry["edition_id"], third["edition_id"]);
    assert_eq!(third_retry["version"], 3);
    hub.shutdown().await;
    Ok(())
}

async fn fill_pages(hub: &TestHub, target: u32) -> TestResult {
    use efferian_protocol::AccountId;
    use rusqlite::params;
    let owner = hub.admin_id;
    let pages = hub.state.storage.status_snapshot().await?;
    let bytes = (target - (pages.page_count - pages.freelist_count)) * 4096;
    hub.state
        .storage
        .execute_work(bytes as usize, move |tx| {
            tx.conn().execute(
                "INSERT INTO accounts(account_id, slug, owner_principal_id, visibility, kind,
                     sealed_secret_blob, created_at_ms, updated_at_ms)
                 VALUES (?1, ?1, ?2, 'private', 'secret_kv', zeroblob(?3), 0, 0)",
                params![AccountId::new().to_string(), owner.to_string(), bytes],
            )?;
            tx.reload_catalog_usage()?;
            Ok::<_, WriteTxError<Infallible>>(())
        })
        .await?;
    Ok(())
}

#[tokio::test]
async fn edition_forecast_rejects_growth_before_75_percent_and_keeps_retry_and_disable_open()
-> TestResult {
    use crate::storage::StoragePressure;

    let (hub, _) = fixture(toml::from_str("max_page_count=300")?).await?;
    let tool = stage(&hub, "a").await?;
    let initial = publication(&hub, "target", &tool).await?;
    let first = publish(&hub, &initial, StatusCode::CREATED).await?;
    let mut next = publication(&hub, "target", &tool).await?;
    next["ordered_bindings"][0]["public_name"] = json!("renamed");
    let storage = &hub.state.storage;
    for target in [212, 260] {
        fill_pages(&hub, target).await?;
        let status = storage.status_snapshot().await?;
        if target == 212 {
            assert_eq!(status.storage_pressure, StoragePressure::Normal);
            let used = status.page_count - status.freelist_count;
            // Each body alone fits, the full transition (archive, event and
            // indexes) hits the reserve before the SQL is accepted.
            assert!(used + 2 < 225 && used + 14 >= 225, "{used}");
        } else {
            assert_eq!(status.storage_pressure, StoragePressure::Hard);
        }
        let before = counts(&hub).await?;
        publish(&hub, &next, StatusCode::SERVICE_UNAVAILABLE).await?;
        let retry = publish(&hub, &initial, StatusCode::OK).await?;
        assert_eq!(retry["edition_id"], first["edition_id"]);
        assert_eq!(counts(&hub).await?, before);
    }
    disable(&hub, &first).await?;
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn large_disable_reuses_the_existing_editions_pages_under_pressure() -> TestResult {
    let (hub, _) = fixture(toml::from_str("max_page_count=256")?).await?;
    let tool = stage(&hub, "a").await?;
    let mut request = publication(&hub, "target", &tool).await?;
    request["ordered_bindings"][0]["description_override"] = json!("x".repeat(261_000));
    let live = publish(&hub, &request, StatusCode::CREATED).await?;
    let read = || {
        hub.state.storage.read_snapshot(|conn| {
            Ok::<_, StorageError>(conn.query_row(
                "SELECT bindings_json, dependencies_json, archive_expires_at_ms
                 FROM profile_editions",
                [],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<i64>>(2)?,
                    ))
                },
            )?)
        })
    };
    let (bindings, dependencies, expiry) = read().await?;
    assert_eq!(expiry, None);
    assert!(bindings.len() > 260_000);
    // Fewer than 40 pages remain. A second copy would require 64.
    fill_pages(&hub, 224).await?;
    let status = hub.state.storage.status_snapshot().await?;
    assert!(status.max_page_count - status.page_count + status.freelist_count < 40);
    disable(&hub, &live).await?;
    let archived = read().await?;
    assert_eq!(archived.0, bindings);
    assert_eq!(archived.1, dependencies);
    assert_eq!(archived.2, Some(1000 + 30 * 86_400_000));
    hub.shutdown().await;
    Ok(())
}
