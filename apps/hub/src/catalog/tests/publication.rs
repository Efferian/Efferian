use std::convert::Infallible;

use efferian_protocol::{ActorId, EditionId, Event, GrantId, ProfileId, ToolId};
use rusqlite::params;
use tokio::sync::broadcast::error::TryRecvError;

use super::*;
use crate::storage::{RevocationReason, WriteTxError};

const REVIEW: &str = "/v1/profiles/reports/plan";
const PUBLISH: &str = "/v1/profiles/reports/publish";
const DISABLE: &str = "/v1/profiles/reports/disable";
const PROFILE: &str = "/v1/profiles/reports";

pub(super) async fn staged(hub: &TestHub, source: &Value) -> TestResult<Value> {
    let candidate = stage_request(source, &plan(hub, source).await?);
    let (status, tool) = put(hub, &candidate).await?;
    assert!(status.is_success(), "{tool}");
    Ok(tool)
}

pub(super) fn composition(tool: &Value, names: &[&str]) -> Value {
    let bindings: Vec<_> = names
        .iter()
        .map(|name| {
            json!({
                "public_name": name, "execution_mode": "auto",
                "tool_id": tool["tool_id"], "tool_version": tool["tool_version"],
                "definition_digest": tool["definition_digest"],
            })
        })
        .collect();
    json!({
        "discovery_mode": "curated", "ordered_bindings": bindings,
        "dependencies": {"static_accounts": [], "selected_upstreams": []},
    })
}

pub(super) async fn review(hub: &TestHub, source: &Value) -> TestResult<Value> {
    let (status, body) = hub
        .request_admin(Method::POST, REVIEW, Some(source.clone()))
        .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    Ok(body)
}

pub(super) async fn publish(hub: &TestHub, review: &Value) -> TestResult<(StatusCode, Value)> {
    hub.request_admin(Method::POST, PUBLISH, Some(review["publication"].clone()))
        .await
}

pub(in crate::catalog) async fn planned_profile()
-> TestResult<(TestHub, efferian_protocol::Publication)> {
    let (hub, _) = fixture(Config::default()).await?;
    let tool = staged(&hub, &script("v1")).await?;
    let mut report = review(&hub, &composition(&tool, &["first"])).await?;
    Ok((hub, serde_json::from_value(report["publication"].take())?))
}

/// Both authors and a replay have already finished their RO checks before
/// the actor starts the batch. None may use a stale response projection.
#[tokio::test]
async fn one_batch_publishes_one_winner_and_rechecks_equal_retries() -> TestResult {
    let (hub, _) = fixture(Config::default()).await?;
    let storage = &hub.state.storage;
    let tool = staged(&hub, &script("do-not-print")).await?;
    let mut notifications = storage.subscribe_events()?;
    let mut versions = Vec::new();
    for names in [["stock", "read"], ["read", "stock"]] {
        let before = counts(&hub).await?;
        let winner = review(&hub, &composition(&tool, &names)).await?;
        let other = review(&hub, &composition(&tool, &["different"])).await?;
        assert_eq!(counts(&hub).await?, before);
        assert_eq!(
            winner["diff"]["revisions"]
                .as_array()
                .ok_or("revisions")?
                .len(),
            1
        );
        assert_eq!(
            winner["diff"]["bindings"]
                .as_array()
                .ok_or("bindings")?
                .len(),
            2
        );
        assert!(!winner.to_string().contains("do-not-print"));
        let (release, anchor) = pause_writer(storage).await?;
        let mut first = Box::pin(publish(&hub, &winner));
        let mut rival = Box::pin(publish(&hub, &other));
        let mut retry = Box::pin(publish(&hub, &winner));
        for (index, future) in [&mut first, &mut rival, &mut retry].into_iter().enumerate() {
            tokio::select! {
                result = future => return Err(format!("premature response {result:?}").into()),
                result = wait_for_queue(storage, index + 1) => result?,
            }
        }
        release.send(()).map_err(|_| "actor stopped")?;
        anchor.await?;
        let (status, response) = first.await?;
        assert_eq!(status, StatusCode::CREATED, "{response}");
        assert_conflict(rival.await?);
        let (status, replay) = retry.await?;
        assert_eq!(status, StatusCode::OK, "{replay}");
        assert_eq!(replay["outcome"], "unchanged");
        assert_eq!(replay["edition_id"], response["edition_id"]);
        assert_eq!(replay["profile_id"], response["profile_id"]);

        let mut expected = before;
        for i in [3, 6, 7] {
            expected[i] += 1;
        }
        assert_eq!(counts(&hub).await?, expected);
        let event = notifications.try_recv()?;
        let profile: ProfileId = serde_json::from_value(response["profile_id"].clone())?;
        let edition: EditionId = serde_json::from_value(response["edition_id"].clone())?;
        assert_eq!(event.envelope.actor_id, ActorId::Principal(hub.admin_id));
        assert_eq!(event.envelope.event, Event::ProfilePublished(profile));
        assert_eq!(event.auth.profile_id, Some(profile));
        assert_eq!(event.auth.edition_id, Some(edition));
        assert!(matches!(notifications.try_recv(), Err(TryRecvError::Empty)));
        versions.push(edition);

        let (_, active) = hub.request_admin(Method::GET, PROFILE, None).await?;
        assert_eq!(active["edition"]["published_by"], json!(hub.admin_id));
        assert_eq!(
            active["edition"]["ordered_bindings"],
            winner["publication"]["ordered_bindings"]
        );
    }
    let stored = storage.read_events(None, None, 100).await?.items;
    assert_eq!(
        stored
            .iter()
            .filter_map(|row| row.auth.edition_id)
            .collect::<Vec<_>>(),
        versions
    );
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn stale_identity_or_references_cannot_borrow_an_active_edition() -> TestResult {
    let (hub, node) = fixture(Config::default()).await?;
    let first = staged(&hub, &script("v1")).await?;
    let source = composition(&first, &["day"]);
    let plan = review(&hub, &source).await?;
    let latest = staged(&hub, &script("v2")).await?;
    assert_eq!(latest["tool_version"], 2);
    let (status, written) = publish(&hub, &plan).await?;
    assert_eq!(status, StatusCode::CREATED, "{written}");
    let existing = review(&hub, &source).await?;
    assert_eq!(existing["outcome"], "unchanged");
    let before = counts(&hub).await?;

    for (field, wrong) in [
        ("/profile/profile_id", json!(ProfileId::new())),
        ("/ordered_bindings/0/tool_id", json!(ToolId::new())),
        ("/ordered_bindings/0/tool_version", json!(2)),
        (
            "/ordered_bindings/0/definition_digest",
            json!("ab".repeat(32)),
        ),
        ("/access_revision", json!(0)),
        (
            "/dependencies/static_accounts",
            json!([{
                "account_id": efferian_protocol::AccountId::new(), "secret_version": 1,
            }]),
        ),
    ] {
        let mut bad = existing.clone();
        *bad["publication"]
            .pointer_mut(field)
            .ok_or("missing publication field")? = wrong;
        assert_conflict(publish(&hub, &bad).await?);
    }
    let mut stale_base = existing.clone();
    stale_base["publication"]["base"]["edition_id"] = json!(EditionId::new());
    let (status, same) = publish(&hub, &stale_base).await?;
    assert_eq!(status, StatusCode::OK, "{same}");
    assert_eq!(same["edition_id"], written["edition_id"]);
    assert_eq!(counts(&hub).await?, before);
    let (status, _) = hub
        .request_admin(Method::POST, &format!("/v1/nodes/{node}/revoke"), None)
        .await?;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_conflict(publish(&hub, &plan).await?);
    assert_conflict(
        hub.request_admin(Method::POST, REVIEW, Some(source.clone()))
            .await?,
    );
    let mut changed = script("other");
    let other = enroll(&hub, "other", "green").await?;
    changed["definition"]["spec"]["target_selector"] = json!({"kind":"fixed","node_ids":[other]});
    let fresh = staged(&hub, &changed).await?;
    let replacement = review(&hub, &composition(&fresh, &["day"])).await?;
    assert_eq!(publish(&hub, &replacement).await?.0, StatusCode::CREATED);
    assert_eq!(counts(&hub).await?[3], 2);
    hub.shutdown().await;
    Ok(())
}

async fn grant(hub: &TestHub, result: &Value, target: NodeId, pinned: bool) -> TestResult<GrantId> {
    let principal = hub.admin_id;
    let profile = result["profile_id"].as_str().ok_or("profile")?.to_owned();
    let edition = result["edition_id"].as_str().ok_or("edition")?.to_owned();
    let grant = GrantId::new();
    hub.state.storage.execute_work(512, move |tx| {
        tx.conn().execute(
            "INSERT INTO grants(grant_id, principal_id, profile_id, edition_id, follow, node_id,
                capability, created_by, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'invoke', ?2, 0)",
            params![grant.to_string(), principal.to_string(), profile, pinned.then_some(edition), !pinned, target.to_string()],
        )?;
        tx.bump_access_revision()?;
        tx.reload_catalog_usage()?;
        Ok::<_, WriteTxError<Infallible>>(())
    }).await?;
    Ok(grant)
}

#[tokio::test]
async fn coverage_is_per_destination_and_pin_does_not_follow_the_winner() -> TestResult {
    let (hub, a) = fixture(Config::default()).await?;
    let b = enroll(&hub, "green", "green").await?;
    let old = staged(&hub, &script("v1")).await?;
    let initial = review(&hub, &composition(&old, &["first", "second"])).await?;
    let (status, result) = publish(&hub, &initial).await?;
    assert_eq!(status, StatusCode::CREATED, "{result}");
    let other = hub
        .request_admin(
            Method::POST,
            "/v1/profiles/other/plan",
            Some(composition(&old, &["other"])),
        )
        .await?
        .1;
    let (_, neighbor) = hub
        .request_admin(
            Method::POST,
            "/v1/profiles/other/publish",
            Some(other["publication"].clone()),
        )
        .await?;
    grant(&hub, &neighbor, a, false).await?;
    let pin = grant(&hub, &result, a, true).await?;
    let follow = grant(&hub, &result, b, false).await?;
    assert_conflict(publish(&hub, &initial).await?);

    let mut next = script("v2");
    next["definition"]["spec"]["target_selector"] = json!({"kind":"fixed","node_ids":[a,b]});
    let staged = staged(&hub, &next).await?;
    let before = counts(&hub).await?;
    let changed = review(&hub, &composition(&staged, &["second", "third"])).await?;
    let groups = changed["impact"].as_array().ok_or("impact")?;
    assert_eq!(groups.len(), 2);
    let at = |node| {
        groups
            .iter()
            .find(|g| g["target"]["node_id"] == json!(node))
            .ok_or("target")
    };
    assert_eq!(at(a)?["before"], json!(["first", "second"]));
    assert_eq!(at(a)?["after"], json!(["second", "third"]));
    assert_eq!(at(a)?["changed"], json!(["second"]));
    assert_eq!(at(a)?["grants"].as_array().ok_or("grants")?.len(), 1);
    assert_eq!(at(a)?["grants"][0]["grant_id"], json!(pin));
    assert_eq!(at(a)?["grants"][0]["stays_active"], false);
    assert_eq!(at(b)?["before"], json!([]));
    assert_eq!(at(b)?["after"], json!(["second", "third"]));
    assert_eq!(at(b)?["changed"], json!([]));
    assert_eq!(at(b)?["grants"][0]["grant_id"], json!(follow));
    assert_eq!(at(b)?["grants"][0]["stays_active"], true);
    assert_eq!(before, counts(&hub).await?);
    let (status, written) = publish(&hub, &changed).await?;
    assert_eq!(status, StatusCode::CREATED, "{written}");
    assert_eq!(written["impact"], changed["impact"]);
    let (status, replay) = publish(&hub, &changed).await?;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["impact"].as_array().ok_or("impact")?.len(), 1);
    assert_eq!(replay["impact"][0]["grants"][0]["grant_id"], json!(follow));
    assert_eq!(replay["impact"][0]["before"], replay["impact"][0]["after"]);
    assert_eq!(replay["impact"][0]["changed"], json!([]));
    let mut mode_only = composition(&staged, &["second", "third"]);
    mode_only["discovery_mode"] = json!("full");
    let mode = review(&hub, &mode_only).await?;
    assert_eq!(mode["diff"]["bindings"], json!([]));
    assert_eq!(mode["impact"][0]["changed"], json!(["second", "third"]));
    assert_eq!(counts(&hub).await?[4], before[4]);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn disable_invalidates_only_this_profile_once_and_reopening_mints_a_new_id() -> TestResult {
    let (hub, _) = fixture(Config::default()).await?;
    let storage = &hub.state.storage;
    let tool = staged(&hub, &script("v1")).await?;
    let source = composition(&tool, &["first"]);
    let initial = review(&hub, &source).await?;
    let (_, active) = publish(&hub, &initial).await?;
    let profile = serde_json::from_value(active["profile_id"].clone())?;
    let mut signals = storage.subscribe_revocations()?;
    let mut events = storage.subscribe_events()?;
    let next = review(&hub, &composition(&tool, &["next"])).await?;
    let disable = json!({
        "profile_id": profile, "edition_id": active["edition_id"], "access_revision": active["access_revision"],
    });
    let mut stale = disable.clone();
    stale["edition_id"] = json!(EditionId::new());
    assert_conflict(
        hub.request_admin(Method::POST, DISABLE, Some(stale))
            .await?,
    );
    assert!(matches!(signals.try_recv(), Err(TryRecvError::Empty)));
    let before = counts(&hub).await?;
    hub.clock.set(2500);
    let (status, data) = hub
        .request_admin(Method::POST, DISABLE, Some(disable.clone()))
        .await?;
    assert_eq!(status, StatusCode::OK, "{data}");
    assert_eq!(data["access_revision"], before[8] + 1);
    let signal = signals.try_recv()?;
    assert_eq!(signal.reason, RevocationReason::ProfileDisabled(profile));
    assert!(!signal.affects_identity(
        hub.admin_id,
        efferian_protocol::TokenId::new_user_or_agent()
    ));
    assert_conflict(
        hub.request_admin(Method::POST, DISABLE, Some(disable.clone()))
            .await?,
    );
    assert_conflict(publish(&hub, &next).await?);
    assert_conflict(publish(&hub, &initial).await?);
    assert!(matches!(signals.try_recv(), Err(TryRecvError::Empty)));
    assert!(matches!(events.try_recv(), Err(TryRecvError::Empty)));

    let after = counts(&hub).await?;
    assert_eq!(&after[..8], &before[..8]);
    let reopened = review(&hub, &source).await?;
    assert_eq!(
        reopened["publication"]["base"]["edition_id"],
        active["edition_id"]
    );
    assert_eq!(reopened["diff"]["disabled_at_ms"], 2500);
    assert_eq!(reopened["diff"]["bindings"][0]["before"], Value::Null);
    hub.clock.set(10_000);
    let (status, written) = publish(&hub, &reopened).await?;
    assert_eq!(status, StatusCode::CREATED, "{written}");
    assert_eq!(written["version"], 2);
    assert_ne!(written["edition_id"], active["edition_id"]);
    let archive = format!(
        "{PROFILE}?edition_id={}",
        active["edition_id"].as_str().ok_or("ID")?
    );
    let (_, state) = hub.request_admin(Method::GET, &archive, None).await?;
    assert_eq!(state["edition"]["archive_expires_at_ms"], 2_592_002_500_i64);
    assert_eq!(state["active_edition_id"], written["edition_id"]);
    let mut stale = disable;
    stale["access_revision"] = written["access_revision"].clone();
    assert_conflict(
        hub.request_admin(Method::POST, DISABLE, Some(stale))
            .await?,
    );
    assert!(matches!(signals.try_recv(), Err(TryRecvError::Empty)));
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn plan_and_publish_bound_the_full_edition_after_expanding_defaults() -> TestResult {
    use efferian_protocol::MAX_API_BODY_BYTES;

    let (hub, _) = fixture(Config::default()).await?;
    let tool = staged(&hub, &script("v1")).await?;
    let before = counts(&hub).await?;
    let mut source = composition(&tool, &["first"]);
    source["ordered_bindings"][0]["description_override"] = json!("x");
    let small = review(&hub, &source).await?;
    let room = MAX_API_BODY_BYTES - serde_json::to_vec(&small["publication"])?.len();
    source["ordered_bindings"][0]["description_override"] = json!("x".repeat(room + 1));
    let exact = review(&hub, &source).await?;
    assert_eq!(
        serde_json::to_vec(&exact["publication"])?.len(),
        MAX_API_BODY_BYTES
    );

    let mut oversized = exact["publication"].clone();
    oversized["ordered_bindings"][0]
        .as_object_mut()
        .ok_or("binding")?
        .remove("inline_wait_ms");
    for (route, mut body) in [(REVIEW, source), (PUBLISH, oversized)] {
        body["ordered_bindings"][0]["description_override"] = json!("x".repeat(room + 2));
        assert!(serde_json::to_vec(&body)?.len() < MAX_API_BODY_BYTES);
        let (status, error) = hub.request_admin(Method::POST, route, Some(body)).await?;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(error["code"], error_codes::BODY_TOO_LARGE);
    }
    assert_eq!(before, counts(&hub).await?);
    assert_eq!(publish(&hub, &exact).await?.0, StatusCode::CREATED);
    assert_eq!(publish(&hub, &exact).await?.0, StatusCode::OK);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_new_revision_cannot_retarget_pending_work_and_a_revoked_token_cannot_replay_it()
-> TestResult {
    let (hub, _) = fixture(Config::default()).await?;
    let tool = staged(&hub, &script("v1")).await?;
    let plan = review(&hub, &composition(&tool, &["first"])).await?;
    let changed = script("v2");
    let (status, data) = after_mutation(&hub, publish(&hub, &plan), staged(&hub, &changed)).await?;
    assert_eq!(status, StatusCode::CREATED, "{data}");
    let (_, active) = hub.request_admin(Method::GET, PROFILE, None).await?;
    assert_eq!(active["edition"]["ordered_bindings"][0]["tool_version"], 1);
    let before = counts(&hub).await?;
    assert_eq!(before[1], 2);
    let revoke = hub.write(|conn| {
        conn.execute("UPDATE auth_tokens SET revoked_at_ms = 1000", [])?;
        Ok(())
    });
    let (status, problem) = after_mutation(&hub, publish(&hub, &plan), revoke).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{problem}");
    assert_eq!(problem["code"], error_codes::UNAUTHENTICATED);
    assert!(problem.get("edition_id").is_none());
    assert_eq!(counts(&hub).await?, before);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn oversized_stored_composition_fails_closed_before_a_read_or_replacement() -> TestResult {
    let (hub, _) = fixture(Config::default()).await?;
    let tool = staged(&hub, &script("v1")).await?;
    let mut source = composition(&tool, &["first"]);
    source["ordered_bindings"][0]["description_override"] = json!("private-marker");
    let initial = review(&hub, &source).await?;
    assert_eq!(publish(&hub, &initial).await?.0, StatusCode::CREATED);
    let next = composition(&tool, &["replacement"]);
    let replacement = review(&hub, &next).await?;

    // Both columns still parse and each fits separately. Their combined size
    // exceeds any accepted publication even before the enclosing metadata.
    hub.state
        .storage
        .execute_work(0, |tx| {
            tx.conn().execute(
                "UPDATE profile_editions SET bindings_json = bindings_json ||
                printf('%*s', ?1 - octet_length(bindings_json), '')",
                [efferian_protocol::MAX_API_BODY_BYTES],
            )?;
            tx.reload_catalog_usage()?;
            Ok::<_, WriteTxError<Infallible>>(())
        })
        .await?;
    let before = counts(&hub).await?;
    for (status, error) in [
        hub.request_admin(Method::GET, PROFILE, None).await?,
        hub.request_admin(Method::POST, REVIEW, Some(next)).await?,
        publish(&hub, &replacement).await?,
    ] {
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(error["code"], error_codes::INTERNAL_ERROR);
        assert!(!error.to_string().contains("private-marker"));
    }
    assert_eq!(counts(&hub).await?, before);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn replacement_must_fit_the_response_to_an_equal_retry_too() -> TestResult {
    let (hub, _) = fixture(Config::default()).await?;
    fill_blue_group(&hub).await?;
    let tool = staged(&hub, &script("v1")).await?;
    let initial = composition(&tool, &["short"]);
    let mut plan = review(&hub, &initial).await?;
    let (status, current) = publish(&hub, &plan).await?;
    assert_eq!(status, StatusCode::CREATED);
    let nodes: Vec<NodeId> = serde_json::from_value(tool["pins"]["node_ids"].clone())?;
    assert_eq!(nodes.len(), 64);
    for node in nodes {
        grant(&hub, &current, node, false).await?;
    }
    plan = review(&hub, &initial).await?;
    let before = counts(&hub).await?;
    let names: Vec<_> = (0..500).map(|i| format!("x{i:0127}")).collect();
    let names: Vec<_> = names.iter().map(String::as_str).collect();
    // The change fits. An immediate retry lists the new names on both sides
    // of each target. Their JSON plus grants and separators exceeds 8 MiB.
    let large = composition(&tool, &names);
    plan["publication"]["ordered_bindings"] = large["ordered_bindings"].clone();
    let planned = hub.request_admin(Method::POST, REVIEW, Some(large)).await?;
    let written = publish(&hub, &plan).await?;
    if written.0 == StatusCode::CREATED {
        let retry = publish(&hub, &plan).await?;
        return Err(format!(
            "oversized retry admitted: plan {}, publish {}, retry {}",
            planned.0, written.0, retry.0
        )
        .into());
    }
    for (status, problem) in [planned, written] {
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(problem["code"], error_codes::BODY_TOO_LARGE);
    }
    assert_eq!(counts(&hub).await?, before);

    let fits = review(&hub, &composition(&tool, &names[..496])).await?;
    let (first, second) = tokio::try_join!(publish(&hub, &fits), publish(&hub, &fits))?;
    let (accepted, replay) = match (first, second) {
        ((StatusCode::CREATED, stored), (StatusCode::OK, retry))
        | ((StatusCode::OK, retry), (StatusCode::CREATED, stored)) => (stored, retry),
        ((a, _), (b, _)) => {
            return Err(format!("expected one publication and one retry, got {a} and {b}").into());
        }
    };
    assert_eq!(replay["edition_id"], accepted["edition_id"]);
    assert_eq!(
        replay["impact"][0]["before"].as_array().map(Vec::len),
        Some(496)
    );
    assert_eq!(replay["impact"][0]["before"], replay["impact"][0]["after"]);
    hub.shutdown().await;
    Ok(())
}
