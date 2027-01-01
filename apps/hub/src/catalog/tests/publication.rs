use std::convert::Infallible;

use efferian_protocol::{ActorId, EditionId, Event, GrantId, ProfileId, ToolId};
use rusqlite::params;
use tokio::sync::broadcast::error::TryRecvError;
use tower_service::Service;

use super::*;
use crate::storage::{RevocationReason, WriteTxError};

const REVIEW: &str = "/v1/profiles/reports/plan";
const PUBLISH: &str = "/v1/profiles/reports/publish";
const DISABLE: &str = "/v1/profiles/reports/disable";
const PROFILE: &str = "/v1/profiles/reports";

pub(super) async fn staged_slug(hub: &TestHub, slug: &str, source: &Value) -> TestResult<Value> {
    let plan_path = format!("/v1/tools/{slug}/plan");
    let put_path = format!("/v1/tools/{slug}");
    let (status, plan) = hub
        .request_admin(Method::POST, &plan_path, Some(json!({"candidate": source})))
        .await?;
    assert_eq!(status, StatusCode::OK, "{plan}");
    let candidate = stage_request(source, &plan);
    let (status, tool) = hub
        .request_admin(Method::PUT, &put_path, Some(candidate))
        .await?;
    assert!(status.is_success(), "{tool}");
    Ok(tool)
}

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
        ("/expected/profile_id", json!(ProfileId::new())),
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
    // On version 1, an equal-content Existing retry must name v1's exact
    // edition ID; a different base edition ID is impossible at version 1.
    let (status, same) = publish(&hub, &existing).await?;
    assert_eq!(status, StatusCode::OK, "{same}");
    assert_eq!(same["edition_id"], written["edition_id"]);
    assert_eq!(counts(&hub).await?, before);
    let mut stale_base = existing.clone();
    stale_base["publication"]["expected"]["edition_id"] = json!(EditionId::new());
    assert_conflict(publish(&hub, &stale_base).await?);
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
    let (status, v2) = publish(&hub, &replacement).await?;
    assert_eq!(status, StatusCode::CREATED, "{v2}");
    let after_v2 = counts(&hub).await?;
    assert_eq!(after_v2[3], 2);
    // Once version > 1, retrying with the immediate previous v1 base edition ID
    // resolves idempotently to 200 OK unchanged with the active v2 edition ID,
    // while an unrelated/forged edition ID still conflicts with 409.
    let (status, same_v2) = publish(&hub, &replacement).await?;
    assert_eq!(status, StatusCode::OK, "{same_v2}");
    assert_eq!(same_v2["outcome"], "unchanged");
    assert_eq!(same_v2["edition_id"], v2["edition_id"]);
    assert_eq!(same_v2["version"], 2);
    assert_eq!(counts(&hub).await?, after_v2);
    let mut forged_v2 = replacement.clone();
    forged_v2["publication"]["expected"]["edition_id"] = json!(EditionId::new());
    assert_conflict(publish(&hub, &forged_v2).await?);

    // A stale Absent plan can resolve to `unchanged` only at version 1, and an
    // Existing plan can resolve to `unchanged` only against the active edition
    // or its immediate predecessor; after v1(A) -> v2(B) -> v3(A), stale
    // Absent(B) at v2, stale Absent(A) at v3, and stale Existing(E1) at v3 must
    // all conflict, while retrying plan_v3 (whose base is E2) resolves to 200.
    let comp_a = composition(&fresh, &["alpha"]);
    let comp_b = composition(&fresh, &["beta"]);
    let (status, absent_a) = hub
        .request_admin(
            Method::POST,
            "/v1/profiles/cycle/plan",
            Some(comp_a.clone()),
        )
        .await?;
    assert_eq!(status, StatusCode::OK, "{absent_a}");
    let (status, absent_b) = hub
        .request_admin(
            Method::POST,
            "/v1/profiles/cycle/plan",
            Some(comp_b.clone()),
        )
        .await?;
    assert_eq!(status, StatusCode::OK, "{absent_b}");
    let (status, cycle_v1) = hub
        .request_admin(
            Method::POST,
            "/v1/profiles/cycle/publish",
            Some(absent_a["publication"].clone()),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{cycle_v1}");
    let (status, plan_v1_existing_a) = hub
        .request_admin(
            Method::POST,
            "/v1/profiles/cycle/plan",
            Some(comp_a.clone()),
        )
        .await?;
    assert_eq!(status, StatusCode::OK, "{plan_v1_existing_a}");
    // Repeated Absent publish at version 1 succeeds as unchanged.
    let (status, cycle_v1_retry) = hub
        .request_admin(
            Method::POST,
            "/v1/profiles/cycle/publish",
            Some(absent_a["publication"].clone()),
        )
        .await?;
    assert_eq!(status, StatusCode::OK, "{cycle_v1_retry}");
    assert_eq!(cycle_v1_retry["outcome"], "unchanged");
    assert_eq!(cycle_v1_retry["version"], 1);
    assert_eq!(cycle_v1_retry["edition_id"], cycle_v1["edition_id"]);
    // Advance cycle to v2(B): stale Absent(B) at version 2 must conflict.
    let (status, plan_v2) = hub
        .request_admin(Method::POST, "/v1/profiles/cycle/plan", Some(comp_b))
        .await?;
    assert_eq!(status, StatusCode::OK, "{plan_v2}");
    let (status, cycle_v2) = hub
        .request_admin(
            Method::POST,
            "/v1/profiles/cycle/publish",
            Some(plan_v2["publication"].clone()),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{cycle_v2}");
    assert_eq!(cycle_v2["version"], 2);
    assert_conflict(
        hub.request_admin(
            Method::POST,
            "/v1/profiles/cycle/publish",
            Some(absent_b["publication"].clone()),
        )
        .await?,
    );
    // Advance cycle to v3(A): stale Absent(A) and stale Existing(E1) must
    // conflict, while retrying plan_v3 (immediate predecessor E2) succeeds.
    let (status, plan_v3) = hub
        .request_admin(Method::POST, "/v1/profiles/cycle/plan", Some(comp_a))
        .await?;
    assert_eq!(status, StatusCode::OK, "{plan_v3}");
    let (status, cycle_v3) = hub
        .request_admin(
            Method::POST,
            "/v1/profiles/cycle/publish",
            Some(plan_v3["publication"].clone()),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{cycle_v3}");
    assert_eq!(cycle_v3["version"], 3);
    for stale in [&absent_a, &plan_v1_existing_a] {
        assert_conflict(
            hub.request_admin(
                Method::POST,
                "/v1/profiles/cycle/publish",
                Some(stale["publication"].clone()),
            )
            .await?,
        );
    }
    let (status, cycle_v3_retry) = hub
        .request_admin(
            Method::POST,
            "/v1/profiles/cycle/publish",
            Some(plan_v3["publication"].clone()),
        )
        .await?;
    assert_eq!(status, StatusCode::OK, "{cycle_v3_retry}");
    assert_eq!(cycle_v3_retry["outcome"], "unchanged");
    assert_eq!(cycle_v3_retry["edition_id"], cycle_v3["edition_id"]);
    assert_eq!(cycle_v3_retry["version"], 3);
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
    // Even with the latest access_revision, Absent cannot match a v1 profile
    // that already has grants.
    let mut absent_with_grants = initial.clone();
    absent_with_grants["publication"]["access_revision"] = json!(counts(&hub).await?[8]);
    assert_conflict(publish(&hub, &absent_with_grants).await?);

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
    // Once a grant is pinned to v2, retrying the v1->v2 plan even with the
    // updated access_revision must conflict instead of returning an Edition(v2) grant.
    grant(&hub, &written, a, true).await?;
    let mut stale_base_with_v2_pin = changed.clone();
    stale_base_with_v2_pin["publication"]["access_revision"] = json!(counts(&hub).await?[8]);
    assert_conflict(publish(&hub, &stale_base_with_v2_pin).await?);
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
        reopened["publication"]["expected"]["edition_id"],
        active["edition_id"]
    );
    assert_eq!(reopened["diff"]["disabled_at_ms"], 2500);
    assert_eq!(reopened["diff"]["bindings"][0]["before"], Value::Null);
    hub.clock.set(10_000);
    let (status, written) = publish(&hub, &reopened).await?;
    assert_eq!(status, StatusCode::CREATED, "{written}");
    assert_eq!(written["version"], 2);
    assert_ne!(written["edition_id"], active["edition_id"]);
    // Retrying the reopen plan (whose base is the disabled v1 edition_id)
    // resolves idempotently to 200 OK unchanged with v2.
    let (status, reopened_retry) = publish(&hub, &reopened).await?;
    assert_eq!(status, StatusCode::OK, "{reopened_retry}");
    assert_eq!(reopened_retry["outcome"], "unchanged");
    assert_eq!(reopened_retry["edition_id"], written["edition_id"]);
    assert_eq!(reopened_retry["version"], 2);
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

#[tokio::test]
async fn disable_preserves_live_tool_test_waiter_and_admin_event_stream_and_tombstone_blocks_publish()
-> TestResult {
    use std::num::NonZeroU64;
    use std::time::Duration;

    use efferian_protocol::{
        BridgeMessage, BridgeReceiver, ExecuteResPayload, RequestId, RequestKey, Target,
        TerminalExecutionState, decode_bridge_frame, encode_execute_res_frame,
    };

    use crate::{
        execution::results::apply_node_result,
        storage::{InvokeResource, InvokeWrite},
    };

    let (hub, node) = fixture(Config::default()).await?;
    let tool = staged(&hub, &script("v1")).await?;
    let initial = review(&hub, &composition(&tool, &["first"])).await?;
    let (status, active) = publish(&hub, &initial).await?;
    assert_eq!(status, StatusCode::CREATED, "{active}");

    // Mark the enrolled node active (session_epoch = 1) and admit an active tool_test
    // execution through DbActor so a real live waiter exists, plus a live admin event stream.
    hub.write(move |conn| {
        conn.execute(
            "UPDATE nodes SET session_epoch = 1, last_connected_at_ms = 1000 WHERE node_id = ?1",
            [node.to_string()],
        )?;
        Ok(())
    })
    .await?;
    let tool_id: ToolId = serde_json::from_value(tool["tool_id"].clone())?;
    let admin = hub.admin_id;
    let token_id = hub
        .state
        .storage
        .read_snapshot(move |conn| {
            conn.query_row(
                "SELECT token_id FROM auth_tokens WHERE principal_id = ?1 LIMIT 1",
                [admin.to_string()],
                |row| crate::storage::id::<efferian_protocol::TokenId>(row, 0),
            )
            .map_err(StorageError::from)
        })
        .await?;
    let request_key = RequestKey {
        origin_history_id: *hub.state.storage.history_id(),
        caller_principal_id: admin,
        request_id: RequestId::new(),
    };
    let invoked = hub
        .state
        .storage
        .invoke(InvokeWrite {
            key: request_key,
            token: token_id,
            resource: InvokeResource::ToolTest {
                tool_id,
                tool_version: NonZeroU64::MIN,
            },
            public_name: "summary".to_owned(),
            target: Target::Node { node_id: node },
            node_epoch: Some(1),
            binding_ref: None,
            arguments: Default::default(),
            credential: None,
            deadline_at_ms: 60_000,
        })
        .await?;
    let execution_id = invoked.execution_id;
    let waiter = invoked.waiter.ok_or("missing active tool_test waiter")?;

    // Open a real HTTP long-poll on the active tool_test execution and wait until
    // detail::wait has acquired its waiter permit (meaning both RevocationWatch
    // and Waiter are subscribed inside the live select! loop).
    let poll_path = format!("/v1/executions/{execution_id}?wait_ms=25000");
    let mut long_poll = Box::pin(hub.request_admin(Method::GET, &poll_path, None));
    let max_waiters = hub.state.config.max_concurrent_waiters;
    tokio::select! {
        res = &mut long_poll => return Err(format!("long-poll finished prematurely: {res:?}").into()),
        res = tokio::time::timeout(Duration::from_secs(3), async {
            while max_waiters - hub.state.waiters.available_permits() < 1 {
                tokio::task::yield_now().await;
            }
        }) => res?,
    }

    // Open /v1/events/stream and drain all initial catch-up NDJSON frames up to
    // latest_seq so the stream is parked on live events + RevocationWatch.
    let latest_seq: u64 = hub
        .state
        .storage
        .read_snapshot(|conn| {
            conn.query_row("SELECT COALESCE(MAX(seq), 0) FROM events", [], |row| {
                row.get(0)
            })
            .map_err(StorageError::from)
        })
        .await?;
    assert!(latest_seq >= 1);
    let req = axum::http::Request::builder()
        .method(Method::GET)
        .uri("/v1/events/stream")
        .header("host", "localhost:8080")
        .header("authorization", format!("Bearer {}", hub.admin_token))
        .header(
            efferian_protocol::HEADER_CONTRACT_VERSION,
            efferian_protocol::API_CONTRACT_VERSION.to_string(),
        )
        .header(
            efferian_protocol::HEADER_HUB_ID,
            hub.state.storage.hub_id().to_string(),
        )
        .body(axum::body::Body::empty())?;
    let stream_resp = hub.router.clone().call(req).await?;
    assert_eq!(stream_resp.status(), StatusCode::OK);
    let mut body_stream = stream_resp.into_body();
    let mut seen_seq = 0_u64;
    while seen_seq < latest_seq {
        let frame = tokio::time::timeout(
            Duration::from_secs(3),
            http_body_util::BodyExt::frame(&mut body_stream),
        )
        .await?
        .ok_or("event stream closed during initial catch-up")??;
        let data = frame
            .into_data()
            .map_err(|_| "expected data frame in event stream")?;
        let parsed: Value = serde_json::from_slice(&data)?;
        seen_seq = parsed["event"]["seq"].as_u64().ok_or("missing event seq")?;
    }

    // Disable the profile: neither the live HTTP tool_test long-poll nor the live
    // admin event stream may terminate because of ProfileDisabled.
    let disable_req = json!({
        "profile_id": active["profile_id"],
        "edition_id": active["edition_id"],
        "access_revision": active["access_revision"],
    });
    let (status, _) = hub
        .request_admin(Method::POST, DISABLE, Some(disable_req.clone()))
        .await?;
    assert_eq!(status, StatusCode::OK);

    // Re-publish edition 2 to emit a new post-disable event and assert the SAME
    // open /v1/events/stream delivers it intact.
    let reopened = review(&hub, &composition(&tool, &["second"])).await?;
    let (status, ed2) = publish(&hub, &reopened).await?;
    assert_eq!(status, StatusCode::CREATED, "{ed2}");
    let post_disable_frame = tokio::time::timeout(
        Duration::from_secs(3),
        http_body_util::BodyExt::frame(&mut body_stream),
    )
    .await?
    .ok_or("admin event stream closed after profile disable")??;
    let post_disable_data = post_disable_frame
        .into_data()
        .map_err(|_| "expected data frame after profile disable")?;
    let post_disable_json: Value = serde_json::from_slice(&post_disable_data)?;
    assert!(
        post_disable_json["event"]["seq"]
            .as_u64()
            .is_some_and(|seq| seq > latest_seq),
        "expected new event after profile disable, got {post_disable_json}"
    );
    assert_eq!(post_disable_json["event"]["kind"], "profile.published");
    assert_eq!(
        post_disable_json["event"]["aggregate_id"],
        ed2["profile_id"]
    );
    drop(body_stream);

    // Confirm the HTTP tool_test long-poll remained parked past ProfileDisabled,
    // then complete the execution and verify the long-poll wakes with Succeeded.
    assert!(
        !waiter.has_changed()?,
        "tool_test waiter must stay open and unchanged after profile disable"
    );
    assert_eq!(max_waiters - hub.state.waiters.available_permits(), 1);
    assert!(
        futures_util::poll!(long_poll.as_mut()).is_pending(),
        "HTTP tool_test long-poll must stay parked after ProfileDisabled"
    );
    let receipt = ExecuteResPayload {
        execution_id,
        request_key,
        state: TerminalExecutionState::Succeeded,
        effect_may_have_occurred: true,
        exit_code: Some(0),
        http_status: None,
        error_code: None,
        error_message: None,
        stdout_b64: None,
        stderr_b64: None,
        truncated: false,
        stdout_truncated: false,
        stderr_truncated: false,
        body_truncation_reason: None,
        loss_reason: None,
        finished_at_ms: 2_000,
    };
    let encoded = encode_execute_res_frame(1, &receipt, Some(br#"{"ok":true}"#), None)?;
    let BridgeMessage::ExecuteRes(decoded) =
        decode_bridge_frame(&encoded, BridgeReceiver::Hub)?.message
    else {
        return Err("expected ExecuteRes".into());
    };
    apply_node_result(
        &hub.state.storage,
        &hub.state.vault,
        &hub.state.cpu_offload,
        node,
        1,
        decoded,
    )
    .await?;
    let (poll_status, poll_body) =
        tokio::time::timeout(Duration::from_secs(3), long_poll).await??;
    assert_eq!(poll_status, StatusCode::OK, "{poll_body}");
    assert_eq!(poll_body["state"], "succeeded");

    // Disable edition 2, then tombstone the profile (deleted_at_ms IS NOT NULL):
    // GET -> 404, disable -> 404, publish -> 409 even when matching bytes.
    let disable_ed2 = json!({
        "profile_id": ed2["profile_id"],
        "edition_id": ed2["edition_id"],
        "access_revision": ed2["access_revision"],
    });
    assert_eq!(
        hub.request_admin(Method::POST, DISABLE, Some(disable_ed2.clone()))
            .await?
            .0,
        StatusCode::OK
    );
    let after_disable = review(&hub, &composition(&tool, &["second"])).await?;
    hub.write(|conn| {
        conn.execute("UPDATE profiles SET deleted_at_ms = 5000", [])?;
        Ok(())
    })
    .await?;
    assert_eq!(
        hub.request_admin(Method::GET, PROFILE, None).await?.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        hub.request_admin(Method::POST, DISABLE, Some(disable_ed2))
            .await?
            .0,
        StatusCode::NOT_FOUND
    );
    assert_conflict(publish(&hub, &after_disable).await?);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn corrupt_managed_definition_unsorted_nodes_missing_history_and_profile_400_paths()
-> TestResult {
    use efferian_protocol::{
        AccountId, DiscoveredUpstreamTool, UpstreamId, canonical_json_bytes, sha256_hex,
    };

    let mut config = Config::default();
    config.max_runtime_ms = 10_000;
    let (hub, node1) = fixture(config).await?;
    let node2 = enroll(&hub, "worker-2", "green").await?;
    let mut nodes_sorted = [node1, node2];
    nodes_sorted.sort();
    let valid_tool = staged_slug(
        &hub,
        "good",
        &json!({
            "kind": "managed",
            "definition": {
                "description": "Valid",
                "input_schema": {"type": "object"},
                "spec": {
                    "kind": "command", "program": "/bin/echo", "cwd": "/work", "io": "text",
                    "args": [], "env": {},
                    "target_selector": {"kind": "fixed", "node_ids": [nodes_sorted[0], nodes_sorted[1]]},
                    "runtime_ms": 1_000, "max_output_bytes": 1024,
                }
            },
            "example": {},
        }),
    )
    .await?;

    // 1. Structural profile plan violations return 400 invalid_input with exact JSON pointers.
    let dup_account = AccountId::new();
    for (body, expected_path) in [
        (
            composition(&valid_tool, &["efferian_search"]),
            "/ordered_bindings/0/public_name",
        ),
        (
            json!({
                "discovery_mode": "curated",
                "ordered_bindings": [{
                    "public_name": "run",
                    "execution_mode": "async",
                    "inline_wait_ms": 5000,
                    "tool_id": valid_tool["tool_id"],
                    "tool_version": valid_tool["tool_version"],
                    "definition_digest": valid_tool["definition_digest"],
                }],
                "dependencies": {"static_accounts": [], "selected_upstreams": []},
            }),
            "/ordered_bindings/0/inline_wait_ms",
        ),
        (
            json!({
                "discovery_mode": "curated",
                "ordered_bindings": [],
                "dependencies": {"static_accounts": [], "selected_upstreams": []},
            }),
            "/ordered_bindings",
        ),
        (
            json!({
                "discovery_mode": "curated",
                "ordered_bindings": [{
                    "public_name": "run",
                    "execution_mode": "auto",
                    "tool_id": valid_tool["tool_id"],
                    "tool_version": valid_tool["tool_version"],
                    "definition_digest": valid_tool["definition_digest"],
                }],
                "dependencies": {
                    "static_accounts": [
                        {"account_id": dup_account, "secret_version": 1},
                        {"account_id": dup_account, "secret_version": 1},
                    ],
                    "selected_upstreams": [],
                },
            }),
            "/dependencies/static_accounts/1",
        ),
    ] {
        let (status, problem) = hub.request_admin(Method::POST, REVIEW, Some(body)).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
        assert_eq!(problem["code"], error_codes::INVALID_INPUT);
        assert_eq!(problem["extensions"]["path"], expected_path, "{problem}");
    }

    // 2. Live hub max_runtime_ms drift on a structurally valid managed revision -> 409,
    //    whereas corrupt managed structure (relative cwd) and unsorted Fixed.node_ids -> 500.
    let plan_before_corrupt = review(&hub, &composition(&valid_tool, &["run"])).await?;
    let mut stored_def: Value = hub
        .state
        .storage
        .read_snapshot({
            let tid = valid_tool["tool_id"].as_str().ok_or("tool_id")?.to_owned();
            move |conn| {
                let raw: String = conn.query_row(
                    "SELECT definition_json FROM tool_revisions WHERE tool_id = ?1 AND version = 1",
                    [tid],
                    |r| r.get(0),
                )?;
                serde_json::from_str(&raw).map_err(|_| StorageError::InvalidDatabase("bad json"))
            }
        })
        .await?;

    async fn overwrite_revision(hub: &TestHub, tid: &str, def: &Value) -> TestResult<String> {
        let raw = String::from_utf8(canonical_json_bytes(def)?)?;
        let digest = sha256_hex(raw.as_bytes());
        let tid = tid.to_owned();
        let stored_digest = digest.clone();
        hub.write(move |conn| {
            conn.execute(
                "UPDATE tool_revisions SET definition_json = ?1, definition_digest = ?2
                 WHERE tool_id = ?3 AND version = 1",
                params![raw, stored_digest, tid],
            )?;
            Ok(())
        })
        .await?;
        Ok(digest)
    }
    let good_tid = valid_tool["tool_id"].as_str().ok_or("tool_id")?.to_owned();

    // 2a. Live policy drift: runtime_ms = 15_000 (> hub.max_runtime_ms = 10_000, <= protocol max) -> 409.
    let mut drifted = stored_def.clone();
    drifted["spec"]["runtime_ms"] = json!(15_000);
    let drifted_digest = overwrite_revision(&hub, &good_tid, &drifted).await?;
    let mut drifted_tool = valid_tool.clone();
    drifted_tool["definition_digest"] = json!(drifted_digest);
    assert_conflict(
        hub.request_admin(
            Method::POST,
            REVIEW,
            Some(composition(&drifted_tool, &["run"])),
        )
        .await?,
    );

    // 2b. Unsorted Fixed.node_ids in stored definition_json -> 500 internal_error.
    let mut unsorted = stored_def.clone();
    unsorted["spec"]["target_selector"]["node_ids"] = json!([nodes_sorted[1], nodes_sorted[0]]);
    let unsorted_digest = overwrite_revision(&hub, &good_tid, &unsorted).await?;
    let mut unsorted_tool = valid_tool.clone();
    unsorted_tool["definition_digest"] = json!(unsorted_digest);
    let (status, problem) = hub
        .request_admin(
            Method::POST,
            REVIEW,
            Some(composition(&unsorted_tool, &["run"])),
        )
        .await?;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{problem}");
    assert_eq!(problem["code"], error_codes::INTERNAL_ERROR);

    // 2c. Corrupt managed definition_json (relative cwd) with matching digest -> 500 on BOTH plan and publish.
    stored_def["spec"]["cwd"] = json!("relative/path");
    let bad_digest = overwrite_revision(&hub, &good_tid, &stored_def).await?;
    let mut bad_tool = valid_tool.clone();
    bad_tool["definition_digest"] = json!(bad_digest);
    let (status, problem) = hub
        .request_admin(Method::POST, REVIEW, Some(composition(&bad_tool, &["run"])))
        .await?;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{problem}");
    assert_eq!(problem["code"], error_codes::INTERNAL_ERROR);
    let mut bad_pub = plan_before_corrupt.clone();
    bad_pub["publication"]["ordered_bindings"][0]["definition_digest"] = json!(bad_digest);
    let (status, problem) = publish(&hub, &bad_pub).await?;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{problem}");
    assert_eq!(problem["code"], error_codes::INTERNAL_ERROR);

    // 3. Missing historical tool_revision on previous edition -> 500 internal_error.
    let clean1 = staged_slug(&hub, "clean1", &script("v1")).await?;
    let clean2 = staged_slug(&hub, "clean2", &script("v2")).await?;
    let ed1_plan = review(&hub, &composition(&clean1, &["one"])).await?;
    assert_eq!(publish(&hub, &ed1_plan).await?.0, StatusCode::CREATED);
    let clean1_tid = clean1["tool_id"]
        .as_str()
        .ok_or("clean1 tool_id")?
        .to_owned();
    hub.write(move |conn| {
        conn.execute(
            "DELETE FROM tool_revisions WHERE tool_id = ?1 AND version = 1",
            [clean1_tid],
        )?;
        Ok(())
    })
    .await?;
    let (status, problem) = hub
        .request_admin(Method::POST, REVIEW, Some(composition(&clean2, &["two"])))
        .await?;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{problem}");
    assert_eq!(problem["code"], error_codes::INTERNAL_ERROR);

    // 4. Missing historical upstream referenced by previous edition -> 500 internal_error.
    let (status, up) = hub
        .request_admin(
            Method::PUT,
            "/v1/upstreams/ci",
            Some(json!({
                "expected": {"kind": "absent"},
                "registration_mode": "streamable_http",
                "url": "https://ci.example/mcp",
                "context_approved": true,
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{up}");
    let upstream_id: UpstreamId = serde_json::from_value(up["upstream"]["upstream_id"].clone())?;
    let method = DiscoveredUpstreamTool {
        name: "jobs".into(),
        description: None,
        input_schema: json!({"type": "object"}),
        output_schema: None,
        annotations: None,
    };
    let raw_catalog = String::from_utf8(canonical_json_bytes(&json!([method]))?)?;
    hub.write(move |conn| {
        conn.execute(
            "UPDATE upstreams SET discovered_at_ms = 1000, discovery_revision = 1,
             discovered_tools_json = ?1 WHERE slug = 'ci'",
            [raw_catalog],
        )?;
        Ok(())
    })
    .await?;
    let up_tool = staged_slug(
        &hub,
        "up_hist",
        &json!({
            "kind": "upstream",
            "contract_digest": method.contract_digest()?,
            "definition": {
                "spec": {
                    "kind": "upstream_ref",
                    "upstream_id": upstream_id,
                    "upstream_tool_name": "jobs",
                    "account_mode": "none",
                    "runtime_ms": 1000,
                }
            }
        }),
    )
    .await?;
    let mut up_comp = composition(&up_tool, &["jobs"]);
    up_comp["dependencies"]["selected_upstreams"] = json!([{
        "upstream_id": upstream_id,
        "contract_digest": method.contract_digest()?,
    }]);
    let (status, up_plan) = hub
        .request_admin(Method::POST, "/v1/profiles/other/plan", Some(up_comp))
        .await?;
    assert_eq!(status, StatusCode::OK, "{up_plan}");
    let (status, _) = hub
        .request_admin(
            Method::POST,
            "/v1/profiles/other/publish",
            Some(up_plan["publication"].clone()),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED);
    // Simulate external DB corruption removing the FK-referenced upstream row.
    let db_path = hub._dir.join("state").join("hub.sqlite3");
    let raw_conn = rusqlite::Connection::open(db_path)?;
    raw_conn.busy_timeout(std::time::Duration::from_secs(5))?;
    raw_conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
    raw_conn.execute(
        "DELETE FROM upstreams WHERE upstream_id = ?1",
        [upstream_id.to_string()],
    )?;
    drop(raw_conn);
    let (status, problem) = hub
        .request_admin(
            Method::POST,
            "/v1/profiles/other/plan",
            Some(composition(&clean2, &["two"])),
        )
        .await?;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{problem}");
    assert_eq!(problem["code"], error_codes::INTERNAL_ERROR);

    // 4b. Missing FK-referenced upstream row when ALSO referenced in the current plan -> 500 (not 409).
    let mut up_comp_again = composition(&up_tool, &["jobs"]);
    up_comp_again["dependencies"]["selected_upstreams"] = json!([{
        "upstream_id": upstream_id,
        "contract_digest": method.contract_digest()?,
    }]);
    let (status, problem) = hub
        .request_admin(Method::POST, "/v1/profiles/other/plan", Some(up_comp_again))
        .await?;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{problem}");
    assert_eq!(problem["code"], error_codes::INTERNAL_ERROR);

    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn stale_digest_on_active_tool_returns_409_while_historical_and_upstream_corruption_returns_500()
-> TestResult {
    use efferian_protocol::{DiscoveredUpstreamTool, UpstreamId, canonical_json_bytes};

    let (hub, node) = fixture(Config::default()).await?;
    let tool = staged(&hub, &script("v1")).await?;
    let plan1 = review(&hub, &composition(&tool, &["first"])).await?;
    let (status, ed1) = publish(&hub, &plan1).await?;
    assert_eq!(status, StatusCode::CREATED, "{ed1}");

    // Seed a grant so publish_profile also loads `previous` revisions (!groups.is_empty()).
    let grant_id = GrantId::new();
    let profile_str = ed1["profile_id"].as_str().ok_or("profile_id")?.to_owned();
    let admin = hub.admin_id;
    hub.state
        .storage
        .execute_work(512, move |tx| {
            tx.conn().execute(
                "INSERT INTO grants(grant_id, principal_id, profile_id, edition_id, follow,
                    node_id, capability, created_by, created_at_ms)
                 VALUES (?1, ?2, ?3, NULL, 1, ?4, 'invoke', ?2, 0)",
                params![
                    grant_id.to_string(),
                    admin.to_string(),
                    profile_str,
                    node.to_string()
                ],
            )?;
            tx.bump_access_revision()?;
            tx.reload_catalog_usage()?;
            Ok::<_, WriteTxError<Infallible>>(())
        })
        .await?;

    // 1. Healthy DB: client sends active `(tool_id, version)` with stale `definition_digest`
    //    to BOTH `plan` and `publish` (with grants) -> MUST return 409, never 500!
    let mut stale_tool = tool.clone();
    stale_tool["definition_digest"] = json!("f".repeat(64));
    assert_conflict(
        hub.request_admin(
            Method::POST,
            REVIEW,
            Some(composition(&stale_tool, &["first"])),
        )
        .await?,
    );
    let mut stale_pub = review(&hub, &composition(&tool, &["second"])).await?;
    stale_pub["publication"]["ordered_bindings"][0]["definition_digest"] = json!("f".repeat(64));
    assert_conflict(publish(&hub, &stale_pub).await?);

    // 2. Corrupt persisted `profile_editions.bindings_json` digest matching client's digest -> 500.
    let mut bad_bindings = plan1["publication"]["ordered_bindings"].clone();
    bad_bindings[0]["definition_digest"] = json!("f".repeat(64));
    let bad_bindings_raw = String::from_utf8(canonical_json_bytes(&bad_bindings)?)?;
    let ed1_str = ed1["edition_id"].as_str().ok_or("edition_id")?.to_owned();
    hub.write(move |conn| {
        conn.execute(
            "UPDATE profile_editions SET bindings_json = ?1 WHERE edition_id = ?2",
            params![bad_bindings_raw, ed1_str],
        )?;
        Ok(())
    })
    .await?;
    let (status, problem) = hub
        .request_admin(
            Method::POST,
            REVIEW,
            Some(composition(&stale_tool, &["first"])),
        )
        .await?;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{problem}");
    assert_eq!(problem["code"], error_codes::INTERNAL_ERROR);

    // 3. Missing `tool_revisions` row referenced by active edition AND repeated in plan -> 500.
    let tid = tool["tool_id"].as_str().ok_or("tool_id")?.to_owned();
    hub.write(move |conn| {
        conn.execute(
            "DELETE FROM tool_revisions WHERE tool_id = ?1 AND version = 1",
            [tid],
        )?;
        Ok(())
    })
    .await?;
    let (status, problem) = hub
        .request_admin(Method::POST, REVIEW, Some(composition(&tool, &["first"])))
        .await?;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{problem}");
    assert_eq!(problem["code"], error_codes::INTERNAL_ERROR);

    // 4. Syntactically corrupt `upstreams.url` (`ftp://bad/mcp`) -> 500 on BOTH plan and publish.
    let (status, up) = hub
        .request_admin(
            Method::PUT,
            "/v1/upstreams/ci",
            Some(json!({
                "expected": {"kind": "absent"},
                "registration_mode": "streamable_http",
                "url": "https://ci.example/mcp",
                "context_approved": true,
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{up}");
    let upstream_id: UpstreamId = serde_json::from_value(up["upstream"]["upstream_id"].clone())?;
    let method = DiscoveredUpstreamTool {
        name: "jobs".into(),
        description: None,
        input_schema: json!({"type": "object"}),
        output_schema: None,
        annotations: None,
    };
    let raw_catalog = String::from_utf8(canonical_json_bytes(&json!([method]))?)?;
    hub.write(move |conn| {
        conn.execute(
            "UPDATE upstreams SET discovered_at_ms = 1000, discovery_revision = 1,
             discovered_tools_json = ?1 WHERE slug = 'ci'",
            [raw_catalog],
        )?;
        Ok(())
    })
    .await?;
    let up_tool = staged_slug(
        &hub,
        "up_corrupt",
        &json!({
            "kind": "upstream",
            "contract_digest": method.contract_digest()?,
            "definition": {
                "spec": {
                    "kind": "upstream_ref",
                    "upstream_id": upstream_id,
                    "upstream_tool_name": "jobs",
                    "account_mode": "none",
                    "runtime_ms": 1000,
                }
            }
        }),
    )
    .await?;
    let mut up_comp = composition(&up_tool, &["jobs"]);
    up_comp["dependencies"]["selected_upstreams"] = json!([{
        "upstream_id": upstream_id,
        "contract_digest": method.contract_digest()?,
    }]);
    let (status, up_plan) = hub
        .request_admin(
            Method::POST,
            "/v1/profiles/up_check/plan",
            Some(up_comp.clone()),
        )
        .await?;
    assert_eq!(status, StatusCode::OK, "{up_plan}");

    let original_discovered = String::from_utf8(canonical_json_bytes(&json!([method]))?)?;
    let percent_oversized_url = format!("https://ci.example/{}", "é".repeat(25_000));
    let disallowed_ip_oversized_url = format!("http://127.0.0.1/{}", "é".repeat(25_000));
    let insecure_http_oversized_url = format!("http://ci.example/{}", "é".repeat(25_000));
    let raw_oversized_url = format!("https://ci.example/{}", "a".repeat(70_000));
    for (label, url, approved, disabled, headers, discovered) in [
        (
            "bad scheme while active",
            "ftp://bad/mcp",
            true,
            None,
            "{}",
            original_discovered.as_str(),
        ),
        (
            "bad scheme while unapproved and disabled",
            "ftp://bad/mcp",
            false,
            Some(1_i64),
            "{}",
            original_discovered.as_str(),
        ),
        (
            "percent-encoded oversized url",
            percent_oversized_url.as_str(),
            true,
            None,
            "{}",
            original_discovered.as_str(),
        ),
        (
            "percent-encoded oversized url on disallowed ip (cold branch)",
            disallowed_ip_oversized_url.as_str(),
            true,
            None,
            "{}",
            original_discovered.as_str(),
        ),
        (
            "percent-encoded oversized url on insecure http (cold branch)",
            insecure_http_oversized_url.as_str(),
            true,
            None,
            "{}",
            original_discovered.as_str(),
        ),
        (
            "raw oversized url",
            raw_oversized_url.as_str(),
            false,
            None,
            "{}",
            original_discovered.as_str(),
        ),
        (
            "corrupt headers_template_json on both plan and publish",
            "https://ci.example/mcp",
            true,
            None,
            "{bad",
            original_discovered.as_str(),
        ),
        (
            "corrupt discovered_tools_json while unapproved",
            "https://ci.example/mcp",
            false,
            None,
            "{}",
            "{bad",
        ),
    ] {
        let (url, headers, discovered) =
            (url.to_owned(), headers.to_owned(), discovered.to_owned());
        hub.write(move |conn| {
            conn.execute(
                "UPDATE upstreams SET url = ?1, context_approved = ?2, disabled_at_ms = ?3,
                        headers_template_json = ?4, discovered_tools_json = ?5
                 WHERE slug = 'ci'",
                params![url, approved, disabled, headers, discovered],
            )?;
            Ok(())
        })
        .await?;
        let (status, problem) = hub
            .request_admin(
                Method::POST,
                "/v1/profiles/up_check/plan",
                Some(up_comp.clone()),
            )
            .await?;
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{label}: {problem}"
        );
        assert_eq!(problem["code"], error_codes::INTERNAL_ERROR, "{label}");
        let (status, problem) = hub
            .request_admin(
                Method::POST,
                "/v1/profiles/up_check/publish",
                Some(up_plan["publication"].clone()),
            )
            .await?;
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{label}: {problem}"
        );
        assert_eq!(problem["code"], error_codes::INTERNAL_ERROR, "{label}");
    }

    // Valid policy-blocked URL (`DisallowedIp`) returns 409 revision_conflict (not 500).
    let restored = original_discovered;
    hub.write(move |conn| {
        conn.execute(
            "UPDATE upstreams SET url = 'http://127.0.0.1/mcp', context_approved = 1,
                    disabled_at_ms = NULL, headers_template_json = '{}',
                    discovered_tools_json = ?1
             WHERE slug = 'ci'",
            [restored],
        )?;
        Ok(())
    })
    .await?;
    let (status, problem) = hub
        .request_admin(Method::POST, "/v1/profiles/up_check/plan", Some(up_comp))
        .await?;
    assert_eq!(status, StatusCode::CONFLICT, "{problem}");
    assert_eq!(problem["code"], error_codes::REVISION_CONFLICT);

    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn purging_principal_excluded_upstream_grants_disabled_reenable_and_diff_redaction()
-> TestResult {
    use efferian_protocol::{
        DiscoveredUpstreamTool, PrincipalId, UpstreamId, canonical_json_bytes,
    };

    let (hub, node) = fixture(Config::default()).await?;

    // Register an approved upstream and seed a discovered tool.
    let (status, up) = hub
        .request_admin(
            Method::PUT,
            "/v1/upstreams/ci",
            Some(json!({
                "expected": {"kind": "absent"},
                "registration_mode": "streamable_http",
                "url": "https://ci.example/mcp?secret=hide-query",
                "headers": {"X-Secret": "hide-header"},
                "context_approved": true,
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{up}");
    let upstream_id: UpstreamId = serde_json::from_value(up["upstream"]["upstream_id"].clone())?;
    let method = DiscoveredUpstreamTool {
        name: "jobs".into(),
        description: Some("List jobs".into()),
        input_schema: json!({"type": "object"}),
        output_schema: Some(json!({"type": "object"})),
        annotations: None,
    };
    let raw_catalog = String::from_utf8(canonical_json_bytes(&json!([method]))?)?;
    hub.write(move |conn| {
        conn.execute(
            "UPDATE upstreams SET discovered_at_ms = 1000, discovery_revision = 1,
             discovered_tools_json = ?1 WHERE slug = 'ci'",
            [raw_catalog],
        )?;
        Ok(())
    })
    .await?;
    let up_candidate = json!({
        "kind": "upstream",
        "contract_digest": method.contract_digest()?,
        "definition": {
            "spec": {
                "kind": "upstream_ref",
                "upstream_id": upstream_id,
                "upstream_tool_name": "jobs",
                "account_mode": "none",
                "runtime_ms": 1000,
            }
        }
    });
    let up_tool = staged_slug(&hub, "up", &up_candidate).await?;

    // Stage Command, HTTP, and SSH tools with private args/body/headers/command to test diff redaction.
    let cmd_tool = staged_slug(
        &hub,
        "cmd",
        &json!({
            "kind": "managed",
            "definition": {
                "description": "Cmd",
                "input_schema": {"type": "object"},
                "spec": {
                    "kind": "command", "program": "/bin/echo", "cwd": "/work", "io": "text",
                    "args": [{"kind": "literal", "value": "secret-cmd-arg"}],
                    "env": {"K": {"kind": "literal", "value": "secret-env-val"}},
                    "target_selector": {"kind": "fixed", "node_ids": [node]},
                    "runtime_ms": 1000, "max_output_bytes": 1024,
                }
            },
            "example": {},
        }),
    )
    .await?;
    let http_tool = staged_slug(
        &hub,
        "http",
        &json!({
            "kind": "managed",
            "definition": {
                "description": "Http",
                "input_schema": {"type": "object"},
                "spec": {
                    "kind": "http", "method": "POST", "base_url": "https://api.example/v1",
                    "path_segments": [{"kind": "literal", "value": "items"}],
                    "query": {"q": {"kind": "literal", "value": "secret-http-query"}},
                    "headers": {"X-H": {"kind": "literal", "value": "secret-http-header"}},
                    "body": {"kind": "literal_text", "value": "secret-http-body"},
                    "target_selector": {"kind": "fixed", "node_ids": [node]},
                    "runtime_ms": 1000, "max_output_bytes": 1024,
                }
            },
            "example": {},
        }),
    )
    .await?;
    let ssh_tool = staged_slug(
        &hub,
        "ssh",
        &json!({
            "kind": "managed",
            "definition": {
                "description": "Ssh",
                "input_schema": {"type": "object"},
                "spec": {
                    "kind": "ssh", "host": "box.example", "port": 22, "user": "ops",
                    "command": "secret-ssh-cmd",
                    "args": [{"kind": "literal", "value": "secret-ssh-arg"}],
                    "known_hosts_file": "/etc/known_hosts",
                    "identity_file": "/etc/id",
                    "target_selector": {"kind": "fixed", "node_ids": [node]},
                    "runtime_ms": 1000, "max_output_bytes": 1024,
                }
            },
            "example": {},
        }),
    )
    .await?;

    // Publish edition 1 containing upstream + command + http + ssh tools.
    let mut comp = json!({
        "discovery_mode": "full",
        "ordered_bindings": [
            {"public_name": "up", "execution_mode": "auto", "tool_id": up_tool["tool_id"], "tool_version": up_tool["tool_version"], "definition_digest": up_tool["definition_digest"]},
            {"public_name": "cmd", "execution_mode": "auto", "tool_id": cmd_tool["tool_id"], "tool_version": cmd_tool["tool_version"], "definition_digest": cmd_tool["definition_digest"]},
            {"public_name": "http", "execution_mode": "auto", "tool_id": http_tool["tool_id"], "tool_version": http_tool["tool_version"], "definition_digest": http_tool["definition_digest"]},
            {"public_name": "ssh", "execution_mode": "auto", "tool_id": ssh_tool["tool_id"], "tool_version": ssh_tool["tool_version"], "definition_digest": ssh_tool["definition_digest"]},
        ],
        "dependencies": {
            "static_accounts": [],
            "selected_upstreams": [{"upstream_id": upstream_id, "contract_digest": method.contract_digest()?}],
        }
    });
    let plan1 = review(&hub, &comp).await?;
    let plan1_text = plan1.to_string();
    for secret in [
        "hide-query",
        "hide-header",
        "secret-cmd-arg",
        "secret-env-val",
        "secret-http-query",
        "secret-http-header",
        "secret-http-body",
        "secret-ssh-cmd",
        "secret-ssh-arg",
    ] {
        assert!(!plan1_text.contains(secret), "leaked {secret} in diff");
    }
    let (status, ed1) = publish(&hub, &plan1).await?;
    assert_eq!(status, StatusCode::CREATED, "{ed1}");

    // Seed: (a) Target::Upstream follow grant, (b) Target::Node pin grant,
    // (c) grant belonging to gc_purging_principal_id (must be EXCLUDED!).
    let purging = PrincipalId::new_agent();
    let up_follow = GrantId::new();
    let node_pin = GrantId::new();
    let purging_grant = GrantId::new();
    let profile_str = ed1["profile_id"].as_str().ok_or("profile_id")?.to_owned();
    let ed1_str = ed1["edition_id"].as_str().ok_or("edition_id")?.to_owned();
    let admin = hub.admin_id;
    hub.state
        .storage
        .execute_work(1024, move |tx| {
            tx.conn().execute(
                "INSERT INTO principals(principal_id, kind, name, managed_by_principal_id,
                    disabled_at_ms, created_at_ms, updated_at_ms)
                 VALUES (?1, 'agent', '~purging:agent', ?2, 1, 0, 0)",
                params![purging.to_string(), admin.to_string()],
            )?;
            tx.conn().execute(
                "UPDATE hub_meta SET gc_purging_principal_id = ?1 WHERE id = 1",
                [purging.to_string()],
            )?;
            tx.conn().execute(
                "INSERT INTO grants(grant_id, principal_id, profile_id, edition_id, follow,
                    upstream_id, capability, created_by, created_at_ms)
                 VALUES (?1, ?2, ?3, NULL, 1, ?4, 'invoke', ?2, 0)",
                params![
                    up_follow.to_string(),
                    admin.to_string(),
                    profile_str,
                    upstream_id.to_string()
                ],
            )?;
            tx.conn().execute(
                "INSERT INTO grants(grant_id, principal_id, profile_id, edition_id, follow,
                    node_id, capability, created_by, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, 0, ?5, 'invoke', ?2, 0),
                        (?6, ?7, ?3, NULL, 1, ?5, 'discover', ?2, 0)",
                params![
                    node_pin.to_string(),
                    admin.to_string(),
                    profile_str,
                    ed1_str,
                    node.to_string(),
                    purging_grant.to_string(),
                    purging.to_string(),
                ],
            )?;
            tx.bump_access_revision()?;
            tx.reload_catalog_usage()?;
            Ok::<_, WriteTxError<Infallible>>(())
        })
        .await?;

    // Verify EXPLAIN QUERY PLAN directly against the production SQL constants in
    // review::grants (both active UNION ALL and follow-only queries) with zero TEMP B-TREE.
    let (active_plan, follow_plan) = hub
        .state
        .storage
        .read_snapshot(move |conn| {
            let pid = ed1["profile_id"].as_str().unwrap_or("");
            let eid = ed1["edition_id"].as_str().unwrap_or("");
            let active_sql = format!(
                "EXPLAIN QUERY PLAN {}",
                crate::catalog::profiles::review::GRANTS_ACTIVE_SQL
            );
            let active = conn
                .prepare(&active_sql)?
                .query_map(params![pid, eid], |r| r.get::<_, String>(3))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let follow_sql = format!(
                "EXPLAIN QUERY PLAN {}",
                crate::catalog::profiles::review::GRANTS_FOLLOW_SQL
            );
            let follow = conn
                .prepare(&follow_sql)?
                .query_map(params![pid], |r| r.get::<_, String>(3))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, StorageError>((active, follow))
        })
        .await?;
    let active_joined = active_plan.join(" | ");
    assert!(
        active_joined.matches("idx_grants_edition").count() >= 2,
        "UNION ALL must use idx_grants_edition on both branches: {active_joined}"
    );
    assert!(
        !active_joined.contains("TEMP B-TREE"),
        "unexpected TEMP B-TREE in GRANTS_ACTIVE_SQL: {active_joined}"
    );
    let follow_joined = follow_plan.join(" | ");
    assert!(
        follow_joined.contains("idx_grants_edition"),
        "GRANTS_FOLLOW_SQL must use idx_grants_edition: {follow_joined}"
    );
    assert!(
        !follow_joined.contains("TEMP B-TREE"),
        "unexpected TEMP B-TREE in GRANTS_FOLLOW_SQL: {follow_joined}"
    );

    // Check Target::Upstream grant impact AND exclusion of gc_purging_principal_id.
    let next_plan = review(&hub, &comp).await?;
    let impact_str = next_plan["impact"].to_string();
    assert!(
        !impact_str.contains(&purging_grant.to_string()),
        "purging principal grant must be excluded from impact: {impact_str}"
    );
    let up_group = next_plan["impact"]
        .as_array()
        .ok_or("impact")?
        .iter()
        .find(|g| g["target"]["kind"] == "upstream")
        .ok_or("missing upstream impact group")?;
    assert_eq!(up_group["after"], json!(["up"]));
    assert_eq!(up_group["grants"][0]["grant_id"], json!(up_follow));
    assert_eq!(up_group["grants"][0]["stays_active"], true);

    // Revoke upstream context_approved, disable the profile, then re-enable with
    // ONLY managed tools (removing the unapproved upstream must succeed!).
    let (status, _) = hub
        .request_admin(
            Method::PUT,
            "/v1/upstreams/ci",
            Some(json!({
                "expected": {"kind": "existing", "upstream_id": upstream_id, "config_version": 1},
                "registration_mode": "streamable_http",
                "url": "https://ci.example/mcp?secret=hide-query",
                "headers": {"X-Secret": "hide-header"},
                "context_approved": false,
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::OK);
    let (_, cur_state) = hub.request_admin(Method::GET, PROFILE, None).await?;
    let (status, _) = hub
        .request_admin(
            Method::POST,
            DISABLE,
            Some(json!({
                "profile_id": cur_state["profile_id"],
                "edition_id": cur_state["active_edition_id"],
                "access_revision": cur_state["access_revision"],
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::OK);

    // Re-enabling a disabled profile excludes historical pin (`node_pin`), keeps
    // `follow` (`up_follow` with before=[], after=[]), and allows removing the unapproved upstream!
    comp["ordered_bindings"] = json!([comp["ordered_bindings"][1]]);
    comp["dependencies"]["selected_upstreams"] = json!([]);
    let reenable_plan = review(&hub, &comp).await?;
    let reenable_impact = reenable_plan["impact"].to_string();
    assert!(!reenable_impact.contains(&node_pin.to_string()));
    assert!(!reenable_impact.contains(&purging_grant.to_string()));
    assert!(reenable_impact.contains(&up_follow.to_string()));
    assert_eq!(publish(&hub, &reenable_plan).await?.0, StatusCode::CREATED);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn delayed_ro_to_writer_matrix_and_retry_exhaustion_overloaded() -> TestResult {
    use efferian_protocol::{DiscoveredUpstreamTool, UpstreamId, canonical_json_bytes};

    let (hub, node) = fixture(Config::default()).await?;
    let tool = staged(&hub, &script("v1")).await?;

    // Harmless mutations between RO and writer (neighbor profile publish + node heartbeat update)
    // must NOT prevent commit.
    let plan1 = review(&hub, &composition(&tool, &["first"])).await?;
    let neighbor_comp = composition(&tool, &["neighbor"]);
    let neighbor_plan = hub
        .request_admin(Method::POST, "/v1/profiles/other/plan", Some(neighbor_comp))
        .await?
        .1;
    let (status, _) = after_mutation(
        &hub,
        publish(&hub, &plan1),
        hub.request_admin(
            Method::POST,
            "/v1/profiles/other/publish",
            Some(neighbor_plan["publication"].clone()),
        ),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED);

    let plan2 = review(&hub, &composition(&tool, &["second"])).await?;
    let heartbeat = hub.write(move |conn| {
        conn.execute(
            "UPDATE nodes SET last_connected_at_ms = 9999 WHERE node_id = ?1",
            [node.to_string()],
        )?;
        Ok(())
    });
    assert_eq!(
        after_mutation(&hub, publish(&hub, &plan2), heartbeat)
            .await?
            .0,
        StatusCode::CREATED
    );

    // Harmful mutation between RO and writer: priority-lane node revoke -> 409.
    // Pause the writer, wait for publish to enqueue on the work lane (after its RO read),
    // then submit the priority-lane revoke so the actor executes revoke ahead of publish.
    let plan3 = review(&hub, &composition(&tool, &["third"])).await?;
    let revoke_path = format!("/v1/nodes/{node}/revoke");
    let (release, blocker) = pause_writer(&hub.state.storage).await?;
    let mut pub3 = Box::pin(publish(&hub, &plan3));
    tokio::select! {
        res = &mut pub3 => return Err(format!("publish finished while paused: {res:?}").into()),
        res = wait_for_queue(&hub.state.storage, 1) => res?,
    }
    let mut revoke = Box::pin(hub.request_admin(Method::POST, &revoke_path, None));
    tokio::select! {
        res = &mut revoke => return Err(format!("revoke finished while paused: {res:?}").into()),
        res = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while hub.state.storage.queued_priority_count() < 1 {
                tokio::task::yield_now().await;
            }
        }) => res?,
    }
    release.send(()).map_err(|_| "paused writer stopped")?;
    blocker.await?;
    let (revoke_status, _) = revoke.await?;
    assert_eq!(revoke_status, StatusCode::NO_CONTENT);
    assert_conflict(pub3.await?);

    // 3x consecutive discovery_revision drift between RO and writer -> 503 overloaded.
    let (status, up) = hub
        .request_admin(
            Method::PUT,
            "/v1/upstreams/ci",
            Some(json!({
                "expected": {"kind": "absent"},
                "registration_mode": "streamable_http",
                "url": "https://ci.example/mcp",
                "context_approved": true,
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{up}");
    let upstream_id: UpstreamId = serde_json::from_value(up["upstream"]["upstream_id"].clone())?;
    let jobs = DiscoveredUpstreamTool {
        name: "jobs".into(),
        description: None,
        input_schema: json!({"type": "object"}),
        output_schema: None,
        annotations: None,
    };
    let raw = String::from_utf8(canonical_json_bytes(&json!([jobs]))?)?;
    hub.write(move |conn| {
        conn.execute(
            "UPDATE upstreams SET discovered_at_ms = 1000, discovery_revision = 1,
             discovered_tools_json = ?1 WHERE slug = 'ci'",
            [raw],
        )?;
        Ok(())
    })
    .await?;
    let up_tool = staged_slug(
        &hub,
        "up_retry",
        &json!({
            "kind": "upstream",
            "contract_digest": jobs.contract_digest()?,
            "definition": {
                "spec": {
                    "kind": "upstream_ref",
                    "upstream_id": upstream_id,
                    "upstream_tool_name": "jobs",
                    "account_mode": "none",
                    "runtime_ms": 1000,
                }
            }
        }),
    )
    .await?;
    let mut up_comp = composition(&up_tool, &["up"]);
    up_comp["dependencies"]["selected_upstreams"] = json!([{
        "upstream_id": upstream_id,
        "contract_digest": jobs.contract_digest()?,
    }]);
    let up_plan = review(&hub, &up_comp).await?;
    // Hold the writer 3 consecutive times and bump discovery_revision ahead of each commit attempt.
    let storage = &hub.state.storage;
    let mut pub_fut = Box::pin(publish(&hub, &up_plan));
    for _ in 0..3 {
        let (release, anchor) = pause_writer(storage).await?;
        let mut bump = std::pin::pin!(storage.execute_work(64, |tx| {
            tx.conn().execute(
                "UPDATE upstreams SET discovery_revision = discovery_revision + 1 WHERE slug = 'ci'",
                [],
            )?;
            Ok::<_, WriteTxError<Infallible>>(())
        }));
        assert!(futures_util::poll!(bump.as_mut()).is_pending());
        tokio::select! {
            res = &mut pub_fut => return Err(format!("finished early: {res:?}").into()),
            res = wait_for_queue(storage, 2) => res?,
        }
        release.send(()).map_err(|_| "actor stopped")?;
        anchor.await?;
        bump.await?;
    }
    let (status, problem) = pub_fut.await?;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
    assert_eq!(problem["code"], error_codes::OVERLOADED);
    hub.shutdown().await;
    Ok(())
}
