use efferian_protocol::{TargetSelector, ToolDefinition, ToolId, canonical_json_sha256};

use super::*;

async fn stored(hub: &TestHub) -> TestResult<Vec<(u64, String, String, i64, i64)>> {
    Ok(hub
        .state
        .storage
        .read_snapshot(|conn| {
            let mut query = conn.prepare(
            "SELECT version, definition_digest, definition_json, created_at_ms, stage_expires_at_ms
             FROM tool_revisions ORDER BY version",
        ).map_err(StorageError::from)?;
            query
                .query_map([], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                })
                .map_err(StorageError::from)?
                .collect::<Result<_, _>>()
                .map_err(StorageError::from)
        })
        .await?)
}

#[tokio::test]
async fn writes_canonical_fixed_revisions_and_reuses_only_the_current_body() -> TestResult {
    let (hub, a) = fixture(Config::default()).await?;
    let b = enroll(&hub, "worker-b", "blue").await?;
    let mut ids = vec![b, a];
    ids.sort_unstable();
    let mut candidate = script("printf '{}'");
    let before = counts(&hub).await?;
    let first = plan(&hub, &candidate).await?;
    assert_eq!(first["pins"]["node_ids"], json!(ids));
    assert_eq!(first["proposed_version"], 1);
    assert_eq!(first["change"], "created");
    assert_eq!(
        first["summary"]["output_budget"],
        json!({"stdout_bytes":3072,"stderr_bytes":1024})
    );
    assert_eq!(counts(&hub).await?, before);

    let one = stage_request(&candidate, &first);
    let (status, created) = put(&hub, &one).await?;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created["tool_version"], 1);
    let rows = stored(&hub).await?;
    assert_eq!(rows.len(), 1);
    let (_, digest, body, created_ms, expiry) = &rows[0];
    assert_eq!(expiry - created_ms, 86_400_000);
    let saved: ToolDefinition = serde_json::from_str(body)?;
    assert_eq!(
        saved.spec.target_selector(),
        Some(&TargetSelector::Fixed {
            node_ids: ids.clone()
        })
    );
    assert_eq!(
        digest,
        &canonical_json_sha256(&serde_json::to_value(saved)?)?
    );
    assert_eq!(first["definition_digest"], *digest);
    assert_eq!(created["definition_digest"], *digest);

    // A timestamp never evicts a retained revision or renews its TTL.
    hub.clock.set(expiry + 1);
    let (status, replay) = put(&hub, &one).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replay["outcome"], "unchanged");
    assert_eq!(replay["tool_id"], created["tool_id"]);
    assert_eq!(replay["tool_version"], 1);
    candidate["example"] = json!({"item":false});
    ids.reverse();
    candidate["definition"]["spec"]["target_selector"] = json!({"kind":"fixed","node_ids":ids});
    let equal = plan(&hub, &candidate).await?;
    assert_eq!(equal["change"], "unchanged");
    assert_eq!(
        equal["summary"]["output_budget"],
        first["summary"]["output_budget"]
    );
    assert_eq!(
        put(&hub, &stage_request(&candidate, &equal)).await?.1["outcome"],
        "unchanged"
    );
    assert_eq!(stored(&hub).await?, rows);

    let mut wrong_id = stage_request(&candidate, &equal);
    wrong_id["expected"]["tool_id"] = json!(ToolId::new());
    assert_conflict(put(&hub, &wrong_id).await?);
    let mut wrong_pins = stage_request(&candidate, &equal);
    wrong_pins["pins"]["node_ids"] = json!([NodeId::new()]);
    assert_conflict(put(&hub, &wrong_pins).await?);
    let mut changed_kind = candidate.clone();
    changed_kind["definition"]["spec"] = json!({
        "kind":"command","program":"echo","cwd":"/work","args":[],"env":{},"io":"json",
        "target_selector":{"kind":"tag","tag":"blue"},"runtime_ms":10000,"max_output_bytes":4096,
    });
    assert_conflict(put(&hub, &stage_request(&changed_kind, &equal)).await?);
    assert_eq!(stored(&hub).await?, rows);
    candidate["definition"]["spec"]["cwd"] = json!("/elsewhere");
    assert_conflict(put(&hub, &stage_request(&candidate, &equal)).await?);
    let changed = stage_request(&candidate, &plan(&hub, &candidate).await?);
    let (status, changed_result) = put(&hub, &changed).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(changed_result["tool_version"], 2);
    assert_ne!(
        changed_result["definition_digest"],
        created["definition_digest"]
    );
    assert_conflict(put(&hub, &one).await?);

    // Reclaimed catalog bodies leave the last assigned number behind.
    hub.write(|conn| {
        conn.execute("DELETE FROM tool_revisions WHERE version = 2", [])?;
        Ok(())
    })
    .await?;
    let restage = plan(&hub, &candidate).await?;
    assert_eq!(restage["proposed_version"], 3);
    assert_eq!(restage["change"], "updated");
    let (status, response) = put(&hub, &stage_request(&candidate, &restage)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response["tool_version"], 3);
    hub.write(|conn| {
        conn.execute(
            "UPDATE tools SET deleted_at_ms = 10, disabled_at_ms = 10",
            [],
        )?;
        Ok(())
    })
    .await?;
    assert_conflict(put(&hub, &stage_request(&candidate, &restage)).await?);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_matching_digest_alone_cannot_replay_a_different_body() -> TestResult {
    let (hub, _) = fixture(Config::default()).await?;
    let candidate = script("first");
    let request = stage_request(&candidate, &plan(&hub, &candidate).await?);
    assert_eq!(put(&hub, &request).await?.0, StatusCode::CREATED);
    hub.write(|conn| {
        conn.execute("UPDATE tool_revisions SET definition_json = replace(definition_json, 'first', 'other')", [])?;
        Ok(())
    }).await?;
    let before = stored(&hub).await?;
    assert_conflict(put(&hub, &request).await?);
    assert_eq!(stored(&hub).await?, before);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn racing_author_updates_create_exactly_one_next_version() -> TestResult {
    let (hub, _) = fixture(Config::default()).await?;
    let initial = script("first");
    let base = plan(&hub, &initial).await?;
    let create = stage_request(&initial, &base);
    let (a, b) = tokio::try_join!(put(&hub, &create), put(&hub, &create))?;
    assert_eq!(a.1["tool_id"], b.1["tool_id"]);
    assert_eq!(a.1["tool_version"], 1);
    assert_eq!(b.1["tool_version"], 1);
    assert!(matches!(
        (a.0, b.0),
        (StatusCode::CREATED, StatusCode::OK) | (StatusCode::OK, StatusCode::CREATED)
    ));

    let a = stage_request(&script("second"), &plan(&hub, &script("second")).await?);
    let b = stage_request(&script("other"), &plan(&hub, &script("other")).await?);
    let (left, right) = tokio::try_join!(put(&hub, &a), put(&hub, &b))?;
    let (winner, loser, request) = if left.0 == StatusCode::OK {
        (left, right, a)
    } else {
        (right, left, b)
    };
    assert_conflict(loser);
    assert_eq!(winner.1["tool_version"], 2);
    assert_eq!(put(&hub, &request).await?.1["outcome"], "unchanged");
    assert_eq!(stored(&hub).await?.len(), 2);

    let same = stage_request(&script("third"), &plan(&hub, &script("third")).await?);
    let (a, b) = tokio::try_join!(put(&hub, &same), put(&hub, &same))?;
    assert_eq!(a.1["tool_version"], 3);
    assert_eq!(b.1["tool_version"], 3);
    assert_ne!(a.1["outcome"], b.1["outcome"]);
    assert_eq!(stored(&hub).await?.len(), 3);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn tag_expansion_is_checked_after_the_last_registration_in_the_batch() -> TestResult {
    let (hub, a) = fixture(Config::default()).await?;
    let candidate = script("first");
    let base = plan(&hub, &candidate).await?;
    let write = stage_request(&candidate, &base);
    let unrelated = ticket(&hub, "other", "green").await?;
    let mutation = exchange(&hub, &unrelated);
    let created = after_mutation(&hub, put(&hub, &write), mutation).await?;
    assert_eq!(created.0, StatusCode::CREATED);
    assert_eq!(created.1["pins"]["node_ids"], json!([a]));

    // A changed target set blocks even a replay of an equal definition.
    let matched = ticket(&hub, "matching", "blue").await?;
    assert_conflict(after_mutation(&hub, put(&hub, &write), exchange(&hub, &matched)).await?);
    assert_conflict(put(&hub, &write).await?);
    let mut pinned = candidate.clone();
    pinned["pinned_node_ids"] = json!([a]);
    let pinned_write = stage_request(&pinned, &base);
    let another = ticket(&hub, "another", "blue").await?;
    let replay = after_mutation(&hub, put(&hub, &pinned_write), exchange(&hub, &another)).await?;
    assert_eq!(replay.1["outcome"], "unchanged");
    assert_eq!(stored(&hub).await?.len(), 1);
    let (status, _) = hub
        .request_admin(Method::POST, &format!("/v1/nodes/{a}/revoke"), None)
        .await?;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_conflict(put(&hub, &pinned_write).await?);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn tag_expansion_stops_at_sixty_five_and_explicit_ids_still_work() -> TestResult {
    let (hub, a) = fixture(Config::default()).await?;
    fill_blue_group(&hub).await?;
    let mut candidate = script("first");
    let full = plan(&hub, &candidate).await?;
    assert_eq!(
        full["pins"]["node_ids"]
            .as_array()
            .ok_or("missing ids")?
            .len(),
        64
    );
    // The compact candidate fits but the expanded definition itself does not.
    let huge =
        json!({"candidate":script(&"x".repeat(efferian_protocol::MAX_API_BODY_BYTES - 1024))});
    assert!(serde_json::to_vec(&huge)?.len() < efferian_protocol::MAX_API_BODY_BYTES);
    let (status, error) = hub.request_admin(Method::POST, PLAN, Some(huge)).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error["extensions"]["path"], "/candidate/definition");
    let b = enroll(&hub, "extra", "blue").await?;
    assert_conflict(put(&hub, &stage_request(&candidate, &full)).await?);
    assert_conflict(
        hub.request_admin(Method::POST, PLAN, Some(json!({"candidate":candidate})))
            .await?,
    );
    candidate["pinned_node_ids"] = json!([a]);
    let pinned = plan(&hub, &candidate).await?;
    assert_eq!(pinned["pins"]["node_ids"], json!([a]));
    candidate["definition"]["spec"]["target_selector"] = json!({"kind":"fixed","node_ids":[b]});
    assert_conflict(put(&hub, &stage_request(&candidate, &pinned)).await?);
    candidate["pinned_node_ids"] = json!([b, b]);
    assert_eq!(
        put(&hub, &stage_request(&candidate, &pinned)).await?.0,
        StatusCode::BAD_REQUEST
    );
    assert!(stored(&hub).await?.is_empty());
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn revocation_after_read_validation_prevents_the_catalog_write() -> TestResult {
    let (hub, _) = fixture(Config::default()).await?;
    let candidate = script("first");
    let request = stage_request(&candidate, &plan(&hub, &candidate).await?);
    let before = counts(&hub).await?;
    let revoke = hub.write(|conn| {
        conn.execute("UPDATE auth_tokens SET revoked_at_ms = 1000", [])?;
        Ok(())
    });
    let (status, error) = after_mutation(&hub, put(&hub, &request), revoke).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(error["code"], error_codes::UNAUTHENTICATED);
    assert_eq!(counts(&hub).await?, before);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn put_unchanged_checks_expected_version_and_rejects_bad_referenced_subschemas() -> TestResult
{
    let (hub, node) = fixture(Config::default()).await?;

    // Referenced `definitions` with bad regex and `x-ext` with invalid meta-schema fail plan & PUT.
    for bad_schema in [
        json!({"type":"object","definitions":{"bad":{"type":"string","pattern":"["}},"then":{"$ref":"#/definitions/bad"}}),
        json!({"type":"object","x-ext":{"bad":{"required":42}},"$defs":{"u":{"$ref":"#/x-ext/bad"}}}),
    ] {
        let mut candidate = script("first");
        candidate["definition"]["input_schema"] = bad_schema;
        let (status, error) = hub
            .request_admin(Method::POST, PLAN, Some(json!({"candidate": candidate})))
            .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(error["code"], error_codes::INVALID_INPUT);

        let put_req = json!({
            "candidate": candidate,
            "expected": {"kind":"absent"},
            "proposed_version": 1,
            "pins": {"kind":"managed", "node_ids": [node]},
        });
        let (status, error) = put(&hub, &put_req).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(error["code"], error_codes::INVALID_INPUT);
    }

    // Stage v1(A) -> v2(B) -> v3(A), verifying identical replay checks expected version.
    let cand_a = script("body-a");
    let plan_v1 = plan(&hub, &cand_a).await?;
    let (status, v1) = put(&hub, &stage_request(&cand_a, &plan_v1)).await?;
    assert_eq!(status, StatusCode::CREATED);
    let tool_id = v1["tool_id"].clone();

    // Future version must conflict even when the candidate is identical to v1.
    let future_req = json!({
        "candidate": cand_a,
        "expected": {"kind":"existing","tool_id": tool_id, "last_version": 999_999},
        "proposed_version": 1,
        "pins": plan_v1["pins"],
    });
    assert_conflict(put(&hub, &future_req).await?);

    // Lost-create retry with Absent at v1 is still idempotent.
    let (status, replay_v1) = put(&hub, &stage_request(&cand_a, &plan_v1)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replay_v1["outcome"], "unchanged");

    // Advance v1(A) -> v2(B) -> v3(A).
    let cand_b = script("body-b");
    let plan_v2 = plan(&hub, &cand_b).await?;
    assert_eq!(
        put(&hub, &stage_request(&cand_b, &plan_v2)).await?.0,
        StatusCode::OK
    );
    let plan_v3 = plan(&hub, &cand_a).await?;
    assert_eq!(
        put(&hub, &stage_request(&cand_a, &plan_v3)).await?.0,
        StatusCode::OK
    );

    // Stale Absent or last_version=1 must conflict at v3(A); lost update from v2 and v3 succeed.
    assert_conflict(put(&hub, &stage_request(&cand_a, &plan_v1)).await?);
    let stale_v1 = json!({
        "candidate": cand_a,
        "expected": {"kind":"existing","tool_id": tool_id, "last_version": 1},
        "proposed_version": 3,
        "pins": plan_v3["pins"],
    });
    assert_conflict(put(&hub, &stale_v1).await?);
    let (status, replay_v2_to_v3) = put(&hub, &stage_request(&cand_a, &plan_v3)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replay_v2_to_v3["outcome"], "unchanged");
    assert_eq!(replay_v2_to_v3["tool_version"], 3);

    // Managed `PreparedTool::finish` runs 400 `validate_managed_example_after_source`
    // (missing secret key) BEFORE `current` (500) and `resolved_targets` (409).
    let (status, acc) = hub
        .request_admin(
            Method::PUT,
            "/v1/accounts/stage-kv?visibility=shared",
            Some(json!({
                "expected": {"kind": "absent"},
                "target": {"kind": "managed"},
                "secret": {"kind": "secret_kv", "entries": {"OTHER": "val"}},
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{acc}");
    let acc_id: efferian_protocol::AccountId =
        serde_json::from_value(acc["account"]["account_id"].clone())?;
    let mut bad_secret_cand = script("body-a");
    bad_secret_cand["account"] = json!({
        "account_id": acc_id,
        "kind": "secret_kv",
        "secret_version": 1,
    });
    bad_secret_cand["definition"]["spec"]["account_id"] = json!(acc_id);
    bad_secret_cand["definition"]["spec"]["env"] =
        json!({"NEEDED": {"kind": "secret", "key": "MISSING_KEY"}});
    // Corrupt current revision AND revoke all nodes to prove 400 still wins.
    hub.write(|conn| {
        conn.execute(
            "UPDATE tool_revisions SET definition_json = 'not-json' WHERE version = 3",
            [],
        )?;
        conn.execute("UPDATE nodes SET revoked_at_ms = 1", [])?;
        Ok(())
    })
    .await?;
    let (status, err) = hub
        .request_admin(
            Method::POST,
            PLAN,
            Some(json!({"candidate": bad_secret_cand})),
        )
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
    assert_eq!(err["code"], error_codes::INVALID_INPUT);
    assert_eq!(
        err["extensions"]["path"],
        "/candidate/definition/spec/env/NEEDED"
    );

    hub.shutdown().await;
    Ok(())
}
