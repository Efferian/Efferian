use axum::http::{HeaderMap, header};
use efferian_protocol::PrincipalId;
use futures_util::poll;
use tokio::sync::broadcast::error::TryRecvError;

use super::*;
use crate::{
    catalog::tests::{counts, planned_profile},
    storage::WriteError,
    test_support::{TestHub, TestResult, pause_writer, wait_for_queue},
    vault::auth::{ParsedBearer, authenticate_api},
};

async fn admin(hub: &TestHub) -> TestResult<Credential> {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        format!("Bearer {}", hub.admin_token).parse()?,
    );
    let bearer = ParsedBearer::from_headers(&headers)?;
    let state = hub.state.clone();
    Ok(hub
        .state
        .storage
        .read_auth_snapshot(move |conn| {
            authenticate_api(&state.vault, conn, bearer, state.clock.wall_now_ms())
        })
        .await?
        .credential)
}

async fn prepare(
    hub: &TestHub,
    mut publication: Publication,
) -> TestResult<(Write, PublishResponse)> {
    let proof = admin(hub).await?;
    let guard = PublicationGuard::normalize(&mut publication)?;
    let slug = publication.slug.clone();
    let publication = Arc::new(publication);
    let mut cached_previous = None;
    let held = inspect_attempt(
        &hub.state,
        &proof,
        &slug,
        PreparedIntent::Publish(publication, guard),
        &mut cached_previous,
        prepare_publish,
    )
    .await?
    .ok_or("unexpected drift during test prepare")?;
    Ok(held.value)
}

#[tokio::test]
async fn failed_savepoint_after_the_event_leaves_only_the_successful_sibling() -> TestResult {
    let (hub, plan) = planned_profile().await?;
    let proof = admin(&hub).await?;
    let before = counts(&hub).await?;
    let db = &hub.state.storage;
    let mut events = db.subscribe_events()?;
    let (discard, lost) = prepare(&hub, plan.clone()).await?;
    let (release, anchor) = pause_writer(db).await?;
    let writer_proof = proof.clone();
    let mut first = Box::pin(db.execute_work(discard.work_bytes(&proof), move |tx| {
        assert!(discard.commit(tx, &writer_proof)?);
        Err::<(), _>(WriteTxError::<ApiError>::StoragePressure)
    }));
    assert!(poll!(&mut first).is_pending());
    let mut second = Box::pin(publish_profile(
        &hub.state,
        &proof,
        plan.slug.clone(),
        plan,
        0,
    ));
    tokio::select! {
        result = &mut second => return Err(format!("premature reply: {result:?}").into()),
        result = wait_for_queue(db, 2) => result?,
    }
    release.send(()).map_err(|_| "actor stopped")?;
    anchor.await?;
    assert!(matches!(
        first.await,
        Err(WriteError::Storage(StorageError::StoragePressure))
    ));
    let (outcome, bytes) = second.await?;
    let saved: PublishResponse = serde_json::from_slice(&bytes)?;
    assert_eq!(outcome, saved.outcome);
    assert_eq!(saved.outcome, Outcome::Created);
    assert_ne!(saved.edition_id, lost.edition_id);
    assert_ne!(saved.profile_id, lost.profile_id);
    let after = counts(&hub).await?;
    assert_eq!(after[3], before[3] + 1);
    assert_eq!(after[6], before[6] + 1);
    assert_eq!(after[7], before[7] + 1);
    let event = events.try_recv()?;
    assert_eq!(
        event.envelope.event,
        Event::ProfilePublished(saved.profile_id)
    );
    assert!(matches!(events.try_recv(), Err(TryRecvError::Empty)));
    hub.shutdown().await;
    Ok(())
}

/// Defer a missing author constraint to COMMIT, after all side effects have
/// been staged. This exercises the actual writer transaction in both lanes.
fn reject_commit(tx: &WriteTx<'_>) -> rusqlite::Result<()> {
    tx.conn().execute_batch("PRAGMA defer_foreign_keys = ON")?;
    let changed = tx.conn().execute(
        "UPDATE profile_editions SET published_by = ?1",
        [PrincipalId::new_user().to_string()],
    )?;
    assert_eq!(changed, 1);
    Ok(())
}

#[tokio::test]
async fn failed_commit_exposes_neither_the_edition_nor_a_disable_signal() -> TestResult {
    let (hub, plan) = planned_profile().await?;
    let proof = admin(&hub).await?;
    let db = &hub.state.storage;
    let before = counts(&hub).await?;
    let mut events = db.subscribe_events()?;
    let mut signals = db.subscribe_revocations()?;
    let (write, lost) = prepare(&hub, plan.clone()).await?;
    let writer_proof = proof.clone();
    let result = db
        .execute_work(write.work_bytes(&proof), move |tx| {
            assert!(write.commit(tx, &writer_proof)?);
            reject_commit(tx)?;
            Ok::<_, WriteTxError<ApiError>>(())
        })
        .await;
    assert!(matches!(result, Err(WriteError::CommitOutcomeUnknown)));
    assert!(matches!(events.try_recv(), Err(TryRecvError::Empty)));
    assert_eq!(counts(&hub).await?, before);

    let slug = plan.slug.clone();
    let (_, bytes) = publish_profile(&hub.state, &proof, plan.slug.clone(), plan, 0).await?;
    let saved: PublishResponse = serde_json::from_slice(&bytes)?;
    assert_eq!(saved.version.get(), 1);
    assert_ne!(saved.edition_id, lost.edition_id);
    assert_eq!(events.try_recv()?.auth.edition_id, Some(saved.edition_id));
    let active = get_profile(&hub.state, &proof, slug.clone(), None).await?;
    let request = DisableProfileRequest {
        profile_id: saved.profile_id,
        edition_id: saved.edition_id,
        access_revision: saved.access_revision,
    };
    let before = counts(&hub).await?;
    let writer_proof = proof.clone();
    let result = db
        .execute_priority(PriorityKind::DisableProfile, move |tx| {
            let response = disable(tx, &writer_proof, saved.slug, request)?;
            reject_commit(tx)?;
            Ok::<_, WriteTxError<ApiError>>(response)
        })
        .await;
    assert!(matches!(result, Err(WriteError::CommitOutcomeUnknown)));
    assert_eq!(counts(&hub).await?, before);
    assert_eq!(
        get_profile(&hub.state, &proof, slug.clone(), None).await?,
        active
    );
    assert!(matches!(signals.try_recv(), Err(TryRecvError::Empty)));
    let _ = disable_profile(&hub.state, &proof, slug, request).await?;
    assert_eq!(
        signals.try_recv()?.reason,
        RevocationReason::ProfileDisabled(saved.profile_id)
    );
    assert!(matches!(signals.try_recv(), Err(TryRecvError::Empty)));
    assert!(matches!(events.try_recv(), Err(TryRecvError::Empty)));
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn profile_reviews_and_catalog_reads_bulkheads_hold_permits_and_wake_on_shutdown()
-> TestResult {
    use std::time::Duration;

    use crate::catalog::upstreams::get_upstream;

    let (hub, plan) = planned_profile().await?;
    let proof = admin(&hub).await?;
    let (_, published_bytes) =
        publish_profile(&hub.state, &proof, plan.slug.clone(), plan.clone(), 0).await?;
    let published: PublishResponse = serde_json::from_slice(&published_bytes)?;
    assert_eq!(published.outcome, Outcome::Created);
    let (status, resp) = hub
        .request_admin(
            axum::http::Method::PUT,
            "/v1/upstreams/ci",
            Some(serde_json::json!({
                "expected": {"kind": "absent"},
                "registration_mode": "streamable_http",
                "url": "https://ci.example/mcp",
                "context_approved": true,
            })),
        )
        .await?;
    assert_eq!(status, http::StatusCode::CREATED, "{resp}");

    let req = ProfilePlanRequest {
        discovery_mode: plan.discovery_mode,
        ordered_bindings: plan.ordered_bindings.clone(),
        dependencies: plan.dependencies.clone(),
    };
    let latest_bytes = plan_profile(&hub.state, &proof, plan.slug.clone(), req.clone(), 0).await?;
    let latest_plan: ProfilePlan = serde_json::from_slice(&latest_bytes)?;

    // 1. All four handlers (plan_profile, publish_profile, get_upstream,
    //    get_profile) MUST finish read_snapshot and keep their bulkhead permits
    //    held while queued on cpu_offload, then release them synchronously on
    //    cancellation.
    let cpu_total = hub.state.cpu_offload.available_permits();
    let cpu_held = Arc::clone(&hub.state.cpu_offload)
        .acquire_many_owned(cpu_total as u32)
        .await?;
    let initial_reviews = hub.state.profile_reviews.available_permits();
    let initial_reads = hub.state.catalog_reads.available_permits();
    {
        let mut plan_fut = Box::pin(plan_profile(
            &hub.state,
            &proof,
            plan.slug.clone(),
            req.clone(),
            0,
        ));
        let mut pub_fut = Box::pin(publish_profile(
            &hub.state,
            &proof,
            plan.slug.clone(),
            latest_plan.publication.clone(),
            0,
        ));
        let mut up_fut = Box::pin(get_upstream(&hub.state, &proof, "ci".to_owned()));
        let mut prof_fut = Box::pin(get_profile(&hub.state, &proof, plan.slug.clone(), None));
        tokio::select! {
            res = &mut plan_fut => return Err(format!("plan finished with 0 cpu permits: {res:?}").into()),
            res = &mut pub_fut => return Err(format!("publish finished with 0 cpu permits: {res:?}").into()),
            res = &mut up_fut => return Err(format!("upstream finished with 0 cpu permits: {res:?}").into()),
            res = &mut prof_fut => return Err(format!("profile finished with 0 cpu permits: {res:?}").into()),
            res = tokio::time::timeout(Duration::from_secs(3), async {
                while hub.state.cpu_offload_waiters() < 4 {
                    tokio::task::yield_now().await;
                }
            }) => res?,
        }
        assert_eq!(hub.state.cpu_offload_waiters(), 4);
        assert_eq!(
            hub.state.profile_reviews.available_permits(),
            initial_reviews - 2
        );
        assert_eq!(
            hub.state.catalog_reads.available_permits(),
            initial_reads - 2
        );
    }
    // Every future was parked inside run_cpu, so dropping them releases all
    // waiters and bulkhead permits synchronously.
    assert_eq!(hub.state.cpu_offload_waiters(), 0);
    assert_eq!(
        hub.state.profile_reviews.available_permits(),
        initial_reviews
    );
    assert_eq!(hub.state.catalog_reads.available_permits(), initial_reads);

    // 2. plan_profile retries cleanly when access_revision advances between
    //    Ready snapshot #1 and post-CPU node check #2, and fails closed with
    //    409 if the referenced node is revoked in that window. Use an
    //    unpublished slug so the first cpu_offload park is Ready::verify_inline
    //    (never NeedsPrevious).
    let fresh_slug = "fresh-retry".to_owned();
    let bumped_rev: u64;
    {
        let mut plan_fut = Box::pin(plan_profile(
            &hub.state,
            &proof,
            fresh_slug.clone(),
            req.clone(),
            0,
        ));
        tokio::select! {
            res = &mut plan_fut => return Err(format!("plan finished with 0 cpu permits: {res:?}").into()),
            res = tokio::time::timeout(Duration::from_secs(3), async {
                while hub.state.cpu_offload_waiters() < 1 {
                    tokio::task::yield_now().await;
                }
            }) => res?,
        }
        bumped_rev = hub
            .state
            .storage
            .execute_work(64, |tx| {
                Ok::<_, WriteTxError<ApiError>>(tx.bump_access_revision()? as u64)
            })
            .await?;
        drop(cpu_held);
        let retried_bytes = plan_fut.await?;
        let retried: ProfilePlan = serde_json::from_slice(&retried_bytes)?;
        assert_eq!(retried.publication.access_revision, bumped_rev);
    }

    let cpu_held = Arc::clone(&hub.state.cpu_offload)
        .acquire_many_owned(cpu_total as u32)
        .await?;
    {
        let mut plan_fut = Box::pin(plan_profile(&hub.state, &proof, fresh_slug, req.clone(), 0));
        tokio::select! {
            res = &mut plan_fut => return Err(format!("plan finished with 0 cpu permits: {res:?}").into()),
            res = tokio::time::timeout(Duration::from_secs(3), async {
                while hub.state.cpu_offload_waiters() < 1 {
                    tokio::task::yield_now().await;
                }
            }) => res?,
        }
        hub.state
            .storage
            .execute_work(128, |tx| {
                tx.conn()
                    .execute("UPDATE nodes SET revoked_at_ms = ?1", [tx.now_ms()])?;
                tx.bump_access_revision()?;
                Ok::<_, WriteTxError<ApiError>>(())
            })
            .await?;
        drop(cpu_held);
        let err = plan_fut
            .await
            .err()
            .ok_or("expected 409 after node revocation between snapshots")?;
        let response = axum::response::IntoResponse::into_response(err);
        assert_eq!(response.status(), http::StatusCode::CONFLICT);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024).await?;
        let problem: serde_json::Value = serde_json::from_slice(&body)?;
        assert_eq!(problem["code"], error_codes::REVISION_CONFLICT);
    }

    // 3. When saturated, queued callers wake immediately on Hub shutdown (503 overloaded).
    let _reviews_full = Arc::clone(&hub.state.profile_reviews)
        .acquire_many_owned(initial_reviews as u32)
        .await?;
    let _reads_full = Arc::clone(&hub.state.catalog_reads)
        .acquire_many_owned(initial_reads as u32)
        .await?;
    let mut queued_plan = Box::pin(plan_profile(&hub.state, &proof, plan.slug.clone(), req, 0));
    let mut queued_pub = Box::pin(publish_profile(
        &hub.state,
        &proof,
        plan.slug.clone(),
        latest_plan.publication,
        0,
    ));
    let mut queued_up = Box::pin(get_upstream(&hub.state, &proof, "ci".to_owned()));
    let mut queued_prof = Box::pin(get_profile(&hub.state, &proof, plan.slug, None));
    assert!(poll!(queued_plan.as_mut()).is_pending());
    assert!(poll!(queued_pub.as_mut()).is_pending());
    assert!(poll!(queued_up.as_mut()).is_pending());
    assert!(poll!(queued_prof.as_mut()).is_pending());
    hub.state.stop();
    let plan_err = tokio::time::timeout(Duration::from_secs(2), queued_plan)
        .await?
        .err()
        .ok_or("expected overloaded on shutdown")?;
    let pub_err = tokio::time::timeout(Duration::from_secs(2), queued_pub)
        .await?
        .err()
        .ok_or("expected overloaded on shutdown")?;
    let up_err = tokio::time::timeout(Duration::from_secs(2), queued_up)
        .await?
        .err()
        .ok_or("expected overloaded on shutdown")?;
    let prof_err = tokio::time::timeout(Duration::from_secs(2), queued_prof)
        .await?
        .err()
        .ok_or("expected overloaded on shutdown")?;
    for err in [plan_err, pub_err, up_err, prof_err] {
        let response = axum::response::IntoResponse::into_response(err);
        assert_eq!(response.status(), http::StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024).await?;
        let problem: serde_json::Value = serde_json::from_slice(&body)?;
        assert_eq!(problem["code"], error_codes::OVERLOADED);
    }
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn profile_inspection_drift_deferred_chunks_and_conflict_before_too_large() -> TestResult {
    use std::time::Duration;

    use efferian_protocol::{
        DiscoveredUpstreamTool, ExecutionMode, PublicationBinding, PublicationDependencies,
        UpstreamContractDependency, UpstreamId,
    };

    let (hub, plan) = planned_profile().await?;
    let proof = admin(&hub).await?;
    let initial_reviews = hub.state.profile_reviews.available_permits();
    let cpu_total = hub.state.cpu_offload.available_permits();

    // 1. NeedsPrevious active-edition race: while plan_profile is parked
    //    decoding edition v1, another publish commits v2; plan_profile retries
    //    cleanly against v2 and releases its permit.
    let (_, v1_bytes) =
        publish_profile(&hub.state, &proof, plan.slug.clone(), plan.clone(), 0).await?;
    let v1: PublishResponse = serde_json::from_slice(&v1_bytes)?;
    let mut v2_req = ProfilePlanRequest {
        discovery_mode: plan.discovery_mode,
        ordered_bindings: plan.ordered_bindings.clone(),
        dependencies: plan.dependencies.clone(),
    };
    v2_req.ordered_bindings[0].public_name = "renamed".into();
    let v2_plan_bytes =
        plan_profile(&hub.state, &proof, plan.slug.clone(), v2_req.clone(), 0).await?;
    let v2_plan: ProfilePlan = serde_json::from_slice(&v2_plan_bytes)?;
    let (v2_write, v2) = prepare(&hub, v2_plan.publication.clone()).await?;
    let _ = v1;

    let cpu_held = Arc::clone(&hub.state.cpu_offload)
        .acquire_many_owned(cpu_total as u32)
        .await?;
    let mut race_plan = Box::pin(plan_profile(
        &hub.state,
        &proof,
        plan.slug.clone(),
        v2_req.clone(),
        0,
    ));
    tokio::select! {
        res = &mut race_plan => return Err(format!("plan finished with 0 cpu permits: {res:?}").into()),
        res = tokio::time::timeout(Duration::from_secs(3), async {
            while hub.state.cpu_offload_waiters() < 1 {
                tokio::task::yield_now().await;
            }
        }) => res?,
    }
    assert_eq!(
        hub.state.profile_reviews.available_permits(),
        initial_reviews - 1
    );
    // Commit v2 directly through DbActor while `race_plan` is frozen inside
    // NeedsPrevious (cpu_held stays acquired, so the race is 100% deterministic).
    let writer_proof = proof.clone();
    assert!(
        hub.state
            .storage
            .execute_work(v2_write.work_bytes(&proof), move |tx| {
                v2_write.commit(tx, &writer_proof)
            })
            .await?
    );
    drop(cpu_held);
    assert_eq!(v2.outcome, Outcome::Updated);
    let raced: ProfilePlan = serde_json::from_slice(&race_plan.await?)?;
    assert_eq!(
        raced.publication.expected,
        ProfileExpected::Existing {
            profile_id: v2.profile_id,
            edition_id: v2.edition_id,
        }
    );
    assert_eq!(raced.outcome, Outcome::Unchanged);
    assert_eq!(
        hub.state.profile_reviews.available_permits(),
        initial_reviews
    );

    // 2. Upstream-profile streaming drift (discovery_revision &
    //    access_revision) and permit release on drift/error/cancellation.
    let (status, up_resp) = hub
        .request_admin(
            axum::http::Method::PUT,
            "/v1/upstreams/stream-up",
            Some(serde_json::json!({
                "expected": {"kind": "absent"},
                "registration_mode": "streamable_http",
                "url": "https://stream.example/mcp",
                "context_approved": true,
            })),
        )
        .await?;
    assert_eq!(status, http::StatusCode::CREATED, "{up_resp}");
    let upstream_id: UpstreamId =
        serde_json::from_value(up_resp["upstream"]["upstream_id"].clone())?;
    let discovered = DiscoveredUpstreamTool {
        name: "ping".into(),
        description: Some("Ping upstream".into()),
        input_schema: serde_json::json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        }),
        output_schema: None,
        annotations: None,
    };
    let contract_digest = discovered.contract_digest()?;
    let catalog_json = serde_json::to_string(&[&discovered])?;
    hub.write(move |conn| {
        conn.execute(
            "UPDATE upstreams SET discovered_tools_json = ?1, discovered_at_ms = 1000,
                                  discovery_revision = 1 WHERE upstream_id = ?2",
            params![catalog_json, upstream_id.to_string()],
        )?;
        Ok(())
    })
    .await?;
    let up_def = serde_json::json!({
        "description": "Upstream ping",
        "spec": {
            "kind": "upstream_ref",
            "upstream_id": upstream_id,
            "upstream_tool_name": "ping",
            "account_mode": "none",
            "runtime_ms": 1000,
        }
    });
    let (status, planned_up_tool) = hub
        .request_admin(
            axum::http::Method::POST,
            "/v1/tools/up-ping/plan",
            Some(serde_json::json!({
                "candidate": {
                    "kind": "upstream",
                    "definition": up_def,
                    "contract_digest": contract_digest,
                }
            })),
        )
        .await?;
    assert_eq!(status, http::StatusCode::OK, "{planned_up_tool}");
    let (status, staged_up_tool) = hub
        .request_admin(
            axum::http::Method::PUT,
            "/v1/tools/up-ping",
            Some(serde_json::json!({
                "candidate": {
                    "kind": "upstream",
                    "definition": up_def,
                    "contract_digest": contract_digest,
                },
                "expected": planned_up_tool["expected"],
                "pins": planned_up_tool["pins"],
                "proposed_version": planned_up_tool["proposed_version"],
            })),
        )
        .await?;
    assert_eq!(status, http::StatusCode::CREATED, "{staged_up_tool}");
    let up_tool_id: efferian_protocol::ToolId =
        serde_json::from_value(staged_up_tool["tool_id"].clone())?;
    let up_tool_ver: NonZeroU64 = serde_json::from_value(staged_up_tool["tool_version"].clone())?;
    let up_tool_digest: String =
        serde_json::from_value(staged_up_tool["definition_digest"].clone())?;
    let up_req = ProfilePlanRequest {
        discovery_mode: DiscoveryMode::Full,
        ordered_bindings: vec![PublicationBinding {
            public_name: "ping".into(),
            tool_id: up_tool_id,
            tool_version: up_tool_ver,
            definition_digest: up_tool_digest,
            execution_mode: ExecutionMode::Auto,
            inline_wait_ms: Some(15_000),
            curated_featured: false,
            description_override: None,
        }],
        dependencies: PublicationDependencies {
            static_accounts: Vec::new(),
            selected_upstreams: vec![UpstreamContractDependency {
                upstream_id,
                contract_digest,
            }],
        },
    };

    // 2a. discovery_revision drifts between Ready snapshot and DiscoverySnapshot stream:
    //     also update the upstream URL (without touching access_revision) so the
    //     returned address proves the retry actually ran after Ok(None) drift.
    let cpu_held = Arc::clone(&hub.state.cpu_offload)
        .acquire_many_owned(cpu_total as u32)
        .await?;
    let mut up_plan_fut = Box::pin(plan_profile(
        &hub.state,
        &proof,
        "up-profile".into(),
        up_req.clone(),
        0,
    ));
    tokio::select! {
        res = &mut up_plan_fut => return Err(format!("upstream plan finished early: {res:?}").into()),
        res = tokio::time::timeout(Duration::from_secs(3), async {
            while hub.state.cpu_offload_waiters() < 1 {
                tokio::task::yield_now().await;
            }
        }) => res?,
    }
    assert_eq!(
        hub.state.profile_reviews.available_permits(),
        initial_reviews - 1
    );
    hub.write(move |conn| {
        conn.execute(
            "UPDATE upstreams SET url = 'https://stream-v2.example/mcp',
                                  discovery_revision = discovery_revision + 1
             WHERE upstream_id = ?1",
            [upstream_id.to_string()],
        )?;
        Ok(())
    })
    .await?;
    drop(cpu_held);
    let up_plan: ProfilePlan = serde_json::from_slice(&up_plan_fut.await?)?;
    assert_eq!(up_plan.outcome, Outcome::Created);
    assert!(matches!(
        &up_plan.diff.revisions[0].details,
        efferian_protocol::RevisionDetails::UpstreamRef { address, .. }
            if address == "https://stream-v2.example/mcp"
    ));
    assert_eq!(
        hub.state.profile_reviews.available_permits(),
        initial_reviews
    );

    // 2b. access_revision drifts during publish_profile streaming:
    //     fails closed with 409 revision_conflict and releases permit cleanly.
    let cpu_held = Arc::clone(&hub.state.cpu_offload)
        .acquire_many_owned(cpu_total as u32)
        .await?;
    let mut up_pub_fut = Box::pin(publish_profile(
        &hub.state,
        &proof,
        "up-profile".into(),
        up_plan.publication.clone(),
        0,
    ));
    tokio::select! {
        res = &mut up_pub_fut => return Err(format!("upstream publish finished early: {res:?}").into()),
        res = tokio::time::timeout(Duration::from_secs(3), async {
            while hub.state.cpu_offload_waiters() < 1 {
                tokio::task::yield_now().await;
            }
        }) => res?,
    }
    assert_eq!(
        hub.state.profile_reviews.available_permits(),
        initial_reviews - 1
    );
    hub.state
        .storage
        .execute_work(64, |tx| {
            tx.bump_access_revision()?;
            Ok::<_, WriteTxError<ApiError>>(())
        })
        .await?;
    drop(cpu_held);
    let err = up_pub_fut
        .await
        .err()
        .ok_or("expected 409 when access_revision drifts during stream")?;
    let response = axum::response::IntoResponse::into_response(err);
    assert_eq!(response.status(), http::StatusCode::CONFLICT);
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024).await?;
    let problem: serde_json::Value = serde_json::from_slice(&body)?;
    assert_eq!(problem["code"], error_codes::REVISION_CONFLICT);
    assert_eq!(
        hub.state.profile_reviews.available_permits(),
        initial_reviews
    );

    // 2c. Active streaming error (500 in DiscoverySnapshot::decode_verified)
    //     and cancellation mid-stream both release profile_reviews permits cleanly.
    let saved_catalog: String = hub
        .state
        .storage
        .read_snapshot(move |conn| {
            Ok::<_, ApiError>(conn.query_row(
                "SELECT discovered_tools_json FROM upstreams WHERE upstream_id = ?1",
                [upstream_id.to_string()],
                |row| row.get(0),
            )?)
        })
        .await?;
    hub.write(move |conn| {
        conn.execute(
            "UPDATE upstreams SET discovered_tools_json = 'not-json' WHERE upstream_id = ?1",
            [upstream_id.to_string()],
        )?;
        Ok(())
    })
    .await?;
    let err = plan_profile(&hub.state, &proof, "up-profile".into(), up_req.clone(), 0)
        .await
        .err()
        .ok_or("expected 500 on corrupt discovery catalog during stream")?;
    assert_eq!(
        axum::response::IntoResponse::into_response(err).status(),
        http::StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        hub.state.profile_reviews.available_permits(),
        initial_reviews
    );
    hub.write(move |conn| {
        conn.execute(
            "UPDATE upstreams SET discovered_tools_json = ?1 WHERE upstream_id = ?2",
            params![saved_catalog, upstream_id.to_string()],
        )?;
        Ok(())
    })
    .await?;
    // Mid-stream cancellation drops Held<revisions::RowsChecked> cleanly and releases
    // the profile_reviews permit without leaking or panicking: let verify_inline
    // finish via one released slot so `cancel_fut` parks specifically at the
    // upstream streaming step (`verify_next_upstream`), then drop it.
    let mut cpu_held = Arc::clone(&hub.state.cpu_offload)
        .acquire_many_owned(cpu_total as u32)
        .await?;
    let mut cancel_fut = Box::pin(plan_profile(
        &hub.state,
        &proof,
        "up-profile".into(),
        up_req.clone(),
        0,
    ));
    tokio::select! {
        res = &mut cancel_fut => return Err(format!("cancelled plan finished early: {res:?}").into()),
        res = tokio::time::timeout(Duration::from_secs(3), async {
            while hub.state.cpu_offload_waiters() < 1 {
                tokio::task::yield_now().await;
            }
        }) => res?,
    }
    let reacquire = Arc::clone(&hub.state.cpu_offload).acquire_owned();
    tokio::pin!(reacquire);
    drop(cpu_held.split(1).ok_or("missing cpu permit")?);
    let regained = tokio::select! {
        res = &mut cancel_fut => return Err(format!("cancelled plan finished after verify_inline: {res:?}").into()),
        permit = tokio::time::timeout(Duration::from_secs(3), &mut reacquire) => permit??,
    };
    cpu_held.merge(regained);
    tokio::select! {
        res = &mut cancel_fut => return Err(format!("cancelled plan finished before stream: {res:?}").into()),
        res = tokio::time::timeout(Duration::from_secs(3), async {
            while hub.state.cpu_offload_waiters() < 1 {
                tokio::task::yield_now().await;
            }
        }) => res?,
    }
    assert_eq!(
        hub.state.profile_reviews.available_permits(),
        initial_reviews - 1
    );
    drop(cancel_fut);
    drop(cpu_held);
    tokio::time::timeout(Duration::from_secs(3), async {
        while hub.state.profile_reviews.available_permits() != initial_reviews {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    assert_eq!(
        hub.state.profile_reviews.available_permits(),
        initial_reviews
    );

    // 3. Deferred upstream metadata (`deferred_destinations` + `needs_deferred_dest`
    //    inline row re-queue) AND multi-chunk `read_row_chunk` (> 2 MiB across
    //    10 managed revisions + 1 upstream revision whose upstream headers ~100 KiB
    //    overflow INLINE_REVIEW_BYTES) succeed end-to-end on both plan and publish.
    let mut big_headers = serde_json::Map::new();
    for h in 0..32 {
        big_headers.insert(format!("x-pad-{h:02}"), serde_json::json!("v".repeat(3000)));
    }
    let (status, big_up_resp) = hub
        .request_admin(
            axum::http::Method::PUT,
            "/v1/upstreams/big-headers-up",
            Some(serde_json::json!({
                "expected": {"kind": "absent"},
                "registration_mode": "streamable_http",
                "url": "https://big-headers.example/mcp",
                "headers": big_headers,
                "context_approved": true,
            })),
        )
        .await?;
    assert_eq!(status, http::StatusCode::CREATED, "{big_up_resp}");
    let big_up_id: UpstreamId =
        serde_json::from_value(big_up_resp["upstream"]["upstream_id"].clone())?;
    let big_up_digest = discovered.contract_digest()?;
    let big_up_catalog = serde_json::to_string(&[&discovered])?;
    hub.write(move |conn| {
        conn.execute(
            "UPDATE upstreams SET discovered_tools_json = ?1, discovered_at_ms = 1000,
                                  discovery_revision = 1 WHERE upstream_id = ?2",
            params![big_up_catalog, big_up_id.to_string()],
        )?;
        Ok(())
    })
    .await?;
    let big_up_def = serde_json::json!({
        "description": "Small inline upstream tool",
        "spec": {
            "kind": "upstream_ref",
            "upstream_id": big_up_id,
            "upstream_tool_name": "ping",
            "account_mode": "none",
            "runtime_ms": 1000,
        }
    });
    let (status, big_up_plan) = hub
        .request_admin(
            axum::http::Method::POST,
            "/v1/tools/big-up-ping/plan",
            Some(serde_json::json!({
                "candidate": {
                    "kind": "upstream",
                    "definition": big_up_def,
                    "contract_digest": big_up_digest,
                }
            })),
        )
        .await?;
    assert_eq!(status, http::StatusCode::OK, "{big_up_plan}");
    let (status, big_up_put) = hub
        .request_admin(
            axum::http::Method::PUT,
            "/v1/tools/big-up-ping",
            Some(serde_json::json!({
                "candidate": {
                    "kind": "upstream",
                    "definition": big_up_def,
                    "contract_digest": big_up_digest,
                },
                "expected": big_up_plan["expected"],
                "pins": big_up_plan["pins"],
                "proposed_version": big_up_plan["proposed_version"],
            })),
        )
        .await?;
    assert_eq!(status, http::StatusCode::CREATED, "{big_up_put}");

    // Place the small upstream tool FIRST so it fits into `inline_rows`, followed
    // by 4 x 240 KiB managed tools (filling ~960 KiB of the 1 MiB inline budget so
    // the ~100 KiB upstream metadata overflows into `deferred_destinations`, forcing
    // `needs_deferred_dest` re-queue!), plus 6 more 220 KiB managed tools so
    // `read_row_chunk` executes multiple 1 MiB chunks.
    let mut big_bindings = vec![PublicationBinding {
        public_name: "big_up_ping".into(),
        tool_id: serde_json::from_value(big_up_put["tool_id"].clone())?,
        tool_version: serde_json::from_value(big_up_put["tool_version"].clone())?,
        definition_digest: serde_json::from_value(big_up_put["definition_digest"].clone())?,
        execution_mode: ExecutionMode::Auto,
        inline_wait_ms: Some(15_000),
        curated_featured: false,
        description_override: None,
    }];
    let pad_240 = "a".repeat(240 * 1024);
    let pad_220 = "b".repeat(220 * 1024);
    for i in 0..10 {
        let slug = format!("big-tool-{i}");
        let pad = if i < 4 { &pad_240 } else { &pad_220 };
        let def = serde_json::json!({
            "description": pad,
            "input_schema": {"type": "object", "properties": {}, "additionalProperties": false},
            "spec": {
                "kind": "command",
                "program": "/bin/echo",
                "cwd": "/tmp",
                "args": [],
                "env": {},
                "io": "text",
                "runtime_ms": 1000,
                "max_output_bytes": 1024,
                "target_selector": {"kind": "tag", "tag": "blue"}
            }
        });
        let (status, tplan) = hub
            .request_admin(
                axum::http::Method::POST,
                &format!("/v1/tools/{slug}/plan"),
                Some(serde_json::json!({
                    "candidate": {"kind": "managed", "definition": def, "example": {}}
                })),
            )
            .await?;
        assert_eq!(status, http::StatusCode::OK, "{tplan}");
        let (status, tput) = hub
            .request_admin(
                axum::http::Method::PUT,
                &format!("/v1/tools/{slug}"),
                Some(serde_json::json!({
                    "candidate": {"kind": "managed", "definition": def, "example": {}},
                    "expected": tplan["expected"],
                    "pins": tplan["pins"],
                    "proposed_version": tplan["proposed_version"],
                })),
            )
            .await?;
        assert_eq!(status, http::StatusCode::CREATED, "{tput}");
        big_bindings.push(PublicationBinding {
            public_name: format!("big_{i}"),
            tool_id: serde_json::from_value(tput["tool_id"].clone())?,
            tool_version: serde_json::from_value(tput["tool_version"].clone())?,
            definition_digest: serde_json::from_value(tput["definition_digest"].clone())?,
            execution_mode: ExecutionMode::Auto,
            inline_wait_ms: Some(15_000),
            curated_featured: false,
            description_override: None,
        });
    }
    let big_req = ProfilePlanRequest {
        discovery_mode: DiscoveryMode::Full,
        ordered_bindings: big_bindings,
        dependencies: PublicationDependencies {
            static_accounts: Vec::new(),
            selected_upstreams: vec![UpstreamContractDependency {
                upstream_id: big_up_id,
                contract_digest: big_up_digest,
            }],
        },
    };
    let big_plan_bytes = plan_profile(&hub.state, &proof, "big-profile".into(), big_req, 0).await?;
    let big_plan: ProfilePlan = serde_json::from_slice(&big_plan_bytes)?;
    assert_eq!(big_plan.diff.revisions.len(), 11);
    assert!(big_plan.diff.revisions.iter().any(|rev| matches!(
        &rev.details,
        efferian_protocol::RevisionDetails::UpstreamRef { address, .. }
            if address == "https://big-headers.example/mcp"
    )));
    let (big_outcome, _) = publish_profile(
        &hub.state,
        &proof,
        "big-profile".into(),
        big_plan.publication,
        0,
    )
    .await?;
    assert_eq!(big_outcome, Outcome::Created);

    // 4. 409 conflict (revoked node) beats 413 oversized normalized Publication
    //    on BOTH plan_profile and publish_profile.
    let mut oversized_req = ProfilePlanRequest {
        discovery_mode: plan.discovery_mode,
        ordered_bindings: plan.ordered_bindings.clone(),
        dependencies: plan.dependencies.clone(),
    };
    oversized_req.ordered_bindings[0].description_override = Some("x".repeat(MAX_API_BODY_BYTES));
    let mut oversized_pub = plan.clone();
    oversized_pub.slug = "oversized-conflict".into();
    oversized_pub.expected = ProfileExpected::Absent;
    oversized_pub.ordered_bindings[0].description_override = Some("x".repeat(MAX_API_BODY_BYTES));
    // Revoke all nodes (and keep oversized_pub.access_revision aligned with the
    // new revision so the ONLY conflict is the revoked node in check_nodes!).
    let revoked_rev = hub
        .state
        .storage
        .execute_work(128, |tx| {
            tx.conn()
                .execute("UPDATE nodes SET revoked_at_ms = ?1", [tx.now_ms()])?;
            Ok::<_, WriteTxError<ApiError>>(tx.bump_access_revision()? as u64)
        })
        .await?;
    oversized_pub.access_revision = revoked_rev;
    for err in [
        plan_profile(
            &hub.state,
            &proof,
            "oversized-conflict".into(),
            oversized_req,
            0,
        )
        .await
        .err()
        .ok_or("expected 409 on oversized plan with revoked node")?,
        publish_profile(
            &hub.state,
            &proof,
            "oversized-conflict".into(),
            oversized_pub,
            0,
        )
        .await
        .err()
        .ok_or("expected 409 on oversized publish with revoked node")?,
    ] {
        let response = axum::response::IntoResponse::into_response(err);
        assert_eq!(response.status(), http::StatusCode::CONFLICT);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024).await?;
        let problem: serde_json::Value = serde_json::from_slice(&body)?;
        assert_eq!(problem["code"], error_codes::REVISION_CONFLICT);
    }

    // 5. White-box check for deferred `grants_too_large` (500 -> 409 -> 413)
    //    and corrupt `previous.dependencies` failing closed with 500 ahead of 409/413.
    let head_slug = plan.slug.clone();
    let policy = hub.state.config.egress_policy();
    let max_rt = hub.state.config.max_runtime_ms;
    let plan_bindings = plan.ordered_bindings.clone();
    let plan_deps = plan.dependencies.clone();
    hub.state
        .storage
        .read_snapshot(move |conn| {
            let head = ProfileHead::read(conn, &head_slug)?.ok_or_else(ApiError::internal)?;
            let prev = RawEdition::read(conn, head, head.last_edition_id)?.decode()?;
            // 5a. Clean grants_too_large -> 413 body_too_large.
            let raw = revisions::read_raw(conn, &plan_bindings, &plan_deps, Some(&prev), false)?;
            let mut budget = review::Budget::default();
            let checked = raw.verify_inline(max_rt, &policy, &mut budget, true)?;
            let err = checked
                .finish(&plan_deps)
                .err()
                .ok_or_else(ApiError::internal)?;
            assert_eq!(
                axum::response::IntoResponse::into_response(err).status(),
                http::StatusCode::PAYLOAD_TOO_LARGE
            );
            // 5b. Stale client digest beats grants_too_large -> 409 revision_conflict.
            let mut stale = plan_bindings.clone();
            stale[0].definition_digest = "0".repeat(64);
            let raw = revisions::read_raw(conn, &stale, &plan_deps, Some(&prev), false)?;
            let mut budget = review::Budget::default();
            let checked = raw.verify_inline(max_rt, &policy, &mut budget, true)?;
            let err = checked
                .finish(&plan_deps)
                .err()
                .ok_or_else(ApiError::internal)?;
            assert_eq!(
                axum::response::IntoResponse::into_response(err).status(),
                http::StatusCode::CONFLICT
            );
            // 5c. Corrupt previous.dependencies fails closed with 500 ahead of 409/413.
            let mut bad_prev = prev;
            bad_prev.dependencies.static_accounts.push(
                efferian_protocol::StaticAccountDependency {
                    account_id: efferian_protocol::AccountId::new(),
                    secret_version: NonZeroU64::MIN,
                },
            );
            let err = revisions::read_raw(conn, &stale, &plan_deps, Some(&bad_prev), false)
                .err()
                .ok_or_else(ApiError::internal)?;
            assert_eq!(
                axum::response::IntoResponse::into_response(err).status(),
                http::StatusCode::INTERNAL_SERVER_ERROR
            );
            Ok::<_, ApiError>(())
        })
        .await?;

    // 6. End-to-end `publish_profile` on a 0-grant profile MUST still verify
    //    `previous.dependencies` and historical `tool_revisions` for 500
    //    corruption on BOTH `unchanged == true` retries (built from active v2)
    //    and `unchanged == false` new-edition updates, and `get_profile` MUST
    //    fail closed with 500 when `composition()` exceeds MAX_API_BODY_BYTES.
    let (live_rev, active_profile_id, active_ed_id, saved_deps, saved_bindings): (
        u64,
        efferian_protocol::ProfileId,
        EditionId,
        String,
        String,
    ) = hub
        .state
        .storage
        .read_snapshot({
            let slug = plan.slug.clone();
            move |conn| {
                let rev = access_revision(conn)?;
                let head = ProfileHead::read(conn, &slug)?.ok_or_else(ApiError::internal)?;
                let (deps, bindings): (String, String) = conn.query_row(
                    "SELECT dependencies_json, bindings_json FROM profile_editions
                     WHERE edition_id = ?1",
                    [head.last_edition_id.to_string()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                Ok::<_, ApiError>((rev, head.profile_id, head.last_edition_id, deps, bindings))
            }
        })
        .await?;
    let bogus_account = efferian_protocol::StaticAccountDependency {
        account_id: efferian_protocol::AccountId::new(),
        secret_version: NonZeroU64::MIN,
    };
    let corrupt_deps = PublicationDependencies {
        static_accounts: vec![bogus_account],
        selected_upstreams: Vec::new(),
    };
    let corrupt_deps_json = serde_json::to_string(&corrupt_deps)?;
    hub.write({
        let ed = active_ed_id.to_string();
        move |conn| {
            conn.execute(
                "UPDATE profile_editions SET dependencies_json = ?1 WHERE edition_id = ?2",
                params![corrupt_deps_json, ed],
            )?;
            Ok(())
        }
    })
    .await?;
    // Clone from active `v2_plan.publication` so `unchanged_pub` matches
    // `discovery_mode`, `ordered_bindings`, and `dependencies` (`unchanged == true`).
    let mut unchanged_pub = v2_plan.publication.clone();
    unchanged_pub.expected = ProfileExpected::Existing {
        profile_id: active_profile_id,
        edition_id: active_ed_id,
    };
    unchanged_pub.access_revision = live_rev;
    unchanged_pub.dependencies = corrupt_deps;
    let mut updated_pub = v2_plan.publication.clone();
    updated_pub.expected = ProfileExpected::Existing {
        profile_id: active_profile_id,
        edition_id: active_ed_id,
    };
    updated_pub.access_revision = live_rev;
    updated_pub.discovery_mode = DiscoveryMode::Curated;
    for candidate in [unchanged_pub, updated_pub] {
        let err = publish_profile(&hub.state, &proof, plan.slug.clone(), candidate, 0)
            .await
            .err()
            .ok_or("expected 500 on 0-grant publish with corrupt previous.dependencies")?;
        assert_eq!(
            axum::response::IntoResponse::into_response(err).status(),
            http::StatusCode::INTERNAL_SERVER_ERROR
        );
    }
    hub.write({
        let ed = active_ed_id.to_string();
        let deps = saved_deps.clone();
        move |conn| {
            conn.execute(
                "UPDATE profile_editions SET dependencies_json = ?1 WHERE edition_id = ?2",
                params![deps, ed],
            )?;
            Ok(())
        }
    })
    .await?;
    // 6b. Unmasked `unchanged == true` historical digest mismatch: keep
    // `tool_revisions` intact and corrupt `definition_digest` in
    // `profile_editions.bindings_json` + the matching retry payload. With
    // `previous = Some(v2)` this fails closed with 500 on `previous_digest`
    // (whereas omitting `previous` would return 409 on `current_digest`).
    let mut corrupt_bindings: Vec<PublicationBinding> = serde_json::from_str(&saved_bindings)?;
    corrupt_bindings[0].definition_digest = "0".repeat(64);
    let corrupt_bindings_json = serde_json::to_string(&corrupt_bindings)?;
    hub.write({
        let ed = active_ed_id.to_string();
        move |conn| {
            conn.execute(
                "UPDATE profile_editions SET bindings_json = ?1 WHERE edition_id = ?2",
                params![corrupt_bindings_json, ed],
            )?;
            Ok(())
        }
    })
    .await?;
    let mut hist_unchanged = v2_plan.publication.clone();
    hist_unchanged.expected = ProfileExpected::Existing {
        profile_id: active_profile_id,
        edition_id: active_ed_id,
    };
    hist_unchanged.access_revision = live_rev;
    hist_unchanged.ordered_bindings[0].definition_digest = "0".repeat(64);
    let err = publish_profile(&hub.state, &proof, plan.slug.clone(), hist_unchanged, 0)
        .await
        .err()
        .ok_or("expected 500 on 0-grant unchanged publish with corrupt previous binding digest")?;
    assert_eq!(
        axum::response::IntoResponse::into_response(err).status(),
        http::StatusCode::INTERNAL_SERVER_ERROR
    );
    hub.write({
        let ed = active_ed_id.to_string();
        let bindings = saved_bindings.clone();
        move |conn| {
            conn.execute(
                "UPDATE profile_editions SET bindings_json = ?1 WHERE edition_id = ?2",
                params![bindings, ed],
            )?;
            Ok(())
        }
    })
    .await?;
    // 6c. Unmasked `unchanged == false` historical-only `tool_revisions`
    // corruption: replace the active tool with `up_req`'s tool so the corrupt
    // historical revision is absent from the new bindings and ONLY verified
    // because `previous` is passed into `revisions::read_raw`.
    let hist_binding = &v2_plan.publication.ordered_bindings[0];
    let saved_hist_digest = hist_binding.definition_digest.clone();
    hub.write({
        let tid = hist_binding.tool_id.to_string();
        let ver = hist_binding.tool_version.get();
        move |conn| {
            conn.execute(
                "UPDATE tool_revisions SET definition_digest = ?1 WHERE tool_id = ?2 AND version = ?3",
                params!["0".repeat(64), tid, ver],
            )?;
            Ok(())
        }
    })
    .await?;
    let mut swap_pub = v2_plan.publication.clone();
    swap_pub.expected = ProfileExpected::Existing {
        profile_id: active_profile_id,
        edition_id: active_ed_id,
    };
    swap_pub.access_revision = live_rev;
    swap_pub.ordered_bindings = up_req.ordered_bindings.clone();
    swap_pub.dependencies = up_req.dependencies.clone();
    let err = publish_profile(&hub.state, &proof, plan.slug.clone(), swap_pub, 0)
        .await
        .err()
        .ok_or("expected 500 on 0-grant update with corrupt historical-only tool_revision")?;
    assert_eq!(
        axum::response::IntoResponse::into_response(err).status(),
        http::StatusCode::INTERNAL_SERVER_ERROR
    );
    hub.write({
        let tid = hist_binding.tool_id.to_string();
        let ver = hist_binding.tool_version.get();
        move |conn| {
            conn.execute(
                "UPDATE tool_revisions SET definition_digest = ?1 WHERE tool_id = ?2 AND version = ?3",
                params![saved_hist_digest, tid, ver],
            )?;
            Ok(())
        }
    })
    .await?;
    // 6d. Unmasked `RawEdition::decode` `composition_fits_byte_limit` check:
    // keep `octet_length(bindings_json) + octet_length(dependencies_json)`
    // strictly `<= MAX_API_BODY_BYTES` while `composition()` exceeds
    // `MAX_API_BODY_BYTES` due to the outer JSON wrapper, so `RawEdition::read`
    // passes and `RawEdition::decode` fails closed with 500.
    let mut oversized_bindings = Vec::new();
    let mut idx = 0usize;
    while serde_json::to_string(&oversized_bindings)?.len() + saved_deps.len() + 1500
        < MAX_API_BODY_BYTES
    {
        oversized_bindings.push(PublicationBinding {
            public_name: format!("b{idx:03}"),
            description_override: Some("x".repeat(1000)),
            ..hist_binding.clone()
        });
        idx += 1;
    }
    oversized_bindings.push(PublicationBinding {
        public_name: format!("b{idx:03}"),
        description_override: Some("x".into()),
        ..hist_binding.clone()
    });
    let current_len = serde_json::to_string(&oversized_bindings)?.len() + saved_deps.len();
    let pad_extra = (MAX_API_BODY_BYTES - 10) - current_len;
    if let Some(last) = oversized_bindings.last_mut() {
        last.description_override = Some("x".repeat(1 + pad_extra));
    }
    let oversized_bindings_json = serde_json::to_string(&oversized_bindings)?;
    assert_eq!(
        oversized_bindings_json.len() + saved_deps.len(),
        MAX_API_BODY_BYTES - 10
    );
    hub.write({
        let ed = active_ed_id.to_string();
        move |conn| {
            conn.execute(
                "UPDATE profile_editions SET bindings_json = ?1 WHERE edition_id = ?2",
                params![oversized_bindings_json, ed],
            )?;
            Ok(())
        }
    })
    .await?;
    let err = get_profile(&hub.state, &proof, plan.slug.clone(), None)
        .await
        .err()
        .ok_or("expected 500 on get_profile with oversized decoded composition")?;
    assert_eq!(
        axum::response::IntoResponse::into_response(err).status(),
        http::StatusCode::INTERNAL_SERVER_ERROR
    );
    hub.write({
        let ed = active_ed_id.to_string();
        move |conn| {
            conn.execute(
                "UPDATE profile_editions SET bindings_json = ?1 WHERE edition_id = ?2",
                params![saved_bindings, ed],
            )?;
            Ok(())
        }
    })
    .await?;

    // 7. `read_row_chunk` when a deferred previous revision disappears:
    //    - if `profile_editions` still retains `previous_edition_id` -> 500;
    //    - if the 0-grant historical edition was archive-GC'd -> Ok(None) drift.
    let big_head = hub
        .state
        .storage
        .read_snapshot(|conn| Ok::<_, ApiError>(ProfileHead::read(conn, "big-profile")?))
        .await?
        .ok_or("missing big-profile head")?;
    let big_prev = hub
        .state
        .storage
        .read_snapshot(move |conn| RawEdition::read(conn, big_head, big_head.last_edition_id))
        .await?
        .decode()?;
    // Pick the lexicographically highest ToolId deterministically so it is
    // guaranteed to sit in the deferred tail of `before_digests` (> 1 MiB).
    let dropped_binding = big_prev.ordered_bindings[1..]
        .iter()
        .max_by_key(|b| b.tool_id)
        .ok_or("missing managed binding")?
        .clone();
    let reduced_bindings = vec![big_prev.ordered_bindings[0].clone()];
    let reduced_deps = big_prev.dependencies.clone();
    let checked_gc = hub
        .state
        .storage
        .read_snapshot({
            let prev_clone = big_prev.clone();
            let rb = reduced_bindings.clone();
            let rd = reduced_deps.clone();
            let policy = hub.state.config.egress_policy();
            move |conn| {
                let raw = revisions::read_raw(conn, &rb, &rd, Some(&prev_clone), false)?;
                let mut budget = review::Budget::default();
                raw.verify_inline(max_rt, &policy, &mut budget, false)
            }
        })
        .await?;
    assert!(checked_gc.has_deferred_rows());
    // Delete the deferred historical tool revision while `big_head.last_edition_id`
    // is still in `profile_editions` -> `read_row_chunk` must fail closed with 500.
    let saved_rev_row: (String, String, i64, Option<i64>, String) = hub
        .state
        .storage
        .read_snapshot({
            let tid = dropped_binding.tool_id.to_string();
            let ver = dropped_binding.tool_version.get();
            move |conn| {
                Ok::<_, ApiError>(conn.query_row(
                    "SELECT definition_digest, input_schema_sha256, created_at_ms,
                            stage_expires_at_ms, definition_json
                     FROM tool_revisions WHERE tool_id = ?1 AND version = ?2",
                    params![tid, ver],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                        ))
                    },
                )?)
            }
        })
        .await?;
    hub.write({
        let tid = dropped_binding.tool_id.to_string();
        let ver = dropped_binding.tool_version.get();
        move |conn| {
            conn.execute(
                "DELETE FROM tool_revisions WHERE tool_id = ?1 AND version = ?2",
                params![tid, ver],
            )?;
            Ok(())
        }
    })
    .await?;
    let mut err_status = None;
    let mut checked_gc_loop = checked_gc;
    while checked_gc_loop.has_deferred_rows() {
        let step = hub
            .state
            .storage
            .read_snapshot(move |conn| {
                let res = checked_gc_loop.read_row_chunk(conn);
                Ok::<_, ApiError>((checked_gc_loop, res))
            })
            .await?;
        checked_gc_loop = step.0;
        if let Err(err) = step.1 {
            err_status = Some(axum::response::IntoResponse::into_response(err).status());
            break;
        }
    }
    assert_eq!(err_status, Some(http::StatusCode::INTERNAL_SERVER_ERROR));

    // Restore the revision, build `checked_gc2` pinned to `ed1`, then advance
    // `big-profile` to `ed2` (using only the upstream tool `big_up_ping`) and
    // delete archived `ed1` + the unreferenced revision under full FK checks ->
    // `read_row_chunk` must treat the GC'd 0-grant historical edition as `Ok(None)` drift.
    hub.write({
        let tid = dropped_binding.tool_id.to_string();
        let ver = dropped_binding.tool_version.get();
        move |conn| {
            conn.execute(
                "INSERT INTO tool_revisions (tool_id, version, definition_digest,
                     input_schema_sha256, created_at_ms, stage_expires_at_ms, definition_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    tid,
                    ver,
                    saved_rev_row.0,
                    saved_rev_row.1,
                    saved_rev_row.2,
                    saved_rev_row.3,
                    saved_rev_row.4
                ],
            )?;
            Ok(())
        }
    })
    .await?;
    let mut checked_gc2 = hub
        .state
        .storage
        .read_snapshot({
            let policy = hub.state.config.egress_policy();
            let rb = reduced_bindings.clone();
            let rd = reduced_deps.clone();
            move |conn| {
                let raw = revisions::read_raw(conn, &rb, &rd, Some(&big_prev), false)?;
                let mut budget = review::Budget::default();
                raw.verify_inline(max_rt, &policy, &mut budget, false)
            }
        })
        .await?;
    let big_ed2_plan_bytes = plan_profile(
        &hub.state,
        &proof,
        "big-profile".into(),
        ProfilePlanRequest {
            discovery_mode: DiscoveryMode::Full,
            ordered_bindings: reduced_bindings,
            dependencies: reduced_deps,
        },
        0,
    )
    .await?;
    let big_ed2_plan: ProfilePlan = serde_json::from_slice(&big_ed2_plan_bytes)?;
    let (ed2_outcome, _) = publish_profile(
        &hub.state,
        &proof,
        "big-profile".into(),
        big_ed2_plan.publication,
        0,
    )
    .await?;
    assert_eq!(ed2_outcome, Outcome::Updated);
    hub.write({
        let tid = dropped_binding.tool_id.to_string();
        let ver = dropped_binding.tool_version.get();
        let ed = big_head.last_edition_id.to_string();
        move |conn| {
            conn.execute("DELETE FROM profile_editions WHERE edition_id = ?1", [ed])?;
            conn.execute(
                "DELETE FROM tool_revisions WHERE tool_id = ?1 AND version = ?2",
                params![tid, ver],
            )?;
            Ok(())
        }
    })
    .await?;
    let mut saw_drift = false;
    while checked_gc2.has_deferred_rows() {
        let (next_checked, res) = hub
            .state
            .storage
            .read_snapshot(move |conn| {
                let res = checked_gc2.read_row_chunk(conn);
                Ok::<_, ApiError>((checked_gc2, res))
            })
            .await?;
        checked_gc2 = next_checked;
        if res?.is_none() {
            saw_drift = true;
            break;
        }
    }
    assert!(
        saw_drift,
        "expected Ok(None) drift when 0-grant historical edition was GC'd"
    );

    // 8. Graceful shutdown (`hub.state.stop()`) during streaming aborts
    //    `read_fenced_step` immediately with 503 overloaded and releases permit.
    let cpu_held = Arc::clone(&hub.state.cpu_offload)
        .acquire_many_owned(cpu_total as u32)
        .await?;
    let mut stop_fut = Box::pin(plan_profile(
        &hub.state,
        &proof,
        "up-profile".into(),
        up_req,
        0,
    ));
    tokio::select! {
        res = &mut stop_fut => return Err(format!("plan finished before stop: {res:?}").into()),
        res = tokio::time::timeout(Duration::from_secs(3), async {
            while hub.state.cpu_offload_waiters() < 1 {
                tokio::task::yield_now().await;
            }
        }) => res?,
    }
    hub.state.stop();
    drop(cpu_held);
    let err = stop_fut
        .await
        .err()
        .ok_or("expected 503 overloaded when Hub stops before read_fenced_step")?;
    let resp = axum::response::IntoResponse::into_response(err);
    assert_eq!(resp.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    let body = axum::body::to_bytes(resp.into_body(), 64 * 1024).await?;
    let problem: serde_json::Value = serde_json::from_slice(&body)?;
    assert_eq!(problem["code"], error_codes::OVERLOADED);
    assert_eq!(
        hub.state.profile_reviews.available_permits(),
        initial_reviews
    );

    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn corrupt_conflicting_account_shapes_fail_500_even_when_omitted_from_static_accounts()
-> TestResult {
    use efferian_protocol::{
        AccountId, EditionId, ProfileEdition, ProfileId, PublicationBinding,
        PublicationDependencies, StaticAccountDependency, ToolId,
    };

    let (hub, plan) = planned_profile().await?;
    let first = plan.ordered_bindings[0].clone();
    let second_id = ToolId::new();
    let shared_account = AccountId::new();
    let second_digest = "b".repeat(64);
    let second = PublicationBinding {
        public_name: "ssh-tool".into(),
        tool_id: second_id,
        tool_version: NonZeroU64::MIN,
        definition_digest: second_digest.clone(),
        ..first.clone()
    };
    hub.write({
        let first_id = first.tool_id.to_string();
        let first_ver = first.tool_version.get();
        let second_id = second_id.to_string();
        let shared_account = shared_account.to_string();
        let owner = hub.admin_id.to_string();
        let digest = second_digest.clone();
        move |conn| {
            conn.execute(
                "INSERT INTO accounts (account_id, slug, owner_principal_id, visibility, kind,
                     secret_version, created_at_ms, updated_at_ms, sealed_secret_blob, upstream_id)
                 VALUES (?1, 'shared-corrupt', ?2, 'shared', 'secret_kv', 1, 1000, 1000, X'00', NULL)",
                params![shared_account, owner],
            )?;
            conn.execute(
                "UPDATE tool_revisions SET account_id = ?3
                 WHERE tool_id = ?1 AND version = ?2",
                params![first_id, first_ver, shared_account],
            )?;
            conn.execute(
                "INSERT INTO tools (tool_id, slug, kind, last_version, created_at_ms, updated_at_ms, created_by)
                 VALUES (?1, 'ssh-corrupt', 'ssh', 1, 1000, 1000, ?2)",
                params![second_id, owner],
            )?;
            conn.execute(
                "INSERT INTO tool_revisions (tool_id, version, definition_digest,
                     input_schema_sha256, account_id, created_at_ms, stage_expires_at_ms, definition_json)
                 VALUES (?1, 1, ?2, ?2, ?3, 1000, 2000, '{}')",
                params![second_id, digest, shared_account],
            )?;
            Ok(())
        }
    })
    .await?;

    let both_bindings = vec![first.clone(), second.clone()];
    let with_account = PublicationDependencies {
        static_accounts: vec![StaticAccountDependency {
            account_id: shared_account,
            secret_version: NonZeroU64::MIN,
        }],
        selected_upstreams: Vec::new(),
    };
    let without_account = PublicationDependencies {
        static_accounts: Vec::new(),
        selected_upstreams: Vec::new(),
    };
    let prev_edition = ProfileEdition {
        profile_id: ProfileId::new(),
        edition_id: EditionId::new(),
        history_id: plan.history_id,
        version: NonZeroU64::MIN,
        published_by: hub.admin_id,
        published_at_ms: 1000,
        archive_expires_at_ms: None,
        discovery_mode: DiscoveryMode::Full,
        ordered_bindings: vec![second],
        dependencies: with_account.clone(),
    };

    for (bindings, deps, previous, label) in [
        (&both_bindings, &with_account, None, "in static_accounts"),
        (
            &both_bindings,
            &without_account,
            None,
            "omitted from static_accounts",
        ),
        (
            &vec![first],
            &without_account,
            Some(&prev_edition),
            "across ordered_bindings and before_digests",
        ),
    ] {
        let bindings = bindings.clone();
        let deps = deps.clone();
        let previous = previous.cloned();
        let err = hub
            .state
            .storage
            .read_snapshot(move |conn| {
                Ok::<_, ApiError>(revisions::read_raw(
                    conn,
                    &bindings,
                    &deps,
                    previous.as_ref(),
                    false,
                ))
            })
            .await?
            .err()
            .ok_or_else(|| format!("expected 500 for conflicting account shapes ({label})"))?;
        assert_eq!(
            axum::response::IntoResponse::into_response(err).status(),
            http::StatusCode::INTERNAL_SERVER_ERROR,
            "case: {label}"
        );
    }

    hub.shutdown().await;
    Ok(())
}
