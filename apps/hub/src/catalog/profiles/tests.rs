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
    let state = hub.state.clone();
    let max_runtime_ms = state.config.max_runtime_ms;
    let policy = state.config.egress_policy();
    let raw = hub
        .state
        .storage
        .read_snapshot(move |conn| {
            read_inspection(
                conn,
                &state,
                &proof,
                &slug,
                PreparedIntent::Publish(publication, guard),
            )
        })
        .await?;
    let (write, response, _) = prepare_publish(raw, max_runtime_ms, &policy)?;
    Ok((write, response))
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
async fn profile_reviews_and_upstream_reads_bulkheads_hold_permits_and_wake_on_shutdown()
-> TestResult {
    use std::time::Duration;

    use crate::catalog::upstreams::get_upstream;

    let (hub, plan) = planned_profile().await?;
    let proof = admin(&hub).await?;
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

    // 1. Both plan_profile and get_upstream MUST keep their bulkhead permits
    //    held while queued on cpu_offload, and release them cleanly on cancel.
    let cpu_total = hub.state.cpu_offload.available_permits();
    let cpu_held = Arc::clone(&hub.state.cpu_offload)
        .acquire_many_owned(cpu_total as u32)
        .await?;
    let initial_reviews = hub.state.profile_reviews.available_permits();
    let initial_reads = hub.state.upstream_reads.available_permits();
    {
        let mut plan_fut = Box::pin(plan_profile(
            &hub.state,
            &proof,
            plan.slug.clone(),
            req.clone(),
            0,
        ));
        let mut up_fut = Box::pin(get_upstream(&hub.state, &proof, "ci".to_owned()));
        tokio::select! {
            res = &mut plan_fut => return Err(format!("plan finished with 0 cpu permits: {res:?}").into()),
            res = &mut up_fut => return Err(format!("upstream finished with 0 cpu permits: {res:?}").into()),
            res = tokio::time::timeout(Duration::from_secs(3), async {
                while hub.state.profile_reviews.available_permits() == initial_reviews
                    || hub.state.upstream_reads.available_permits() == initial_reads
                {
                    tokio::task::yield_now().await;
                }
            }) => res?,
        }
        assert_eq!(
            hub.state.profile_reviews.available_permits(),
            initial_reviews - 1
        );
        assert_eq!(
            hub.state.upstream_reads.available_permits(),
            initial_reads - 1
        );
    }
    // Dropping both futures releases both bulkhead permits cleanly once any
    // in-flight ReadPool snapshot returns and drops its Held* guard.
    tokio::time::timeout(Duration::from_secs(3), async {
        while hub.state.profile_reviews.available_permits() != initial_reviews
            || hub.state.upstream_reads.available_permits() != initial_reads
        {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    drop(cpu_held);

    // 2. When saturated, queued callers wake immediately on Hub shutdown (503 overloaded).
    let _reviews_full = Arc::clone(&hub.state.profile_reviews)
        .acquire_many_owned(initial_reviews as u32)
        .await?;
    let _reads_full = Arc::clone(&hub.state.upstream_reads)
        .acquire_many_owned(initial_reads as u32)
        .await?;
    let mut queued_plan = Box::pin(plan_profile(&hub.state, &proof, plan.slug, req, 0));
    let mut queued_up = Box::pin(get_upstream(&hub.state, &proof, "ci".to_owned()));
    assert!(poll!(queued_plan.as_mut()).is_pending());
    assert!(poll!(queued_up.as_mut()).is_pending());
    hub.state.stop();
    let plan_err = tokio::time::timeout(Duration::from_secs(2), queued_plan)
        .await?
        .err()
        .ok_or("expected overloaded on shutdown")?;
    let up_err = tokio::time::timeout(Duration::from_secs(2), queued_up)
        .await?
        .err()
        .ok_or("expected overloaded on shutdown")?;
    for err in [plan_err, up_err] {
        let response = axum::response::IntoResponse::into_response(err);
        assert_eq!(response.status(), http::StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024).await?;
        let problem: serde_json::Value = serde_json::from_slice(&body)?;
        assert_eq!(problem["code"], error_codes::OVERLOADED);
    }
    hub.shutdown().await;
    Ok(())
}
