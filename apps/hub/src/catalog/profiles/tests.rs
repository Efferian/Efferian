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
                &publication.slug,
                PreparedIntent::Publish(&publication, guard),
            )
        })
        .await?;
    Ok(prepare_publish(raw, max_runtime_ms, &policy)?)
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
    let mut second = Box::pin(publish_profile(&hub.state, &proof, plan.slug.clone(), plan));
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
    let (_, bytes) = publish_profile(&hub.state, &proof, plan.slug.clone(), plan).await?;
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
