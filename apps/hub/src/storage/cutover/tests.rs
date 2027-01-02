use std::convert::Infallible;

use efferian_protocol::{
    DiscoveryMode, ExecutionId, ExecutionMode, InvokeKind, PreparedArgumentsDigest,
    PublicationBinding, RequestDigestInput, RequestId, Target, compute_request_digest,
};
use rusqlite::params;

use super::{PlanValidationError as PlanError, SubmissionValidationError as SubmitError, *};
use crate::storage::{
    InsertPermit, OpenMode, ShutdownReport, StorageConfig, WriteTxError,
    executions::{Invocation, InvokeWriteError, NewExecutionWrite},
    tests::{Fixture, TestResult},
};

fn validate_base(tx: &WriteTx<'_>, plan: &Publication) -> Result<(), PlanError> {
    let guard = PublicationGuard::normalize(&mut plan.clone())?;
    guard.check_base(tx.publication_head(&guard, &plan.slug)?, false)
}

fn plan(f: &Fixture) -> Publication {
    Publication {
        hub_id: f.hub_id,
        history_id: f.history_id,
        slug: "demo".to_owned(),
        expected: ProfileExpected::Absent,
        access_revision: 0,
        discovery_mode: DiscoveryMode::Full,
        ordered_bindings: vec![PublicationBinding {
            public_name: "run".to_owned(),
            description_override: None,
            curated_featured: false,
            execution_mode: ExecutionMode::Auto,
            inline_wait_ms: None,
            tool_id: f.tool,
            tool_version: NonZeroU64::MIN,
            definition_digest: f.definition_digest.clone(),
        }],
        dependencies: Default::default(),
    }
}

fn submission(f: &Fixture) -> InvokeRequest {
    InvokeRequest {
        hub_id: f.hub_id,
        history_id: f.history_id,
        caller_principal_id: f.principal,
        request_id: RequestId::new(),
        profile_id: ProfileId::new(),
        edition_id: f.edition_id,
        public_name: "run".to_owned(),
        target: Target::Node { node_id: f.node },
        binding_ref: Some("binding".to_owned()),
        arguments: [("input".to_owned(), serde_json::json!({"n": 1}))]
            .into_iter()
            .collect(),
        wait_ms: Some(5),
    }
}

#[tokio::test]
async fn stale_plan_and_submission_seams_rejected() -> TestResult {
    let fixture = Fixture::create(StorageConfig::default())?;
    let (handle, runtime) = fixture.start()?;
    let new = plan(&fixture);
    let invoke = submission(&fixture);
    let profile_id = invoke.profile_id;
    let edition_id = invoke.edition_id;
    let caller = fixture.principal;
    let token = fixture.token;
    let tool_id = fixture.tool;
    let arguments = PreparedArgumentsDigest::new(&invoke.arguments)?;
    let bindings = serde_json::to_string(&new.ordered_bindings)?;
    let expected = compute_request_digest(&RequestDigestInput {
        invoke_kind: InvokeKind::Profile,
        profile_id: Some(profile_id),
        edition_id: Some(edition_id),
        public_name: &invoke.public_name,
        tool_id: fixture.tool,
        tool_version: NonZeroU64::MIN,
        target: invoke.target,
        binding_ref: invoke.binding_ref.as_deref(),
        arguments: &invoke.arguments,
    })?;
    let generation = handle.admission_generation().ok_or("admission closed")?;
    handle.execute_invocation(generation, 0, move |tx, permit| {
        let changes = tx.conn().total_changes();
        assert!(validate_base(tx, &new).is_ok());
        assert!(matches!(validate_base(tx, &Publication {
            hub_id: HubId::new(), ..new.clone()
        }), Err(PlanError::HubIdentityMismatch)));
        assert!(matches!(validate_base(tx, &Publication {
            history_id: HistoryId::new(), ..new.clone()
        }), Err(PlanError::HistoryChanged)));
        assert_eq!(tx.conn().total_changes(), changes);

        tx.bump_access_revision()?;
        assert!(matches!(validate_base(tx, &new), Err(PlanError::AccessRevisionConflict)));
        let mut new = Publication { access_revision: 1, ..new };
        assert!(validate_base(tx, &new).is_ok());
        let existing = Publication {
            expected: ProfileExpected::Existing { profile_id, edition_id },
            ..new.clone()
        };
        assert!(matches!(validate_base(tx, &existing), Err(PlanError::BaseEditionConflict)));

        // No archived body is needed to validate a disabled profile's base.
        tx.conn().execute(
            "INSERT INTO profiles(profile_id, slug, last_edition_id, last_version, disabled_at_ms, created_at_ms, updated_at_ms)
             VALUES (?1, 'demo', ?2, 1, 0, 0, 0)",
            params![profile_id.to_string(), edition_id.to_string()],
        )?;
        let changes = tx.conn().total_changes();
        assert!(validate_base(tx, &existing).is_ok());
        assert!(matches!(validate_base(tx, &new), Err(PlanError::BaseEditionConflict)));
        for stale in [
            Publication { slug: "other".to_owned(), ..existing.clone() },
            Publication { expected: ProfileExpected::Existing { profile_id: ProfileId::new(), edition_id }, ..existing.clone() },
            Publication { expected: ProfileExpected::Existing { profile_id, edition_id: EditionId::new() }, ..existing.clone() },
        ] {
            assert!(matches!(validate_base(tx, &stale), Err(PlanError::BaseEditionConflict)));
        }
        assert_eq!(tx.conn().total_changes(), changes);

        tx.conn().execute(
            "INSERT INTO profile_editions(edition_id, profile_id, history_id, version, discovery_mode,
                 published_by, published_at_ms, bindings_json, dependencies_json)
             VALUES (?1, ?2, ?3, 1, 'full', ?4, 0, ?5, '{}')",
            params![edition_id.to_string(), profile_id.to_string(), tx.history_id.to_string(), caller.to_string(), bindings],
        )?;
        tx.conn().execute("UPDATE profiles SET active_edition_id = last_edition_id, disabled_at_ms = NULL", [])?;
        assert!(PublicationGuard::normalize(&mut new).and_then(|guard| {
            guard.check_base(tx.publication_head(&guard, "demo")?, true)
        }).is_ok());
        // On version 1, an equal-content Existing retry must name the exact v1
        // edition ID; on version > 1, it must name either the active edition ID
        // or the immediate previous_edition_id (never an unrelated edition ID).
        let mut existing_same = existing.clone();
        assert!(PublicationGuard::normalize(&mut existing_same).and_then(|guard| {
            guard.check_base(tx.publication_head(&guard, "demo")?, true)
        }).is_ok());
        let prev_edition = EditionId::new();
        let mut existing_prev = Publication {
            expected: ProfileExpected::Existing {
                profile_id,
                edition_id: prev_edition,
            },
            ..existing.clone()
        };
        let mut existing_unrelated = Publication {
            expected: ProfileExpected::Existing {
                profile_id,
                edition_id: EditionId::new(),
            },
            ..existing.clone()
        };
        assert!(matches!(
            PublicationGuard::normalize(&mut existing_prev).and_then(|guard| {
                guard.check_base(tx.publication_head(&guard, "demo")?, true)
            }),
            Err(PlanError::BaseEditionConflict)
        ));
        tx.conn().execute(
            "UPDATE profiles SET previous_edition_id = ?1, last_version = 2",
            [prev_edition.to_string()],
        )?;
        assert!(PublicationGuard::normalize(&mut existing_prev).and_then(|guard| {
            guard.check_base(tx.publication_head(&guard, "demo")?, true)
        }).is_ok());
        assert!(matches!(
            PublicationGuard::normalize(&mut existing_unrelated).and_then(|guard| {
                guard.check_base(tx.publication_head(&guard, "demo")?, true)
            }),
            Err(PlanError::BaseEditionConflict)
        ));
        // A stale Absent plan cannot borrow an active edition once version > 1.
        assert!(matches!(
            PublicationGuard::normalize(&mut new).and_then(|guard| {
                guard.check_base(tx.publication_head(&guard, "demo")?, true)
            }),
            Err(PlanError::BaseEditionConflict)
        ));
        tx.conn().execute(
            "UPDATE profiles SET previous_edition_id = NULL, last_version = 1",
            [],
        )?;
        let submit = |tx: &mut WriteTx<'_>, permit: &mut InsertPermit, request: &InvokeRequest| {
            tx.insert_execution(permit, caller, NewExecutionWrite {
                execution_id: ExecutionId::new(),
                invocation: Invocation::Profile(request),
                token,
                arguments: &arguments,
                node_epoch: Some(1),
                credential: None,
                deadline_at_ms: 30_000,
            })
        };
        let changes = tx.conn().total_changes();
        let other_caller = PrincipalId::new_user();
        let other_history = HistoryId::new();
        for (request, expected) in [
            (InvokeRequest { hub_id: HubId::new(), ..invoke.clone() }, SubmitError::HubIdentityMismatch),
            (InvokeRequest { history_id: other_history, ..invoke.clone() }, SubmitError::HistoryChanged),
            (InvokeRequest { caller_principal_id: other_caller, ..invoke.clone() }, SubmitError::CallerMismatch),
        ] {
            assert!(matches!(
                submit(tx, permit, &request),
                Err(WriteTxError::Domain(InvokeWriteError::Submission(error))) if error == expected
            ));
        }
        let key = invoke.request_key();
        for (key, expected) in [
            (RequestKey { origin_history_id: other_history, ..key }, SubmitError::HistoryChanged),
            (RequestKey { caller_principal_id: other_caller, ..key }, SubmitError::CallerMismatch),
        ] {
            assert!(matches!(
                tx.lookup_invocation_replay(caller, key),
                Err(WriteTxError::Domain(InvokeWriteError::Submission(error))) if error == expected
            ));
            let write = NewExecutionWrite {
                execution_id: ExecutionId::new(),
                invocation: Invocation::ToolTest {
                    key,
                    tool_id,
                    tool_version: NonZeroU64::MIN,
                    public_name: &invoke.public_name,
                    target: invoke.target,
                    binding_ref: invoke.binding_ref.as_deref(),
                },
                token,
                arguments: &arguments,
                node_epoch: Some(1),
                credential: None,
                deadline_at_ms: 30_000,
            };
            assert!(matches!(
                tx.insert_execution(permit, caller, write),
                Err(WriteTxError::Domain(InvokeWriteError::Submission(error))) if error == expected
            ));
        }
        assert_eq!(tx.conn().total_changes(), changes);

        let accepted = submit(tx, permit, &invoke)?;
        let recorded = tx.lookup_invocation_replay(caller, key)?
            .ok_or(WriteTxError::InvalidDatabase("missing accepted invocation"))?;
        assert_eq!(recorded.execution_id, accepted.execution_id);
        assert_eq!(recorded.request_digest, expected);
        assert_eq!((recorded.tool_id, recorded.tool_version), (tool_id, NonZeroU64::MIN));
        let (profile, edition, public_name, node_id) = tx.conn().query_row(
            "SELECT profile_id, edition_id, public_name, node_id FROM executions WHERE execution_id = ?1",
            [accepted.execution_id.to_string()],
            |row| Ok((id::<ProfileId>(row, 0)?, id::<EditionId>(row, 1)?, row.get::<_, String>(2)?, id(row, 3)?)),
        )?;
        assert_eq!((profile, edition), (profile_id, edition_id));
        assert_eq!(public_name, invoke.public_name);
        assert_eq!(Target::Node { node_id }, invoke.target);
        let changes = tx.conn().total_changes();
        let retry = submit(tx, permit, &InvokeRequest { wait_ms: None, ..invoke.clone() })?;
        assert!(retry.replayed);
        assert_eq!(retry.execution_id, accepted.execution_id);
        for changed in [
            InvokeRequest { binding_ref: None, ..invoke.clone() },
            InvokeRequest { edition_id: EditionId::new(), ..invoke.clone() },
            InvokeRequest { profile_id: ProfileId::new(), ..invoke.clone() },
            InvokeRequest { public_name: "other".to_owned(), ..invoke.clone() },
        ] {
            assert!(matches!(submit(tx, permit, &changed), Err(WriteTxError::Domain(InvokeWriteError::RequestIdConflict))));
        }
        let second = InvokeRequest { request_id: RequestId::new(), ..invoke.clone() };
        assert!(matches!(submit(tx, permit, &second), Err(WriteTxError::Domain(
            InvokeWriteError::Submission(SubmitError::AdmissionClosed)
        ))));
        assert_eq!(tx.conn().total_changes(), changes);

        // A retained tombstone blocks both changing and reusing the name.
        tx.conn().execute("UPDATE profiles SET active_edition_id = NULL, disabled_at_ms = 1, deleted_at_ms = 1", [])?;
        assert!(matches!(validate_base(tx, &existing), Err(PlanError::BaseEditionConflict)));
        assert!(matches!(validate_base(tx, &new), Err(PlanError::BaseEditionConflict)));
        Ok::<_, WriteTxError<InvokeWriteError>>(())
    }).await?;
    assert_eq!(handle.status_snapshot().await?.events_head_seq, 0);
    assert_eq!(handle.status_snapshot().await?.active_waiters_count, 1);
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn recovery_rejects_current_plan_submission_and_replay_key_before_lookup() -> TestResult {
    let fixture = Fixture::create(StorageConfig::default())?;
    fixture
        .open(OpenMode::Offline)?
        .run_offline_tx(|conn| conn.execute("UPDATE hub_meta SET mode = 'recovery'", []))?;
    let (handle, runtime) = fixture.start()?;
    let new = plan(&fixture);
    let invoke = submission(&fixture);
    let caller = fixture.principal;
    let token = fixture.token;
    let arguments = PreparedArgumentsDigest::new(&invoke.arguments)?;
    let generation = handle.admission_generation().ok_or("admission closed")?;
    handle
        .execute_invocation(generation, 0, move |tx, permit| {
            let changes = tx.conn().total_changes();
            assert!(matches!(
                validate_base(tx, &new),
                Err(PlanError::AdmissionClosed)
            ));
            assert_eq!(
                tx.validate_submission(caller, &invoke),
                Err(SubmitError::AdmissionClosed)
            );
            assert!(matches!(
                tx.lookup_invocation_replay(caller, invoke.request_key()),
                Err(WriteTxError::Domain(InvokeWriteError::Submission(
                    SubmitError::AdmissionClosed
                )))
            ));
            let write = NewExecutionWrite {
                execution_id: ExecutionId::new(),
                invocation: Invocation::Profile(&invoke),
                token,
                arguments: &arguments,
                node_epoch: Some(1),
                credential: None,
                deadline_at_ms: 30_000,
            };
            assert!(matches!(
                tx.insert_execution(permit, caller, write),
                Err(WriteTxError::Domain(InvokeWriteError::Submission(
                    SubmitError::AdmissionClosed
                )))
            ));
            assert_eq!(tx.conn().total_changes(), changes);
            Ok::<_, WriteTxError<Infallible>>(())
        })
        .await?;
    assert_eq!(handle.status_snapshot().await?.events_head_seq, 0);
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn profile_head_fails_closed_on_corrupt_active_and_deleted_invariants() -> TestResult {
    let fixture = Fixture::create(StorageConfig::default())?;
    let (handle, runtime) = fixture.start()?;
    let profile_id = ProfileId::new();
    let ed1 = EditionId::new();
    let ed2 = EditionId::new();
    let admin = fixture.principal;
    let history = fixture.history_id;
    handle
        .execute_work(0, move |tx| {
            let conn = tx.conn();
            conn.execute(
                "INSERT INTO profiles (profile_id, slug, active_edition_id, last_edition_id,
                                       last_version, disabled_at_ms, deleted_at_ms,
                                       created_at_ms, updated_at_ms)
                 VALUES (?1, 'corrupt-head', ?2, ?2, 1, NULL, NULL, 1, 1)",
                params![profile_id.to_string(), ed1.to_string()],
            )?;
            conn.execute(
                "INSERT INTO profile_editions (edition_id, profile_id, history_id, version,
                                               discovery_mode, bindings_json, dependencies_json,
                                               published_by, published_at_ms, archive_expires_at_ms)
                 VALUES (?1, ?2, ?3, 1, 'full', '[]', '{}', ?4, 1, NULL),
                        (?5, ?2, ?3, 2, 'full', '[]', '{}', ?4, 2, 999999)",
                params![
                    ed1.to_string(),
                    profile_id.to_string(),
                    history.to_string(),
                    admin.to_string(),
                    ed2.to_string(),
                ],
            )?;
            assert!(ProfileHead::read(conn, "corrupt-head")?.is_some());

            // Corrupt 1: enabled profile with active_edition_id != last_edition_id.
            conn.execute_batch("PRAGMA ignore_check_constraints = ON;")?;
            conn.execute(
                "UPDATE profiles SET active_edition_id = ?1 WHERE profile_id = ?2",
                params![ed2.to_string(), profile_id.to_string()],
            )?;
            assert!(matches!(
                ProfileHead::read(conn, "corrupt-head"),
                Err(rusqlite::Error::InvalidColumnType(1, _, _))
            ));

            // Corrupt 2: deleted profile with disabled_at_ms IS NULL.
            conn.execute(
                "UPDATE profiles SET active_edition_id = ?1, disabled_at_ms = NULL, deleted_at_ms = 5
                 WHERE profile_id = ?2",
                params![ed1.to_string(), profile_id.to_string()],
            )?;
            assert!(matches!(
                ProfileHead::read(conn, "corrupt-head"),
                Err(rusqlite::Error::InvalidColumnType(1, _, _))
            ));

            // Corrupt 3: version 1 with non-null previous_edition_id, version 2
            // with null previous_edition_id, and previous_edition_id == last_edition_id.
            for (ver, prev) in [
                (1i64, Some(ed2.to_string())),
                (2i64, None),
                (2i64, Some(ed1.to_string())),
            ] {
                conn.execute(
                    "UPDATE profiles SET active_edition_id = ?1, disabled_at_ms = NULL,
                                         deleted_at_ms = NULL, last_version = ?2,
                                         previous_edition_id = ?3
                     WHERE profile_id = ?4",
                    params![ed1.to_string(), ver, prev, profile_id.to_string()],
                )?;
                assert!(matches!(
                    ProfileHead::read(conn, "corrupt-head"),
                    Err(rusqlite::Error::InvalidColumnType(3, _, _))
                ));
            }
            conn.execute_batch("PRAGMA ignore_check_constraints = OFF;")?;
            Ok::<_, WriteTxError<Infallible>>(())
        })
        .await?;
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}
