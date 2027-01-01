//! Profile publication is a compare-and-swap on a single immutable edition.
//! Keep the review and grant projection on the reader. Only compact proofs
//! and the bytes to insert enter the writer queue.

mod review;
mod revisions;
#[cfg(test)]
mod tests;

use std::{collections::BTreeMap, io, num::NonZeroU64, sync::Arc};

use efferian_protocol::{
    ActorId, DisableProfileRequest, DisableProfileResponse, DiscoveryMode, EditionId, Event,
    MAX_API_BODY_BYTES, Outcome, ProfileEdition, ProfileExpected, ProfileId, ProfilePlan,
    ProfilePlanRequest, ProfileState, Publication, PublishResponse, Target, TargetImpact,
    ValidationError, canonical_json_bytes, error_codes, json_fits_byte_limit,
};
use rusqlite::{Connection, params};
use serde::Serialize;
use tokio::sync::OwnedSemaphorePermit;

use super::{Credential, conflict, invalid_input, next_version};
use crate::{
    http::{ApiError, ApiResult, AppState, refresh_admin, refresh_admin_tx},
    storage::{
        CatalogWrite, PriorityKind, RevocationReason, RevocationSignal, StorageError, WriteTx,
        WriteTxError, access_revision,
        cutover::{PlanValidationError, ProfileHead, PublicationGuard},
        id, json, scalar, scalar_text,
    },
};

const ARCHIVE_TTL_MS: i64 = 30 * 86_400_000;
const RESPONSE_BYTES: usize = 8 * 1024 * 1024;

impl From<PlanValidationError> for ApiError {
    fn from(error: PlanValidationError) -> Self {
        use PlanValidationError as Error;
        match error {
            Error::InvalidShape(issue) => {
                invalid_input(issue.path).with_validation_error(issue.error)
            }
            Error::AdmissionClosed => Self::admission_closed(),
            Error::HubIdentityMismatch => Self::conflict(error_codes::HUB_IDENTITY_MISMATCH),
            Error::HistoryChanged => Self::conflict(error_codes::HISTORY_CHANGED),
            Error::AccessRevisionConflict | Error::BaseEditionConflict => conflict(),
            Error::Sqlite(error) => error.into(),
        }
    }
}

impl From<PlanValidationError> for WriteTxError<ApiError> {
    fn from(error: PlanValidationError) -> Self {
        match error {
            PlanValidationError::Sqlite(error) => Self::Sqlite(error),
            other => Self::Domain(other.into()),
        }
    }
}

fn canonical(value: &impl Serialize) -> ApiResult<String> {
    let value = serde_json::to_value(value).map_err(|_| ApiError::internal())?;
    let bytes = canonical_json_bytes(&value).map_err(|_| ApiError::internal())?;
    String::from_utf8(bytes).map_err(|_| ApiError::internal())
}

fn read_edition(
    conn: &Connection,
    head: ProfileHead,
    edition_id: EditionId,
) -> ApiResult<(ProfileEdition, usize)> {
    let mut stmt = conn.prepare_cached(
        "SELECT history_id, version, discovery_mode, published_by, published_at_ms,
                archive_expires_at_ms, octet_length(bindings_json) + octet_length(dependencies_json),
                bindings_json, dependencies_json
         FROM profile_editions WHERE profile_id = ?1 AND edition_id = ?2",
    )?;
    let mut rows = stmt.query(params![head.profile_id.to_string(), edition_id.to_string()])?;
    let Some(row) = rows.next()? else {
        return Err(if head.active() == Some(edition_id) {
            ApiError::internal()
        } else {
            ApiError::not_found()
        });
    };
    let bytes = row.get(6)?;
    if bytes > MAX_API_BODY_BYTES {
        return Err(ApiError::internal());
    }
    let edition = ProfileEdition {
        profile_id: head.profile_id,
        edition_id,
        history_id: id(row, 0)?,
        version: NonZeroU64::new(row.get(1)?).ok_or_else(ApiError::internal)?,
        discovery_mode: scalar(row, 2)?,
        published_by: id(row, 3)?,
        published_at_ms: row.get(4)?,
        archive_expires_at_ms: row.get(5)?,
        ordered_bindings: json(row, 7)?,
        dependencies: json(row, 8)?,
    };
    if !edition.is_normalized()
        || (edition.archive_expires_at_ms.is_none() != (head.active() == Some(edition_id)))
        || (edition.version == head.last_version) != (edition_id == head.last_edition_id)
        || edition.version > head.last_version
    {
        return Err(ApiError::internal());
    }
    Ok((edition, bytes))
}

pub(crate) async fn get_profile(
    state: &AppState,
    credential: &Credential,
    slug: String,
    requested: Option<EditionId>,
) -> ApiResult<ProfileState> {
    let proof = credential.clone();
    let clock = state.clock.clone();
    let hub_id = *state.storage.hub_id();
    let history_id = *state.storage.history_id();
    state
        .storage
        .read_snapshot(move |conn| {
            refresh_admin(conn, &proof, clock.wall_now_ms())?;
            let head = ProfileHead::read(conn, &slug)?
                .filter(|h| !h.deleted)
                .ok_or_else(ApiError::not_found)?;
            let edition = requested
                .or(head.active())
                .map(|id| read_edition(conn, head, id).map(|(edition, _)| edition))
                .transpose()?;
            Ok(ProfileState {
                hub_id,
                history_id,
                slug,
                profile_id: head.profile_id,
                active_edition_id: head.active(),
                last_edition_id: head.last_edition_id,
                last_version: head.last_version,
                disabled_at_ms: head.disabled_at_ms,
                access_revision: access_revision(conn)?,
                edition,
            })
        })
        .await
}

/// SQLite can allocate a new overflow chain before releasing the old one
/// when a NULL timestamp becomes an integer. A disable must still fit in
/// the control reserve. Keep the bounded, exact bytes in this savepoint
/// and release their pages for reuse before putting the archived row back.
fn archive_on_disable(tx: &WriteTx<'_>, edition: EditionId) -> Result<(), StorageError> {
    let id = edition.to_string();
    let conn = tx.conn();
    let (bindings, dependencies): (String, String) = conn
        .prepare_cached(
            "SELECT bindings_json, dependencies_json FROM profile_editions
             WHERE edition_id = ?1 AND archive_expires_at_ms IS NULL
               AND octet_length(bindings_json) + octet_length(dependencies_json) <= ?2",
        )?
        .query_row(params![id, MAX_API_BODY_BYTES], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?;
    // Keep the row and its foreign keys in place. No other reader can see
    // the intermediate values, even if the second update fails.
    conn.prepare_cached(
        "UPDATE profile_editions SET bindings_json = '[]', dependencies_json = '{}'
         WHERE edition_id = ?1",
    )?
    .execute([&id])?;
    conn.prepare_cached(
        "UPDATE profile_editions SET archive_expires_at_ms = ?2,
                bindings_json = ?3, dependencies_json = ?4 WHERE edition_id = ?1",
    )?
    .execute(params![
        id,
        tx.now_ms().saturating_add(ARCHIVE_TTL_MS),
        bindings,
        dependencies
    ])?;
    Ok(())
}

pub(crate) async fn disable_profile(
    state: &AppState,
    credential: &Credential,
    slug: String,
    request: DisableProfileRequest,
) -> ApiResult<DisableProfileResponse> {
    if i64::try_from(request.access_revision).is_err() {
        return Err(invalid_input("/access_revision")
            .with_validation_error(ValidationError::InvalidField("access revision")));
    }
    let proof = credential.clone();
    state
        .storage
        .execute_priority(PriorityKind::DisableProfile, move |tx| {
            disable(tx, &proof, slug, request)
        })
        .await
        .map_err(Into::into)
}

fn disable(
    tx: &mut WriteTx<'_>,
    proof: &Credential,
    slug: String,
    request: DisableProfileRequest,
) -> Result<DisableProfileResponse, WriteTxError<ApiError>> {
    refresh_admin_tx(tx, proof)?;
    let head = ProfileHead::read(tx.conn(), &slug)?
        .filter(|h| !h.deleted)
        .ok_or_else(|| WriteTxError::Domain(ApiError::not_found()))?;
    if head.profile_id != request.profile_id
        || head.active() != Some(request.edition_id)
        || access_revision(tx.conn())? != request.access_revision
        || request.access_revision == i64::MAX as u64
    {
        return Err(WriteTxError::Domain(conflict()));
    }
    archive_on_disable(tx, request.edition_id)?;
    tx.conn()
        .prepare_cached(
            "UPDATE profiles SET active_edition_id = NULL, disabled_at_ms = ?2, updated_at_ms = ?2
         WHERE profile_id = ?1",
        )?
        .execute(params![head.profile_id.to_string(), tx.now_ms()])?;
    let revision = tx.bump_access_revision()?;
    tx.stage_revocation(RevocationSignal {
        reason: RevocationReason::ProfileDisabled(head.profile_id),
        affected_principals: Vec::new(),
        affected_nodes: Vec::new(),
    });
    Ok(DisableProfileResponse {
        hub_id: tx.hub_id,
        history_id: tx.history_id,
        slug,
        profile_id: request.profile_id,
        edition_id: request.edition_id,
        access_revision: revision as u64,
        disabled_at_ms: tx.now_ms(),
    })
}

enum PreparedIntent<'a> {
    Plan(ProfilePlanRequest),
    Publish(&'a Publication, PublicationGuard),
}

struct RawInspection {
    publication: Publication,
    outcome: Outcome,
    head: Option<ProfileHead>,
    previous: Option<ProfileEdition>,
    unchanged: bool,
    guard: PublicationGuard,
    groups: BTreeMap<Target, TargetImpact>,
    revisions: revisions::RawRevisions,
    budget: review::Budget,
    archived_bytes: usize,
    preview: bool,
}

struct HeldRawInspection {
    raw: RawInspection,
    _permit: OwnedSemaphorePermit,
}

async fn acquire_review_permit(state: &AppState) -> ApiResult<OwnedSemaphorePermit> {
    let mut shutdown = state.shutdown_receiver();
    if *shutdown.borrow() {
        return Err(ApiError::overloaded());
    }
    tokio::select! {
        biased;
        _ = shutdown.wait_for(|shutting_down| *shutting_down) => Err(ApiError::overloaded()),
        permit = Arc::clone(&state.profile_reviews).acquire_owned() => {
            permit.map_err(|_| ApiError::internal())
        }
    }
}

fn read_inspection(
    conn: &Connection,
    state: &AppState,
    credential: &Credential,
    slug: &str,
    intent: PreparedIntent<'_>,
) -> ApiResult<RawInspection> {
    refresh_admin(conn, credential, state.clock.wall_now_ms())?;
    let hub_id = *state.storage.hub_id();
    let history_id = *state.storage.history_id();
    let access_revision = access_revision(conn)?;
    let head = ProfileHead::read(conn, slug)?;
    let preview = matches!(intent, PreparedIntent::Plan(_));
    let (publication, guard) = match intent {
        PreparedIntent::Plan(request) => {
            let mut publication = Publication {
                hub_id,
                history_id,
                access_revision,
                slug: slug.to_owned(),
                expected: head.map_or(ProfileExpected::Absent, |h| ProfileExpected::Existing {
                    profile_id: h.profile_id,
                    edition_id: h.last_edition_id,
                }),
                discovery_mode: request.discovery_mode,
                ordered_bindings: request.ordered_bindings,
                dependencies: request.dependencies,
            };
            let guard = PublicationGuard::normalize(&mut publication)?;
            (publication, guard)
        }
        PreparedIntent::Publish(plan, guard) => (plan.clone(), guard),
    };
    guard.check_installation(
        hub_id,
        history_id,
        state.storage.hub_mode(),
        access_revision,
    )?;
    if head.is_some_and(|h| h.deleted) {
        return Err(conflict());
    }

    let (previous, archived_bytes) = match head.and_then(|h| h.active().map(|id| (h, id))) {
        Some((head, id)) => {
            let (edition, bytes) = read_edition(conn, head, id)?;
            (Some(edition), bytes)
        }
        None => (None, 0),
    };
    let unchanged = previous
        .as_ref()
        .is_some_and(|edition| edition.matches_composition(&publication));
    guard.check_base(head, unchanged)?;
    let outcome = match head {
        None => Outcome::Created,
        Some(_) if unchanged => Outcome::Unchanged,
        Some(h) => {
            next_version(h.last_version)?;
            Outcome::Updated
        }
    };
    let mut budget = review::Budget::default();
    let groups = review::grants(conn, head, unchanged, &mut budget)?;
    let previous_for_revisions = previous.as_ref().filter(|_| preview || !groups.is_empty());
    let policy = state.config.egress_policy();
    let revisions =
        revisions::read_raw(conn, &policy, &publication, previous_for_revisions, preview)?;
    Ok(RawInspection {
        publication,
        outcome,
        head,
        previous,
        unchanged,
        guard,
        groups,
        revisions,
        budget,
        archived_bytes,
        preview,
    })
}

impl RawInspection {
    fn finish(
        mut self,
        max_runtime_ms: u64,
        policy: &efferian_protocol::EgressPolicy,
    ) -> ApiResult<(
        ProfilePlan,
        revisions::Proofs,
        Option<ProfileHead>,
        PublicationGuard,
        usize,
    )> {
        if self.preview && !json_fits_byte_limit(&self.publication, MAX_API_BODY_BYTES) {
            return Err(ApiError::too_large());
        }
        let checked =
            self.revisions
                .verify(&self.publication, max_runtime_ms, policy, &mut self.budget)?;
        let (diff, impact) = review::project(
            self.groups,
            self.head,
            self.previous.as_ref(),
            &self.publication,
            self.unchanged,
            checked.facts,
            &mut self.budget,
        )?;
        let plan = ProfilePlan {
            publication: self.publication,
            outcome: self.outcome,
            diff,
            impact,
        };
        Ok((
            plan,
            checked.proofs,
            self.head,
            self.guard,
            self.archived_bytes,
        ))
    }
}

/// Encode a review/publish reply in a single pass while enforcing the 8 MiB
/// ceiling before growing past it. Run on `cpu_offload` outside `ReadPool`.
fn encode_report(report: &impl Serialize) -> ApiResult<Vec<u8>> {
    struct BoundedWriter {
        buf: Vec<u8>,
        overflow: bool,
    }

    impl io::Write for BoundedWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let Some(next) = self.buf.len().checked_add(bytes.len()) else {
                self.overflow = true;
                return Err(io::ErrorKind::FileTooLarge.into());
            };
            if next > RESPONSE_BYTES {
                self.overflow = true;
                return Err(io::ErrorKind::FileTooLarge.into());
            }
            self.buf.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mut writer = BoundedWriter {
        buf: Vec::new(),
        overflow: false,
    };
    match serde_json::to_writer(&mut writer, report) {
        Ok(()) => Ok(writer.buf),
        Err(_) if writer.overflow => Err(ApiError::too_large()),
        Err(_) => Err(ApiError::internal()),
    }
}

pub(crate) async fn plan_profile(
    state: &AppState,
    credential: &Credential,
    slug: String,
    mut request: ProfilePlanRequest,
) -> ApiResult<Vec<u8>> {
    request
        .normalize_with_path()
        .map_err(|issue| invalid_input(issue.path).with_validation_error(issue.error))?;
    let permit = acquire_review_permit(state).await?;
    let (app, proof) = (state.clone(), credential.clone());
    let held = state
        .storage
        .read_snapshot(move |conn| {
            let raw = read_inspection(conn, &app, &proof, &slug, PreparedIntent::Plan(request))?;
            Ok::<_, ApiError>(HeldRawInspection {
                raw,
                _permit: permit,
            })
        })
        .await?;
    let max_runtime_ms = state.config.max_runtime_ms;
    let policy = state.config.egress_policy();
    state
        .run_cpu(move || {
            let _permit = held._permit;
            let raw = held.raw;
            let (plan, _, _, _, _) = raw.finish(max_runtime_ms, &policy)?;
            encode_report(&plan)
        })
        .await?
}

struct Write {
    guard: PublicationGuard,
    head: Option<ProfileHead>,
    dependencies: revisions::Proofs,
    slug: String,
    insert: Option<NewEdition>,
}

struct NewEdition {
    archived_bytes: usize,
    profile_id: ProfileId,
    edition_id: EditionId,
    version: NonZeroU64,
    mode: DiscoveryMode,
    bindings: String,
    dependencies_json: String,
}

fn prepare_publish(
    raw: RawInspection,
    max_runtime_ms: u64,
    policy: &efferian_protocol::EgressPolicy,
) -> ApiResult<(Write, PublishResponse)> {
    let (
        ProfilePlan {
            publication: plan,
            impact,
            outcome,
            ..
        },
        dependencies,
        head,
        guard,
        archived_bytes,
    ) = raw.finish(max_runtime_ms, policy)?;
    let (profile_id, edition_id, version) = match head {
        None => (ProfileId::new(), EditionId::new(), NonZeroU64::MIN),
        Some(head) if outcome == Outcome::Unchanged => {
            (head.profile_id, head.last_edition_id, head.last_version)
        }
        Some(head) => (
            head.profile_id,
            EditionId::new(),
            next_version(head.last_version)?,
        ),
    };
    let response = PublishResponse {
        hub_id: plan.hub_id,
        history_id: plan.history_id,
        slug: plan.slug.clone(),
        profile_id,
        edition_id,
        version,
        access_revision: plan.access_revision,
        outcome,
        impact,
    };
    let insert = match outcome {
        Outcome::Unchanged => None,
        Outcome::Created | Outcome::Updated => Some(NewEdition {
            profile_id,
            edition_id,
            version,
            mode: plan.discovery_mode,
            bindings: canonical(&plan.ordered_bindings)?,
            dependencies_json: canonical(&plan.dependencies)?,
            archived_bytes,
        }),
    };
    Ok((
        Write {
            guard,
            head,
            dependencies,
            slug: plan.slug,
            insert,
        },
        response,
    ))
}

impl Write {
    fn work_bytes(&self, proof: &Credential) -> usize {
        size_of::<Self>()
            + size_of::<Credential>()
            + proof.verifier().len()
            + self.slug.capacity()
            + self.insert.as_ref().map_or(0, |row| {
                row.bindings.capacity() + row.dependencies_json.capacity()
            })
            + self.dependencies.heap_bytes()
    }

    /// False asks for a fresh read of the original request. The savepoint
    /// has made no changes in that case, even in a group commit.
    fn commit(
        self,
        tx: &mut WriteTx<'_>,
        proof: &Credential,
    ) -> Result<bool, WriteTxError<ApiError>> {
        let author = refresh_admin_tx(tx, proof)?.caller.principal_id;
        let head = tx.publication_head(&self.guard, &self.slug)?;
        if head != self.head || !self.dependencies.confirm_tx(tx.conn())? {
            return Ok(false);
        }
        let Some(next) = self.insert else {
            return Ok(true);
        };
        let charge = CatalogWrite::Edition {
            bindings_bytes: next.bindings.len(),
            dependencies_bytes: next.dependencies_json.len(),
            archived_bytes: next.archived_bytes,
            new_profile: head.is_none(),
        };

        tx.write_catalog(charge, |tx| {
            let profile = next.profile_id.to_string();
            let edition = next.edition_id.to_string();
            let now = tx.now_ms();
            if let Some(head) = head {
                if let Some(active) = head.active() {
                    let changed = tx.conn().prepare_cached(
                        "UPDATE profile_editions SET archive_expires_at_ms = ?3
                         WHERE profile_id = ?1 AND edition_id = ?2 AND archive_expires_at_ms IS NULL",
                    )?.execute(params![profile, active.to_string(), now.saturating_add(ARCHIVE_TTL_MS)])?;
                    if changed != 1 {
                        return Err(StorageError::InvalidDatabase("missing active edition"));
                    }
                }
                tx.conn().prepare_cached(
                    "UPDATE profiles SET active_edition_id = ?2, last_edition_id = ?2,
                        last_version = ?3, disabled_at_ms = NULL, updated_at_ms = ?4 WHERE profile_id = ?1",
                )?.execute(params![profile, edition, next.version.get(), now])?;
            } else {
                tx.conn().prepare_cached(
                    "INSERT INTO profiles(profile_id, slug, active_edition_id, last_edition_id,
                        last_version, created_at_ms, updated_at_ms) VALUES (?1, ?2, ?3, ?3, 1, ?4, ?4)",
                )?.execute(params![profile, self.slug, edition, now])?;
            }
            tx.conn().prepare_cached(
                "INSERT INTO profile_editions(edition_id, profile_id, history_id, version,
                    discovery_mode, published_by, published_at_ms, bindings_json, dependencies_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )?.execute(params![
                edition, profile, tx.history_id.to_string(), next.version.get(), scalar_text(next.mode)?,
                author.to_string(), now, next.bindings, next.dependencies_json,
            ])?;
            tx.mark_published(self.dependencies.keys());
            tx.append_event(ActorId::Principal(author), Event::ProfilePublished(next.profile_id))
        })?;
        Ok(true)
    }
}

pub(crate) async fn publish_profile(
    state: &AppState,
    credential: &Credential,
    slug: String,
    mut request: Publication,
) -> ApiResult<(Outcome, Vec<u8>)> {
    if request.slug != slug {
        return Err(
            invalid_input("/slug").with_validation_error(ValidationError::InvalidField("slug"))
        );
    }
    let guard = PublicationGuard::normalize(&mut request)?;
    if !json_fits_byte_limit(&request, MAX_API_BODY_BYTES) {
        return Err(ApiError::too_large());
    }
    let request = Arc::new(request);
    let max_runtime_ms = state.config.max_runtime_ms;
    let policy = state.config.egress_policy();
    for _ in 0..=2 {
        let permit = acquire_review_permit(state).await?;
        let (app, proof) = (state.clone(), credential.clone());
        let slug = slug.clone();
        let original = Arc::clone(&request);
        let held = state
            .storage
            .read_snapshot(move |conn| {
                let raw = read_inspection(
                    conn,
                    &app,
                    &proof,
                    &slug,
                    PreparedIntent::Publish(&original, guard),
                )?;
                Ok::<_, ApiError>(HeldRawInspection {
                    raw,
                    _permit: permit,
                })
            })
            .await?;
        let policy = policy.clone();
        let (write, response) = state
            .run_cpu(move || {
                let _permit = held._permit;
                let raw = held.raw;
                let (write, result) = prepare_publish(raw, max_runtime_ms, &policy)?;
                let response = (result.outcome, encode_report(&result)?);
                Ok::<_, ApiError>((write, response))
            })
            .await??;
        let proof = credential.clone();
        let bytes = write.work_bytes(&proof);
        if state
            .storage
            .execute_work(bytes, move |tx| write.commit(tx, &proof))
            .await?
        {
            return Ok(response);
        }
    }
    Err(ApiError::overloaded())
}
