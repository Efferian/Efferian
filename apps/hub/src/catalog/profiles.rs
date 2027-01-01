//! Profile publication is a compare-and-swap on a single immutable edition.
//! Keep the review and grant projection on the reader. Only compact proofs
//! and the bytes to insert enter the writer queue.

pub(in crate::catalog) mod review;
mod revisions;
#[cfg(test)]
mod tests;

use std::{collections::BTreeMap, io, num::NonZeroU64, sync::Arc};

use efferian_protocol::{
    ActorId, DisableProfileRequest, DisableProfileResponse, DiscoveryMode, EditionId, Event,
    HistoryId, HubId, MAX_API_BODY_BYTES, Outcome, PrincipalId, ProfileEdition, ProfileExpected,
    ProfileId, ProfilePlan, ProfilePlanRequest, ProfileState, Publication, PublishResponse, Target,
    TargetImpact, ValidationError, canonical_json_bytes, error_codes, json_fits_byte_limit,
};
use rusqlite::{Connection, params};
use serde::Serialize;

use super::{
    Credential, Held, conflict, invalid_input, next_version, upstreams::DiscoverySnapshot,
};
use crate::{
    http::{ApiError, ApiResult, AppState, JSON_OFFLOAD_BYTES, refresh_admin},
    storage::{
        CatalogWrite, PriorityKind, RevocationReason, RevocationSignal, StorageError, WriteTx,
        WriteTxError, access_revision,
        cutover::{PlanValidationError, ProfileHead, PublicationGuard},
        id, scalar, scalar_text,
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

struct RawEdition {
    profile_id: ProfileId,
    edition_id: EditionId,
    history_id: HistoryId,
    version: NonZeroU64,
    discovery_mode: DiscoveryMode,
    published_by: PrincipalId,
    published_at_ms: i64,
    archive_expires_at_ms: Option<i64>,
    bytes: usize,
    bindings_json: String,
    dependencies_json: String,
}

impl RawEdition {
    fn read(conn: &Connection, head: ProfileHead, edition_id: EditionId) -> ApiResult<Self> {
        let mut stmt = conn.prepare_cached(
            "SELECT history_id, version, discovery_mode, published_by, published_at_ms,
                    archive_expires_at_ms, octet_length(bindings_json) + octet_length(dependencies_json),
                    CASE WHEN octet_length(bindings_json) + octet_length(dependencies_json) <= ?3
                         THEN bindings_json END,
                    CASE WHEN octet_length(bindings_json) + octet_length(dependencies_json) <= ?3
                         THEN dependencies_json END
             FROM profile_editions WHERE profile_id = ?1 AND edition_id = ?2",
        )?;
        let mut rows = stmt.query(params![
            head.profile_id.to_string(),
            edition_id.to_string(),
            MAX_API_BODY_BYTES,
        ])?;
        let Some(row) = rows.next()? else {
            return Err(if head.active() == Some(edition_id) {
                ApiError::internal()
            } else {
                ApiError::not_found()
            });
        };
        let bytes: usize = row.get(6)?;
        let version = NonZeroU64::new(row.get(1)?).ok_or_else(ApiError::internal)?;
        let archive_expires_at_ms: Option<i64> = row.get(5)?;
        let bindings_json = row
            .get::<_, Option<String>>(7)?
            .ok_or_else(ApiError::internal)?;
        let dependencies_json = row
            .get::<_, Option<String>>(8)?
            .ok_or_else(ApiError::internal)?;
        let published_by: PrincipalId = id(row, 3)?;
        if bytes > MAX_API_BODY_BYTES
            || !published_by.matches_kind(efferian_protocol::PrincipalKind::Admin)
            || (archive_expires_at_ms.is_none() != (head.active() == Some(edition_id)))
            || (version == head.last_version) != (edition_id == head.last_edition_id)
            || version > head.last_version
        {
            return Err(ApiError::internal());
        }
        Ok(Self {
            profile_id: head.profile_id,
            edition_id,
            history_id: id(row, 0)?,
            version,
            discovery_mode: scalar(row, 2)?,
            published_by,
            published_at_ms: row.get(4)?,
            archive_expires_at_ms,
            bytes,
            bindings_json,
            dependencies_json,
        })
    }

    fn decode(self) -> ApiResult<ProfileEdition> {
        let edition = ProfileEdition {
            profile_id: self.profile_id,
            edition_id: self.edition_id,
            history_id: self.history_id,
            version: self.version,
            discovery_mode: self.discovery_mode,
            published_by: self.published_by,
            published_at_ms: self.published_at_ms,
            archive_expires_at_ms: self.archive_expires_at_ms,
            ordered_bindings: serde_json::from_str(&self.bindings_json)
                .map_err(|_| ApiError::internal())?,
            dependencies: serde_json::from_str(&self.dependencies_json)
                .map_err(|_| ApiError::internal())?,
        };
        if !edition.is_normalized() || !edition.composition_fits_byte_limit(MAX_API_BODY_BYTES) {
            return Err(ApiError::internal());
        }
        Ok(edition)
    }
}

struct ProfileSnapshot {
    hub_id: HubId,
    history_id: HistoryId,
    slug: String,
    head: ProfileHead,
    access_revision: u64,
    raw_edition: Option<RawEdition>,
}

pub(crate) async fn get_profile(
    state: &AppState,
    credential: &Credential,
    slug: String,
    requested: Option<EditionId>,
) -> ApiResult<Vec<u8>> {
    let permit = state.acquire_permit(&state.catalog_reads).await?;
    let proof = credential.clone();
    let clock = state.clock.clone();
    let hub_id = *state.storage.hub_id();
    let history_id = *state.storage.history_id();
    let held = state
        .storage
        .read_snapshot(move |conn| {
            refresh_admin(conn, &proof, clock.wall_now_ms())?;
            let head = ProfileHead::read(conn, &slug)?
                .filter(|h| !h.deleted)
                .ok_or_else(ApiError::not_found)?;
            let raw_edition = requested
                .or(head.active())
                .map(|id| RawEdition::read(conn, head, id))
                .transpose()?;
            Ok::<_, ApiError>(Held::new(
                ProfileSnapshot {
                    hub_id,
                    history_id,
                    slug,
                    head,
                    access_revision: access_revision(conn)?,
                    raw_edition,
                },
                permit,
            ))
        })
        .await?;
    state
        .run_cpu(move || {
            held.finish(|snap| {
                let edition = snap.raw_edition.map(RawEdition::decode).transpose()?;
                let profile = ProfileState {
                    hub_id: snap.hub_id,
                    history_id: snap.history_id,
                    slug: snap.slug,
                    profile_id: snap.head.profile_id,
                    active_edition_id: snap.head.active(),
                    last_edition_id: snap.head.last_edition_id,
                    last_version: snap.head.last_version,
                    disabled_at_ms: snap.head.disabled_at_ms,
                    access_revision: snap.access_revision,
                    edition,
                };
                serde_json::to_vec(&profile).map_err(|_| ApiError::internal())
            })
        })
        .await?
}

/// SQLite can allocate a new overflow chain before releasing the old one
/// when a NULL timestamp becomes an integer. A disable must still fit in
/// the control reserve. Keep the bounded, exact bytes in this savepoint
/// and release their pages for reuse before putting the archived row back.
fn archive_on_disable(
    tx: &WriteTx<'_>,
    profile_id: ProfileId,
    edition: EditionId,
) -> Result<(), StorageError> {
    let profile = profile_id.to_string();
    let id = edition.to_string();
    let conn = tx.conn();
    let (bindings, dependencies): (String, String) = conn
        .prepare_cached(
            "SELECT bindings_json, dependencies_json FROM profile_editions
             WHERE profile_id = ?1 AND edition_id = ?2 AND archive_expires_at_ms IS NULL
               AND octet_length(bindings_json) + octet_length(dependencies_json) <= ?3",
        )?
        .query_row(params![profile, id, MAX_API_BODY_BYTES], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?;
    // Keep the row and its foreign keys in place. No other reader can see
    // the intermediate values, even if the second update fails.
    conn.prepare_cached(
        "UPDATE profile_editions SET bindings_json = '[]', dependencies_json = '{}'
         WHERE profile_id = ?1 AND edition_id = ?2",
    )?
    .execute(params![&profile, &id])?;
    conn.prepare_cached(
        "UPDATE profile_editions SET archive_expires_at_ms = ?3,
                bindings_json = ?4, dependencies_json = ?5
         WHERE profile_id = ?1 AND edition_id = ?2",
    )?
    .execute(params![
        profile,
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
    refresh_admin(tx.conn(), proof, tx.now_ms())?;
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
    archive_on_disable(tx, head.profile_id, request.edition_id)?;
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

enum RawTarget {
    Plan {
        request: Arc<ProfilePlanRequest>,
        slug: String,
    },
    Publish(Arc<Publication>),
}

impl RawTarget {
    fn is_plan(&self) -> bool {
        matches!(self, Self::Plan { .. })
    }

    fn into_publication(self, guard: PublicationGuard) -> Publication {
        match self {
            Self::Plan { request, slug } => {
                guard.into_publication(slug, Arc::unwrap_or_clone(request))
            }
            Self::Publish(plan) => Arc::unwrap_or_clone(plan),
        }
    }
}

#[derive(Clone)]
enum PreparedIntent {
    Plan(Arc<ProfilePlanRequest>),
    Publish(Arc<Publication>, PublicationGuard),
}

type CachedPrevious = (EditionId, Arc<ProfileEdition>, usize);

struct InspectionMeta {
    outcome: Outcome,
    head: Option<ProfileHead>,
    previous: Option<Arc<ProfileEdition>>,
    unchanged: bool,
    guard: PublicationGuard,
    groups: BTreeMap<Target, TargetImpact>,
    budget: review::Budget,
    archived_bytes: usize,
}

struct RawInspection {
    target: RawTarget,
    meta: InspectionMeta,
    grants_too_large: bool,
    revisions: revisions::RawRevisions,
}

enum InspectionRead {
    NeedsPrevious(RawEdition),
    Ready(Box<RawInspection>),
}

struct InspectionParts {
    publication: Publication,
    meta: InspectionMeta,
}

fn read_inspection(
    conn: &Connection,
    state: &AppState,
    credential: &Credential,
    slug: &str,
    intent: PreparedIntent,
    cached_previous: Option<&CachedPrevious>,
) -> ApiResult<InspectionRead> {
    refresh_admin(conn, credential, state.clock.wall_now_ms())?;
    let hub_id = *state.storage.hub_id();
    let history_id = *state.storage.history_id();
    let snapshot_access_revision = access_revision(conn)?;
    let head = ProfileHead::read(conn, slug)?;
    let (target, guard) = match intent {
        PreparedIntent::Plan(request) => {
            let expected = head.map_or(ProfileExpected::Absent, |h| ProfileExpected::Existing {
                profile_id: h.profile_id,
                edition_id: h.last_edition_id,
            });
            let guard =
                PublicationGuard::new(hub_id, history_id, snapshot_access_revision, expected);
            (
                RawTarget::Plan {
                    request,
                    slug: slug.to_owned(),
                },
                guard,
            )
        }
        PreparedIntent::Publish(plan, guard) => (RawTarget::Publish(plan), guard),
    };
    guard.check_installation(
        hub_id,
        history_id,
        state.storage.hub_mode(),
        snapshot_access_revision,
    )?;
    if head.is_some_and(|h| h.deleted) {
        return Err(conflict());
    }

    let preview = target.is_plan();
    let (discovery_mode, ordered_bindings, dependencies) = match &target {
        RawTarget::Plan { request, .. } => (
            request.discovery_mode,
            request.ordered_bindings.as_slice(),
            &request.dependencies,
        ),
        RawTarget::Publish(plan) => (
            plan.discovery_mode,
            plan.ordered_bindings.as_slice(),
            &plan.dependencies,
        ),
    };

    // Never JSON-parse `profile_editions` on `ReadPool`: return the raw bytes
    // for offloaded decoding on a cache miss and reuse the decoded immutable
    // edition on the next snapshot.
    let (previous, archived_bytes) = match head.and_then(|h| h.active().map(|id| (h, id))) {
        Some((head, id)) => match cached_previous {
            Some((cached_id, edition, bytes)) if *cached_id == id => {
                (Some(Arc::clone(edition)), *bytes)
            }
            _ => {
                return Ok(InspectionRead::NeedsPrevious(RawEdition::read(
                    conn, head, id,
                )?));
            }
        },
        None => (None, 0),
    };
    let unchanged = previous.as_ref().is_some_and(|edition| {
        edition.discovery_mode == discovery_mode
            && edition.ordered_bindings.as_slice() == ordered_bindings
            && &edition.dependencies == dependencies
    });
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
    let mut grant_scan = review::grants(conn, head, unchanged, &mut budget)?;
    let grant_conflict = unchanged
        && match guard.expected() {
            ProfileExpected::Absent => !grant_scan.groups.is_empty() || grant_scan.too_large,
            ProfileExpected::Existing { edition_id, .. }
                if Some(edition_id) != head.and_then(ProfileHead::active) =>
            {
                grant_scan.has_edition_grant
            }
            ProfileExpected::Existing { .. } => false,
        };
    if grant_conflict {
        grant_scan.groups.clear();
        grant_scan.too_large = false;
    }
    let mut revisions = revisions::read_raw(
        conn,
        ordered_bindings,
        dependencies,
        previous.as_deref(),
        preview,
    )?;
    if grant_conflict {
        revisions.mark_conflict();
    }
    Ok(InspectionRead::Ready(Box::new(RawInspection {
        target,
        meta: InspectionMeta {
            outcome,
            head,
            previous,
            unchanged,
            guard,
            groups: grant_scan.groups,
            budget,
            archived_bytes,
        },
        grants_too_large: grant_scan.too_large,
        revisions,
    })))
}

struct FinishedInspection {
    plan: ProfilePlan,
    proofs: revisions::Proofs,
    head: Option<ProfileHead>,
    guard: PublicationGuard,
    archived_bytes: usize,
}

fn finalize_inspection(
    mut parts: InspectionParts,
    rows: revisions::RowsChecked,
) -> ApiResult<FinishedInspection> {
    let checked = rows.finish(&parts.publication.dependencies)?;
    if !json_fits_byte_limit(&parts.publication, MAX_API_BODY_BYTES) {
        return Err(ApiError::too_large());
    }
    let (diff, impact) = review::project(
        parts.meta.groups,
        parts.meta.head,
        parts.meta.previous.as_deref(),
        &parts.publication,
        parts.meta.unchanged,
        checked.facts,
        &mut parts.meta.budget,
    )?;
    let plan = ProfilePlan {
        publication: parts.publication,
        outcome: parts.meta.outcome,
        diff,
        impact,
    };
    Ok(FinishedInspection {
        plan,
        proofs: checked.proofs,
        head: parts.meta.head,
        guard: parts.meta.guard,
        archived_bytes: parts.meta.archived_bytes,
    })
}

type InspectionStream<F> = Held<Box<(InspectionParts, revisions::RowsChecked, F)>>;

async fn drop_stream<F: Send + 'static>(state: &AppState, stream: InspectionStream<F>) {
    let size_hint = stream
        .value
        .0
        .meta
        .budget
        .used()
        .saturating_add(stream.value.0.meta.archived_bytes)
        .saturating_add(
            stream
                .value
                .0
                .publication
                .ordered_bindings
                .len()
                .saturating_mul(192),
        )
        .saturating_add(
            stream
                .value
                .0
                .publication
                .dependencies
                .selected_upstreams
                .len()
                .saturating_mul(96),
        )
        .saturating_add(stream.value.1.retained_bytes_hint());
    state.drop_cpu(stream, size_hint).await;
}

/// Run one fenced `read_snapshot` step while keeping `stream` (and its permit)
/// owned inside a single `Held`. On error or drift, `stream` returns from
/// `ReadPool` and is dropped off Tokio strictly before releasing its permit;
/// `access_revision` drift returns `Ok(None)` for `plan_profile` retries and
/// `409` immediately for `publish_profile`.
async fn read_fenced_step<T, F, Read>(
    state: &AppState,
    credential: &Credential,
    mut stream: InspectionStream<F>,
    read: Read,
) -> ApiResult<Option<Held<(Box<(InspectionParts, revisions::RowsChecked, F)>, T)>>>
where
    T: Send + 'static,
    F: Send + 'static,
    Read: FnOnce(&Connection, &mut revisions::RowsChecked) -> ApiResult<Option<T>> + Send + 'static,
{
    if !state.is_accepting() {
        drop_stream(state, stream).await;
        return Err(ApiError::overloaded());
    }
    let preview = stream.value.1.is_preview();
    let snap_rev = stream.value.0.meta.guard.access_revision();
    let proof = credential.clone();
    let clock = state.clock.clone();
    let (stream, outcome) = state
        .storage
        .read_snapshot(
            move |conn| -> ApiResult<(InspectionStream<F>, ApiResult<Option<T>>)> {
                let outcome = (|| {
                    refresh_admin(conn, &proof, clock.wall_now_ms())?;
                    if access_revision(conn)? != snap_rev {
                        return if preview { Ok(None) } else { Err(conflict()) };
                    }
                    read(conn, &mut stream.value.1)
                })();
                Ok((stream, outcome))
            },
        )
        .await?;
    match outcome {
        Ok(Some(value)) => Ok(Some(Held::new((stream.value, value), stream.permit))),
        Ok(None) => {
            drop_stream(state, stream).await;
            Ok(None)
        }
        Err(err) => {
            drop_stream(state, stream).await;
            Err(err)
        }
    }
}

async fn inspect_attempt<R, F>(
    state: &AppState,
    credential: &Credential,
    slug: &str,
    intent: PreparedIntent,
    cached_previous: &mut Option<CachedPrevious>,
    project: F,
) -> ApiResult<Option<Held<R>>>
where
    R: Send + 'static,
    F: FnOnce(FinishedInspection) -> ApiResult<R> + Send + 'static,
{
    let max_runtime_ms = state.config.max_runtime_ms;
    let policy = state.config.egress_policy();
    let mut permit = state.acquire_permit(&state.profile_reviews).await?;
    let mut decoded_previous = false;
    let held_raw = loop {
        let (app, proof) = (state.clone(), credential.clone());
        let slug_owned = slug.to_owned();
        let intent_clone = intent.clone();
        let cached = cached_previous.clone();
        let held = state
            .storage
            .read_snapshot(move |conn| {
                let read = read_inspection(
                    conn,
                    &app,
                    &proof,
                    &slug_owned,
                    intent_clone,
                    cached.as_ref(),
                )?;
                Ok::<_, ApiError>(Held::new(read, permit))
            })
            .await?;
        let Held {
            value: read,
            permit: returned_permit,
        } = held;
        match read {
            InspectionRead::NeedsPrevious(raw_edition) => {
                let held_edition = Held::new(raw_edition, returned_permit);
                let prev_cached = cached_previous.take();
                let held_decoded = state
                    .run_cpu(move || {
                        drop(prev_cached);
                        held_edition.try_map(|raw| {
                            let edition_id = raw.edition_id;
                            let bytes = raw.bytes;
                            let edition = raw.decode()?;
                            Ok((edition_id, edition, bytes))
                        })
                    })
                    .await??;
                let Held {
                    value: (edition_id, edition, bytes),
                    permit: next_permit,
                } = held_decoded;
                *cached_previous = Some((edition_id, Arc::new(edition), bytes));
                if decoded_previous {
                    return Ok(None);
                }
                decoded_previous = true;
                permit = next_permit;
            }
            InspectionRead::Ready(raw) => break Held::new(raw, returned_permit),
        }
    };

    let policy_owned = policy.clone();
    let mut stream = state
        .run_cpu(move || {
            held_raw.try_map(|raw| {
                let raw = *raw;
                let mut meta = raw.meta;
                let publication = raw.target.into_publication(meta.guard);
                let rows = raw.revisions.verify_inline(
                    max_runtime_ms,
                    &policy_owned,
                    &mut meta.budget,
                    raw.grants_too_large,
                )?;
                let parts = InspectionParts { publication, meta };
                Ok(Box::new((parts, rows, project)))
            })
        })
        .await??;

    // 1. Stream any deferred upstream registration metadata in <= 1 MiB chunks.
    while stream.value.1.has_deferred_destinations() {
        let Some(held) = read_fenced_step(state, credential, stream, |conn, rows| {
            rows.read_destination_chunk(conn)
        })
        .await?
        else {
            return Ok(None);
        };
        let policy_chunk = policy.clone();
        stream = state
            .run_cpu(move || {
                held.try_map(|(mut boxed, raw_chunk)| {
                    boxed.1.verify_destinations(raw_chunk, &policy_chunk)?;
                    Ok(boxed)
                })
            })
            .await??;
    }

    // 2. Stream any deferred revision definitions in <= 1 MiB chunks.
    while stream.value.1.has_deferred_rows() {
        let Some(held) = read_fenced_step(state, credential, stream, |conn, rows| {
            rows.read_row_chunk(conn)
        })
        .await?
        else {
            return Ok(None);
        };
        let policy_chunk = policy.clone();
        stream = state
            .run_cpu(move || {
                held.try_map(|(mut boxed, raw_chunk)| {
                    let (parts, rows, _) = &mut *boxed;
                    rows.verify_row_chunk(
                        raw_chunk,
                        max_runtime_ms,
                        &policy_chunk,
                        &mut parts.meta.budget,
                    )?;
                    Ok(boxed)
                })
            })
            .await??;
    }

    // 3. Stream each upstream's discovery catalog strictly one at a time while
    //    keeping `pending_upstreams` inside `stream` (`Held`), so peak raw
    //    snapshot RAM stays <= 1 MiB and every 500 check precedes 409/413.
    while stream.value.1.has_pending_upstreams() {
        let Some(held) = read_fenced_step(state, credential, stream, |conn, rows| {
            let (upstream_id, expected_proof) = rows.peek_upstream()?;
            let snapshot =
                DiscoverySnapshot::read(conn, upstream_id)?.ok_or_else(ApiError::internal)?;
            Ok((snapshot.proof() == expected_proof).then_some(snapshot))
        })
        .await?
        else {
            return Ok(None);
        };
        let policy_snap = policy.clone();
        stream = state
            .run_cpu(move || {
                held.try_map(|(mut boxed, snapshot)| {
                    let verified = snapshot.decode_verified(&policy_snap)?;
                    boxed.1.verify_next_upstream(verified)?;
                    Ok(boxed)
                })
            })
            .await??;
    }

    // 4. Verify live target nodes inside the same inspection attempt (before
    //    `finalize_inspection` / 413 checks and while holding the permit) so
    //    revoked/corrupt nodes always enforce 500 -> 409 -> 413.
    if stream.value.1.has_current_nodes() {
        let Some(held) = read_fenced_step(state, credential, stream, |conn, rows| {
            rows.check_current_nodes(conn)?;
            Ok(Some(()))
        })
        .await?
        else {
            return Ok(None);
        };
        stream = held.map(|(boxed, ())| boxed);
    }

    let output = state
        .run_cpu(move || {
            stream.try_map(|boxed| {
                let (parts, rows, project) = *boxed;
                let finished = finalize_inspection(parts, rows)?;
                project(finished)
            })
        })
        .await??;
    Ok(Some(output))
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
            if next > self.buf.capacity() {
                let target = self
                    .buf
                    .capacity()
                    .saturating_mul(2)
                    .max(next)
                    .min(RESPONSE_BYTES);
                self.buf
                    .try_reserve_exact(target - self.buf.len())
                    .map_err(|_| io::ErrorKind::OutOfMemory)?;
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
    request: ProfilePlanRequest,
    body_bytes: usize,
) -> ApiResult<Vec<u8>> {
    let normalize = move || {
        let mut request = request;
        request
            .normalize()
            .map_err(|issue| invalid_input(issue.path).with_validation_error(issue.error))?;
        Ok::<_, ApiError>(request)
    };
    let request = if body_bytes >= JSON_OFFLOAD_BYTES {
        state.run_cpu(normalize).await??
    } else {
        normalize()?
    };
    let request = Arc::new(request);
    let mut cached_previous = None;
    let mut result_permit = None;
    let mut result = Err(ApiError::overloaded());
    for _ in 0..=2 {
        match inspect_attempt(
            state,
            credential,
            &slug,
            PreparedIntent::Plan(Arc::clone(&request)),
            &mut cached_previous,
            |finished| encode_report(&finished.plan),
        )
        .await
        {
            Ok(Some(held)) => {
                let (permit, value) = held.into_parts();
                result_permit = Some(permit);
                result = Ok(value);
                break;
            }
            Ok(None) => continue,
            Err(err) => {
                result = Err(err);
                break;
            }
        }
    }
    let cached_bytes = cached_previous.as_ref().map_or(0, |(_, _, bytes)| *bytes);
    state
        .drop_cpu(
            (request, cached_previous),
            body_bytes.saturating_add(cached_bytes),
        )
        .await;
    drop(result_permit);
    result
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

fn prepare_publish(finished: FinishedInspection) -> ApiResult<(Write, PublishResponse)> {
    let FinishedInspection {
        plan:
            ProfilePlan {
                publication: plan,
                impact,
                outcome,
                ..
            },
        proofs: dependencies,
        head,
        guard,
        archived_bytes,
    } = finished;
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
        let author = refresh_admin(tx.conn(), proof, tx.now_ms())?
            .caller
            .principal_id;
        let head = tx.publication_head(&self.guard, &self.slug)?;
        if head != self.head || !self.dependencies.confirm(tx.conn())? {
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
                    "UPDATE profiles SET previous_edition_id = last_edition_id,
                        active_edition_id = ?2, last_edition_id = ?2,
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
    request: Publication,
    body_bytes: usize,
) -> ApiResult<(Outcome, Vec<u8>)> {
    if request.slug != slug {
        state.drop_cpu(request, body_bytes).await;
        return Err(
            invalid_input("/slug").with_validation_error(ValidationError::InvalidField("slug"))
        );
    }
    let normalize = move || {
        let mut request = request;
        let guard = PublicationGuard::normalize(&mut request)?;
        Ok::<_, ApiError>((request, guard))
    };
    let (request, guard) = if body_bytes >= JSON_OFFLOAD_BYTES {
        state.run_cpu(normalize).await??
    } else {
        normalize()?
    };
    let request = Arc::new(request);
    let mut cached_previous = None;
    let mut result_permit = None;
    let mut result = Err(ApiError::overloaded());
    for _ in 0..=2 {
        let held = match inspect_attempt(
            state,
            credential,
            &slug,
            PreparedIntent::Publish(Arc::clone(&request), guard),
            &mut cached_previous,
            |finished| {
                let (write, result) = prepare_publish(finished)?;
                let response = (result.outcome, encode_report(&result)?);
                Ok((write, response))
            },
        )
        .await
        {
            Ok(Some(held)) => held,
            Ok(None) => continue,
            Err(err) => {
                result = Err(err);
                break;
            }
        };
        let (permit, (write, response)) = held.into_parts();
        // Hold the `profile_reviews` permit alongside the up-to-8-MiB
        // `PublishResponse` while waiting for `DbActor::execute_work`.
        let held_response = Held::new(response, permit);
        let proof = credential.clone();
        let bytes = write.work_bytes(&proof);
        match state
            .storage
            .execute_work(bytes, move |tx| write.commit(tx, &proof))
            .await
        {
            Ok(true) => {
                let (permit, value) = held_response.into_parts();
                result_permit = Some(permit);
                result = Ok(value);
                break;
            }
            Ok(false) => {
                let size = held_response.value.1.len();
                state.drop_cpu(held_response, size).await;
            }
            Err(err) => {
                let size = held_response.value.1.len();
                state.drop_cpu(held_response, size).await;
                result = Err(err.into());
                break;
            }
        }
    }
    let cached_bytes = cached_previous.as_ref().map_or(0, |(_, _, bytes)| *bytes);
    state
        .drop_cpu(
            (request, cached_previous),
            body_bytes.saturating_add(cached_bytes),
        )
        .await;
    drop(result_permit);
    result
}
