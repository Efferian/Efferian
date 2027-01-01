//! Read raw revision rows and dependency snapshots in bounded SQLite RO
//! snapshots with zero JSON parsing, URL parsing, or SHA-256 hashing on
//! `ReadPool`, then run all cryptographic, structural, live-policy,
//! upstream-catalog, and review work on `cpu_offload`. Never resolve a tag
//! here.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    num::NonZeroU64,
};

use efferian_protocol::{
    AccountId, AccountKind, AccountPin, AccountTarget, DEFAULT_UPSTREAM_HARD_TIMEOUT_MS, EditionId,
    EgressPolicy, MAX_API_BODY_BYTES, MAX_HTTP_URL_BYTES, MAX_TOOL_DEFINITION_BYTES, NodeId,
    ProfileEdition, PublicationBinding, PublicationDependencies, RevisionReview, SsrfError,
    TargetSelector, ToolId, ToolKind, ToolRevisionDefinition, ToolSpec, Upstream,
    UpstreamContractDependency, UpstreamId, ValidationError, sha256_hex,
};
use rusqlite::{Connection, Statement, params, types::ValueRef};

use super::{ApiError, ApiResult, RESPONSE_BYTES, conflict, review};
use crate::{
    catalog::{
        accounts::check_account,
        upstreams::{self, DiscoveryProof, RawMetadataRead, RawRegistration, VerifiedDiscovery},
    },
    storage::{WriteTxError, opt_id, scalar},
};

type Key = (ToolId, NonZeroU64);

/// Cap raw revision and upstream metadata bytes materialized in one snapshot
/// or CPU step to <= 1 MiB per request while letting typical profiles finish
/// in a single snapshot + CPU pass.
const INLINE_REVIEW_BYTES: usize = 1024 * 1024;

const ROW_SQL: &str = "SELECT t.kind, t.disabled_at_ms IS NULL AND t.deleted_at_ms IS NULL,
        r.definition_digest, r.input_schema_sha256, r.upstream_id,
        r.contract_digest, r.account_id,
        octet_length(r.definition_json),
        CASE WHEN octet_length(r.definition_json) <= ?3
              AND octet_length(r.definition_json) <= ?4
             THEN r.definition_json END
 FROM tool_revisions r JOIN tools t USING(tool_id)
 WHERE r.tool_id = ?1 AND r.version = ?2";

#[derive(Clone, Copy, PartialEq, Eq)]
struct Account {
    pin: AccountPin,
    upstream: Option<UpstreamId>,
}

impl Account {
    fn check(&self, conn: &Connection) -> Result<(), WriteTxError<ApiError>> {
        let target = match self.upstream {
            Some(upstream_id) => AccountTarget::Upstream { upstream_id },
            None => AccountTarget::Managed,
        };
        check_account(conn, target, &self.pin)
    }
}

#[derive(Default)]
pub(super) struct Proofs {
    revisions: Vec<Key>,
    accounts: Vec<Account>,
    discoveries: Vec<DiscoveryProof>,
}

impl Proofs {
    pub fn keys(&self) -> impl Iterator<Item = Key> + '_ {
        self.revisions.iter().copied()
    }

    pub fn heap_bytes(&self) -> usize {
        self.revisions.capacity() * size_of::<Key>()
            + self.accounts.capacity() * size_of::<Account>()
            + self.discoveries.capacity() * size_of::<DiscoveryProof>()
    }

    /// The caller verifies `access_revision` in this savepoint. This covers
    /// Node registration, revocation and deletion. Secret rotation, GC of
    /// an unused revision and discovery have separate checks.
    /// Immutable `(tool_id, version)` rows are never overwritten; confirming
    /// row existence + active parent tool is sufficient without duplicating
    /// 64-byte digests in the writer queue.
    pub fn confirm(&self, conn: &Connection) -> Result<bool, WriteTxError<ApiError>> {
        let mut query = conn.prepare_cached(
            "SELECT 1 FROM tool_revisions r JOIN tools t USING(tool_id)
             WHERE r.tool_id = ?1 AND r.version = ?2
               AND t.deleted_at_ms IS NULL AND t.disabled_at_ms IS NULL",
        )?;
        for &(id, version) in &self.revisions {
            if !query.exists(params![id.to_string(), version.get()])? {
                return Err(WriteTxError::Domain(conflict()));
            }
        }
        for account in &self.accounts {
            account.check(conn)?;
        }
        for discovery in &self.discoveries {
            if !discovery.confirm(conn)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

pub(super) struct Targets {
    pub nodes: Vec<NodeId>,
    pub upstream: Option<UpstreamId>,
    pub account: Option<AccountId>,
}

#[derive(Default)]
pub(super) struct Facts {
    pub targets: BTreeMap<Key, Targets>,
    pub reviews: Vec<RevisionReview>,
}

pub(super) struct Checked {
    pub proofs: Proofs,
    pub facts: Facts,
}

struct RowPayload {
    kind: ToolKind,
    active: bool,
    definition_digest: String,
    input_schema_sha256: String,
    upstream_id: Option<UpstreamId>,
    contract_digest: Option<String>,
    account_id: Option<AccountId>,
    definition_json: String,
}

pub(super) struct RawRow {
    key: Key,
    current_digest: Option<String>,
    previous_digest: Option<String>,
    payload: RowPayload,
}

struct DeferredRow {
    key: Key,
    current_digest: Option<String>,
    previous_digest: Option<String>,
    was_active: bool,
}

struct DeferredDestination {
    upstream_id: UpstreamId,
    is_current: bool,
    proof: DiscoveryProof,
}

pub(super) struct RawRevisions {
    inline_rows: Vec<RawRow>,
    deferred_rows: VecDeque<DeferredRow>,
    plan_conflict: bool,
    account_proofs: Vec<Account>,
    inline_destinations: Vec<(bool, RawRegistration)>,
    deferred_destinations: VecDeque<DeferredDestination>,
    upstream_proofs: Vec<(UpstreamId, DiscoveryProof)>,
    previous_edition_id: Option<EditionId>,
    preview: bool,
}

struct PendingUpstream {
    proof: DiscoveryProof,
    methods: Vec<(String, String)>,
}

pub(super) struct RowsChecked {
    proofs: Proofs,
    facts: Facts,
    current_nodes: BTreeSet<NodeId>,
    destinations: BTreeMap<UpstreamId, Upstream>,
    destinations_bytes: usize,
    deferred_destinations: VecDeque<DeferredDestination>,
    deferred_rows: VecDeque<DeferredRow>,
    pending_upstreams: BTreeMap<UpstreamId, PendingUpstream>,
    selected: BTreeSet<UpstreamContractDependency>,
    previous_edition_id: Option<EditionId>,
    preview: bool,
    has_conflict: bool,
    too_large: bool,
}

impl RowsChecked {
    pub(super) fn is_preview(&self) -> bool {
        self.preview
    }

    pub(super) fn has_deferred_destinations(&self) -> bool {
        !self.deferred_destinations.is_empty()
    }

    pub(super) fn has_deferred_rows(&self) -> bool {
        !self.deferred_rows.is_empty()
    }

    pub(super) fn has_pending_upstreams(&self) -> bool {
        !self.pending_upstreams.is_empty()
    }

    pub(super) fn has_current_nodes(&self) -> bool {
        !self.current_nodes.is_empty()
    }

    /// Check live target nodes on `ReadPool`. Only sets `has_conflict` on a
    /// domain conflict so any buffered `facts.reviews` are dropped off
    /// `ReadPool` inside `finalize_inspection` / `drop_stream`.
    pub(super) fn check_current_nodes(&mut self, conn: &Connection) -> ApiResult<()> {
        let node_ids: Vec<NodeId> = std::mem::take(&mut self.current_nodes)
            .into_iter()
            .collect();
        match crate::catalog::targets::check_nodes(conn, &node_ids, None) {
            Ok(()) => Ok(()),
            Err(WriteTxError::Domain(_)) => {
                self.has_conflict = true;
                Ok(())
            }
            Err(err) => Err(err.into()),
        }
    }

    /// Lower-bound heap footprint of structures retained inside `RowsChecked`
    /// that are not accounted for in `review::Budget`, so `drop_stream` always
    /// offloads large drops away from the Tokio reactor.
    pub(super) fn retained_bytes_hint(&self) -> usize {
        self.destinations_bytes
            .saturating_add(self.facts.targets.len().saturating_mul(128))
            .saturating_add(self.current_nodes.len().saturating_mul(32))
            .saturating_add(self.deferred_rows.len().saturating_mul(128))
            .saturating_add(
                self.deferred_destinations
                    .len()
                    .saturating_mul(size_of::<DeferredDestination>()),
            )
            .saturating_add(self.pending_upstreams.len().saturating_mul(256))
            .saturating_add(self.selected.len().saturating_mul(96))
    }

    fn clear_preview_buffers(&mut self) {
        self.destinations.clear();
        self.destinations_bytes = 0;
        self.facts.reviews.clear();
    }

    fn mark_conflict(&mut self) {
        self.has_conflict = true;
        self.current_nodes.clear();
        self.clear_preview_buffers();
    }

    fn mark_too_large(&mut self) {
        self.too_large = true;
        self.clear_preview_buffers();
    }

    fn record_destination(&mut self, upstream: Upstream) {
        // Every upstream in `destinations` is referenced by at least one
        // preview revision, so its address + fixed review fields form a strict
        // lower bound on the serialized response size.
        self.destinations_bytes = self
            .destinations_bytes
            .saturating_add(upstream.address.len() + 250);
        if self.destinations_bytes > RESPONSE_BYTES {
            self.mark_too_large();
            return;
        }
        self.destinations.insert(upstream.upstream_id, upstream);
    }

    /// Read up to 1 MiB of deferred upstream registration metadata on
    /// `ReadPool`, returning `Ok(None)` when a concurrent update changed an
    /// upstream's `DiscoveryProof`.
    pub(super) fn read_destination_chunk(
        &mut self,
        conn: &Connection,
    ) -> ApiResult<Option<Vec<(bool, RawRegistration)>>> {
        let mut chunk = Vec::new();
        let mut chunk_bytes = 0usize;
        while let Some(front) = self.deferred_destinations.front() {
            let remaining = if chunk.is_empty() {
                MAX_HTTP_URL_BYTES + MAX_API_BODY_BYTES
            } else {
                INLINE_REVIEW_BYTES.saturating_sub(chunk_bytes)
            };
            match upstreams::raw_metadata_bounded(conn, front.upstream_id, remaining)? {
                RawMetadataRead::Deferred(_) => {
                    if chunk.is_empty() {
                        return Err(ApiError::internal());
                    }
                    break;
                }
                RawMetadataRead::Inline(raw_reg, used) => {
                    if raw_reg.proof != front.proof {
                        return Ok(None);
                    }
                    let item = self
                        .deferred_destinations
                        .pop_front()
                        .ok_or_else(ApiError::internal)?;
                    chunk_bytes += used;
                    chunk.push((item.is_current, raw_reg));
                }
            }
        }
        Ok(Some(chunk))
    }

    pub(super) fn verify_destinations(
        &mut self,
        chunk: Vec<(bool, RawRegistration)>,
        policy: &EgressPolicy,
    ) -> ApiResult<()> {
        for (is_current, raw_reg) in chunk {
            if is_current {
                let need_public = self.preview && !self.has_conflict && !self.too_large;
                let (live_ok, public) = raw_reg.verify_for_profile(policy, need_public)?;
                if !live_ok {
                    self.mark_conflict();
                } else if let Some(upstream) = public {
                    self.record_destination(upstream);
                }
            } else {
                let upstream = raw_reg.into_public()?;
                if self.preview && !self.has_conflict && !self.too_large {
                    self.record_destination(upstream);
                }
            }
        }
        Ok(())
    }

    /// Read up to 1 MiB of deferred revision `definition_json` rows on
    /// `ReadPool`, returning `Ok(None)` when concurrent GC or tool disablement
    /// drifted a row. Missing revisions of a still-existing historical edition
    /// always fail closed with 500.
    pub(super) fn read_row_chunk(&mut self, conn: &Connection) -> ApiResult<Option<Vec<RawRow>>> {
        let mut stmt = conn.prepare_cached(ROW_SQL)?;
        let mut chunk = Vec::new();
        let mut chunk_bytes = 0usize;
        while let Some(front) = self.deferred_rows.front() {
            let remaining = if chunk.is_empty() {
                MAX_TOOL_DEFINITION_BYTES
            } else {
                INLINE_REVIEW_BYTES.saturating_sub(chunk_bytes)
            };
            match probe_row(&mut stmt, front.key, remaining, false)? {
                RowProbe::Missing => {
                    if front.previous_digest.is_some() {
                        // A historical edition with 0 grants can be replaced,
                        // archived, and collected without bumping access_revision.
                        // Only return 500 if the retained edition still exists.
                        let still_retained = match self.previous_edition_id {
                            Some(edition_id) => conn
                                .prepare_cached(
                                    "SELECT 1 FROM profile_editions WHERE edition_id = ?1",
                                )?
                                .exists([edition_id.to_string()])?,
                            None => true,
                        };
                        if still_retained {
                            return Err(ApiError::internal());
                        }
                    }
                    return Ok(None);
                }
                RowProbe::Deferred { .. } => {
                    if chunk.is_empty() {
                        return Err(ApiError::internal());
                    }
                    break;
                }
                RowProbe::Inline(payload, used) => {
                    if front.current_digest.is_some() && payload.active != front.was_active {
                        return Ok(None);
                    }
                    let item = self
                        .deferred_rows
                        .pop_front()
                        .ok_or_else(ApiError::internal)?;
                    chunk_bytes += used;
                    chunk.push(RawRow {
                        key: item.key,
                        current_digest: item.current_digest,
                        previous_digest: item.previous_digest,
                        payload,
                    });
                }
            }
        }
        Ok(Some(chunk))
    }

    pub(super) fn verify_row_chunk(
        &mut self,
        rows: Vec<RawRow>,
        max_runtime_ms: u64,
        policy: &EgressPolicy,
        budget: &mut review::Budget,
    ) -> ApiResult<()> {
        for row in rows {
            self.verify_row(row, max_runtime_ms, policy, budget)?;
        }
        if self.deferred_rows.is_empty() {
            self.destinations.clear();
            self.destinations_bytes = 0;
        }
        Ok(())
    }

    fn verify_row(
        &mut self,
        row: RawRow,
        max_runtime_ms: u64,
        policy: &EgressPolicy,
        budget: &mut review::Budget,
    ) -> ApiResult<()> {
        let payload = row.payload;
        let bytes = payload.definition_json.as_bytes();
        let digest = sha256_hex(bytes);
        let revision = ToolRevisionDefinition::decode(bytes, payload.kind)
            .map_err(|_| ApiError::internal())?;
        let spec = &revision.definition().spec;
        let (nodes, upstream) = match spec {
            ToolSpec::UpstreamRef { upstream_id, .. } => (Vec::new(), Some(*upstream_id)),
            _ => {
                let Some(TargetSelector::Fixed { node_ids }) = spec.target_selector() else {
                    return Err(ApiError::internal());
                };
                (node_ids.clone(), None)
            }
        };
        let account = spec.account_id();
        if digest != payload.definition_digest
            || revision.input_schema_sha256() != payload.input_schema_sha256
            || upstream != payload.upstream_id
            || revision.contract_digest() != payload.contract_digest.as_deref()
            || account != payload.account_id
        {
            return Err(ApiError::internal());
        }
        if row.previous_digest.as_deref().is_some_and(|d| d != digest) {
            return Err(ApiError::internal());
        }
        if row.current_digest.as_deref().is_some_and(|d| d != digest) {
            self.mark_conflict();
            return Ok(());
        }
        if row.current_digest.is_some() {
            if !payload.active {
                self.mark_conflict();
            }
            if let Err(error) = revision.definition().validate_live_policy(
                max_runtime_ms,
                DEFAULT_UPSTREAM_HARD_TIMEOUT_MS,
                policy,
            ) {
                match error {
                    ValidationError::RuntimeLimit
                    | ValidationError::Egress(
                        SsrfError::DisallowedIp(_) | SsrfError::InsecureHttpForbidden,
                    ) => {
                        self.mark_conflict();
                    }
                    _ => return Err(ApiError::internal()),
                }
            }
            if !self.has_conflict {
                self.current_nodes.extend(&nodes);
            }
            if let ToolSpec::UpstreamRef {
                upstream_id,
                upstream_tool_name,
                ..
            } = spec
            {
                let contract_digest = revision
                    .contract_digest()
                    .ok_or_else(ApiError::internal)?
                    .to_owned();
                let pending = self
                    .pending_upstreams
                    .get_mut(upstream_id)
                    .ok_or_else(ApiError::internal)?;
                self.selected.insert(UpstreamContractDependency {
                    upstream_id: *upstream_id,
                    contract_digest: contract_digest.clone(),
                });
                pending
                    .methods
                    .push((upstream_tool_name.clone(), contract_digest));
            }
            self.proofs.revisions.push(row.key);
        }
        if self.preview && !self.has_conflict && !self.too_large {
            let destination = upstream.and_then(|id| self.destinations.get(&id));
            let projection =
                review::revision(row.key.0, row.key.1, digest, revision, &nodes, destination)?;
            if budget.charge(&projection).is_err() {
                self.mark_too_large();
            } else {
                self.facts.reviews.push(projection);
            }
        }
        self.facts.targets.insert(
            row.key,
            Targets {
                nodes,
                upstream,
                account,
            },
        );
        Ok(())
    }

    pub(super) fn peek_upstream(&self) -> ApiResult<(UpstreamId, DiscoveryProof)> {
        let (&upstream_id, pending) = self
            .pending_upstreams
            .first_key_value()
            .ok_or_else(ApiError::internal)?;
        Ok((upstream_id, pending.proof))
    }

    pub(super) fn verify_next_upstream(&mut self, verified: VerifiedDiscovery) -> ApiResult<()> {
        let (_, pending) = self
            .pending_upstreams
            .pop_first()
            .ok_or_else(ApiError::internal)?;
        if !self.has_conflict && !pending.methods.is_empty() {
            let pairs = pending
                .methods
                .iter()
                .map(|(name, digest)| (name.as_str(), digest.as_str()));
            match verified.check_contracts(pairs)? {
                Some(proof) => self.proofs.discoveries.push(proof),
                None => self.mark_conflict(),
            }
        }
        Ok(())
    }

    pub(super) fn finish(self, dependencies: &PublicationDependencies) -> ApiResult<Checked> {
        if !self.deferred_destinations.is_empty()
            || !self.deferred_rows.is_empty()
            || !self.pending_upstreams.is_empty()
        {
            return Err(ApiError::internal());
        }
        if self.has_conflict {
            return Err(conflict());
        }
        if self
            .selected
            .into_iter()
            .ne(dependencies.selected_upstreams.iter().cloned())
        {
            return Err(conflict());
        }
        if self.too_large {
            return Err(ApiError::too_large());
        }
        Ok(Checked {
            proofs: self.proofs,
            facts: self.facts,
        })
    }
}

enum RowProbe {
    Missing,
    Inline(RowPayload, usize),
    Deferred {
        kind: ToolKind,
        active: bool,
        upstream_id: Option<UpstreamId>,
        contract_digest: Option<String>,
        account_id: Option<AccountId>,
    },
}

fn probe_row(
    stmt: &mut Statement<'_>,
    key: Key,
    remaining_bytes: usize,
    need_contract_digest: bool,
) -> ApiResult<RowProbe> {
    let mut query_rows = stmt.query(params![
        key.0.to_string(),
        key.1.get(),
        MAX_TOOL_DEFINITION_BYTES,
        remaining_bytes,
    ])?;
    let Some(row) = query_rows.next()? else {
        return Ok(RowProbe::Missing);
    };
    let kind: ToolKind = scalar(row, 0)?;
    let active: bool = row.get(1)?;
    let upstream_id: Option<UpstreamId> = opt_id(row, 4)?;
    let has_contract = !matches!(row.get_ref(5)?, ValueRef::Null);
    let account_id: Option<AccountId> = opt_id(row, 6)?;
    let def_len: usize = row.get(7)?;

    match (
        kind == ToolKind::UpstreamRef,
        upstream_id.is_some(),
        has_contract,
    ) {
        (true, true, true) | (false, false, false) => {}
        _ => return Err(ApiError::internal()),
    }
    if def_len > MAX_TOOL_DEFINITION_BYTES {
        return Err(ApiError::internal());
    }
    if def_len > remaining_bytes {
        let contract_digest = if need_contract_digest && has_contract {
            Some(row.get::<_, String>(5)?)
        } else {
            None
        };
        drop(query_rows);
        return Ok(RowProbe::Deferred {
            kind,
            active,
            upstream_id,
            contract_digest,
            account_id,
        });
    }
    let definition_digest: String = row.get(2)?;
    let input_schema_sha256: String = row.get(3)?;
    let contract_digest: Option<String> = row.get(5)?;
    let definition_json: String = row
        .get::<_, Option<String>>(8)?
        .ok_or_else(ApiError::internal)?;
    drop(query_rows);
    Ok(RowProbe::Inline(
        RowPayload {
            kind,
            active,
            definition_digest,
            input_schema_sha256,
            upstream_id,
            contract_digest,
            account_id,
            definition_json,
        },
        def_len,
    ))
}

/// Perform only indexed SQLite lookups on `ReadPool` (0 JSON parsing, 0 URL
/// parsing, 0 SHA-256, <= 1 MiB of inline revision/upstream payloads). Track
/// client-submitted (`current`) and retained historical (`previous`)
/// expectations independently so stale client digests return `409` while
/// corrupted or missing historical rows always return `500`.
pub(super) fn read_raw(
    conn: &Connection,
    ordered_bindings: &[PublicationBinding],
    dependencies: &PublicationDependencies,
    previous: Option<&ProfileEdition>,
    preview: bool,
) -> ApiResult<RawRevisions> {
    let mut stmt = conn.prepare_cached(ROW_SQL)?;

    // Index retained historical bindings first so internal conflicts or
    // missing historical rows always fail closed with 500 even when the client
    // submits the same `(tool_id, tool_version)`.
    let mut before_digests: BTreeMap<Key, &str> = BTreeMap::new();
    if let Some(edition) = previous {
        for binding in &edition.ordered_bindings {
            let key = (binding.tool_id, binding.tool_version);
            if before_digests
                .insert(key, binding.definition_digest.as_str())
                .is_some_and(|prior| prior != binding.definition_digest)
            {
                return Err(ApiError::internal());
            }
        }
    }

    let mut current_seen: BTreeMap<Key, &str> = BTreeMap::new();
    let mut plan_conflict = false;
    let mut inline_rows = Vec::new();
    let mut deferred_rows = VecDeque::new();
    let mut inline_bytes = 0usize;
    let mut accounts = BTreeMap::new();
    let mut account_shapes: BTreeMap<AccountId, (AccountKind, Option<UpstreamId>)> =
        BTreeMap::new();
    let mut current_upstreams = BTreeSet::new();
    let mut previous_upstreams = BTreeSet::new();
    let mut prev_accounts = BTreeSet::new();
    let mut prev_upstream_deps = BTreeSet::new();

    for binding in ordered_bindings {
        let key = (binding.tool_id, binding.tool_version);
        if let Some(prior) = current_seen.insert(key, binding.definition_digest.as_str()) {
            if prior != binding.definition_digest {
                plan_conflict = true;
            }
            continue;
        }
        let previous_digest = before_digests.remove(&key).map(str::to_owned);
        let is_previous = previous_digest.is_some();
        let remaining = INLINE_REVIEW_BYTES.saturating_sub(inline_bytes);
        let (kind, upstream_id, contract_digest, account_id) =
            match probe_row(&mut stmt, key, remaining, is_previous)? {
                RowProbe::Missing => {
                    if is_previous {
                        return Err(ApiError::internal());
                    }
                    plan_conflict = true;
                    continue;
                }
                RowProbe::Inline(payload, used) => {
                    inline_bytes += used;
                    let meta = (
                        payload.kind,
                        payload.upstream_id,
                        if is_previous {
                            payload.contract_digest.clone()
                        } else {
                            None
                        },
                        payload.account_id,
                    );
                    inline_rows.push(RawRow {
                        key,
                        current_digest: Some(binding.definition_digest.clone()),
                        previous_digest,
                        payload,
                    });
                    meta
                }
                RowProbe::Deferred {
                    kind,
                    active,
                    upstream_id,
                    contract_digest,
                    account_id,
                } => {
                    deferred_rows.push_back(DeferredRow {
                        key,
                        current_digest: Some(binding.definition_digest.clone()),
                        previous_digest,
                        was_active: active,
                    });
                    (kind, upstream_id, contract_digest, account_id)
                }
            };
        if is_previous {
            if let Some(acc_id) = account_id {
                prev_accounts.insert(acc_id);
            }
            if let Some(up_id) = upstream_id {
                let digest = contract_digest.ok_or_else(ApiError::internal)?;
                prev_upstream_deps.insert(UpstreamContractDependency {
                    upstream_id: up_id,
                    contract_digest: digest,
                });
            }
        }
        if let Some(id) = upstream_id {
            current_upstreams.insert(id);
        }
        if let Some(acc_id) = account_id {
            let shape = (kind.expected_account_kind(), upstream_id);
            if account_shapes
                .insert(acc_id, shape)
                .is_some_and(|prior| prior != shape)
            {
                return Err(ApiError::internal());
            }
            let static_accounts = &dependencies.static_accounts;
            match static_accounts.binary_search_by_key(&acc_id, |a| a.account_id) {
                Ok(index) => {
                    let account = Account {
                        pin: AccountPin {
                            account_id: acc_id,
                            secret_version: static_accounts[index].secret_version,
                            kind: shape.0,
                        },
                        upstream: upstream_id,
                    };
                    accounts.insert(acc_id, account);
                }
                Err(_) => {
                    plan_conflict = true;
                }
            }
        }
    }

    // Load remaining historical-only revisions so corrupt/missing DB rows
    // fail closed with 500 ahead of any deferred 409 conflict.
    for (key, prev_digest) in before_digests {
        let remaining = INLINE_REVIEW_BYTES.saturating_sub(inline_bytes);
        let (kind, upstream_id, contract_digest, account_id) =
            match probe_row(&mut stmt, key, remaining, true)? {
                RowProbe::Missing => return Err(ApiError::internal()),
                RowProbe::Inline(payload, used) => {
                    inline_bytes += used;
                    let meta = (
                        payload.kind,
                        payload.upstream_id,
                        payload.contract_digest.clone(),
                        payload.account_id,
                    );
                    inline_rows.push(RawRow {
                        key,
                        current_digest: None,
                        previous_digest: Some(prev_digest.to_owned()),
                        payload,
                    });
                    meta
                }
                RowProbe::Deferred {
                    kind,
                    active,
                    upstream_id,
                    contract_digest,
                    account_id,
                } => {
                    deferred_rows.push_back(DeferredRow {
                        key,
                        current_digest: None,
                        previous_digest: Some(prev_digest.to_owned()),
                        was_active: active,
                    });
                    (kind, upstream_id, contract_digest, account_id)
                }
            };
        if let Some(acc_id) = account_id {
            let shape = (kind.expected_account_kind(), upstream_id);
            if account_shapes
                .insert(acc_id, shape)
                .is_some_and(|prior| prior != shape)
            {
                return Err(ApiError::internal());
            }
            prev_accounts.insert(acc_id);
        }
        if let Some(up_id) = upstream_id {
            let digest = contract_digest.ok_or_else(ApiError::internal)?;
            prev_upstream_deps.insert(UpstreamContractDependency {
                upstream_id: up_id,
                contract_digest: digest,
            });
            if preview {
                previous_upstreams.insert(up_id);
            }
        }
    }

    // Verify retained historical dependencies 1-to-1 against `tool_revisions`
    // before any 409 or 413 can mask a corrupt `profile_editions.dependencies_json`.
    if let Some(edition) = previous
        && (prev_accounts.into_iter().ne(edition
            .dependencies
            .static_accounts
            .iter()
            .map(|a| a.account_id))
            || prev_upstream_deps.into_iter().ne(edition
                .dependencies
                .selected_upstreams
                .iter()
                .cloned()))
    {
        return Err(ApiError::internal());
    }

    if accounts.len() != dependencies.static_accounts.len() {
        plan_conflict = true;
    }
    let mut account_proofs = Vec::with_capacity(accounts.len());
    for account in accounts.into_values() {
        match account.check(conn) {
            Ok(()) => account_proofs.push(account),
            Err(WriteTxError::Domain(_)) => {
                plan_conflict = true;
            }
            Err(err) => return Err(err.into()),
        }
    }

    // Read registration metadata within the shared 1 MiB inline budget without
    // loading `discovered_tools_json` blobs or parsing URLs/headers on
    // `ReadPool`. Overflowing registrations stream in <= 1 MiB chunks.
    let mut inline_destinations = Vec::new();
    let mut deferred_destinations = VecDeque::new();
    let mut upstream_proofs = Vec::with_capacity(current_upstreams.len());
    for id in &current_upstreams {
        let remaining = INLINE_REVIEW_BYTES.saturating_sub(inline_bytes);
        match upstreams::raw_metadata_bounded(conn, *id, remaining)? {
            RawMetadataRead::Inline(raw_reg, used) => {
                inline_bytes += used;
                upstream_proofs.push((*id, raw_reg.proof));
                inline_destinations.push((true, raw_reg));
            }
            RawMetadataRead::Deferred(proof) => {
                upstream_proofs.push((*id, proof));
                deferred_destinations.push_back(DeferredDestination {
                    upstream_id: *id,
                    is_current: true,
                    proof,
                });
            }
        }
    }
    if preview {
        for id in previous_upstreams {
            if !current_upstreams.contains(&id) {
                let remaining = INLINE_REVIEW_BYTES.saturating_sub(inline_bytes);
                match upstreams::raw_metadata_bounded(conn, id, remaining)? {
                    RawMetadataRead::Inline(raw_reg, used) => {
                        inline_bytes += used;
                        inline_destinations.push((false, raw_reg));
                    }
                    RawMetadataRead::Deferred(proof) => {
                        deferred_destinations.push_back(DeferredDestination {
                            upstream_id: id,
                            is_current: false,
                            proof,
                        });
                    }
                }
            }
        }
    }

    Ok(RawRevisions {
        inline_rows,
        deferred_rows,
        plan_conflict,
        account_proofs,
        inline_destinations,
        deferred_destinations,
        upstream_proofs,
        previous_edition_id: previous.map(|e| e.edition_id),
        preview,
    })
}

impl RawRevisions {
    pub(super) fn mark_conflict(&mut self) {
        self.plan_conflict = true;
    }

    /// Verify the inline batch of destinations and revision rows on
    /// `cpu_offload`. Any inline preview row whose upstream metadata overflowed
    /// into `deferred_destinations` is re-queued so it runs right after the
    /// deferred destinations finish, keeping peak raw RAM <= 1 MiB.
    pub(super) fn verify_inline(
        self,
        max_runtime_ms: u64,
        policy: &EgressPolicy,
        budget: &mut review::Budget,
        grants_too_large: bool,
    ) -> ApiResult<RowsChecked> {
        let pending_upstreams = self
            .upstream_proofs
            .into_iter()
            .map(|(id, proof)| {
                (
                    id,
                    PendingUpstream {
                        proof,
                        methods: Vec::new(),
                    },
                )
            })
            .collect();
        let mut state = RowsChecked {
            proofs: Proofs {
                accounts: self.account_proofs,
                ..Proofs::default()
            },
            facts: Facts::default(),
            current_nodes: BTreeSet::new(),
            destinations: BTreeMap::new(),
            destinations_bytes: 0,
            deferred_destinations: self.deferred_destinations,
            deferred_rows: self.deferred_rows,
            pending_upstreams,
            selected: BTreeSet::new(),
            previous_edition_id: self.previous_edition_id,
            preview: self.preview,
            has_conflict: self.plan_conflict,
            too_large: grants_too_large,
        };
        state.verify_destinations(self.inline_destinations, policy)?;

        let mut requeued = Vec::new();
        for row in self.inline_rows {
            let needs_deferred_dest = state.preview
                && !state.has_conflict
                && !state.too_large
                && row
                    .payload
                    .upstream_id
                    .is_some_and(|id| !state.destinations.contains_key(&id));
            if needs_deferred_dest {
                requeued.push(DeferredRow {
                    key: row.key,
                    current_digest: row.current_digest,
                    previous_digest: row.previous_digest,
                    was_active: row.payload.active,
                });
            } else {
                state.verify_row(row, max_runtime_ms, policy, budget)?;
            }
        }
        for item in requeued.into_iter().rev() {
            state.deferred_rows.push_front(item);
        }
        if state.deferred_destinations.is_empty() && state.deferred_rows.is_empty() {
            state.destinations.clear();
            state.destinations_bytes = 0;
        }
        Ok(state)
    }
}
