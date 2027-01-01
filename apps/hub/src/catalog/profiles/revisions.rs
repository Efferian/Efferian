//! Read raw revision rows and dependency snapshots in one consistent SQLite RO
//! snapshot with zero JSON parsing or SHA-256 hashing on `ReadPool`, then run
//! all cryptographic, structural, live-policy, upstream-catalog, and review
//! work on `cpu_offload`. Never resolve a tag here.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
};

use efferian_protocol::{
    AccountId, AccountKind, AccountPin, DEFAULT_UPSTREAM_HARD_TIMEOUT_MS, EgressPolicy,
    MAX_TOOL_DEFINITION_BYTES, NodeId, ProfileEdition, PublicationBinding, PublicationDependencies,
    RevisionReview, SsrfError, TargetSelector, ToolId, ToolKind, ToolRevisionDefinition, ToolSpec,
    Upstream, UpstreamContractDependency, UpstreamId, ValidationError, sha256_hex,
};
use rusqlite::{Connection, params};

use super::{ApiError, ApiResult, conflict, review};
use crate::{
    catalog::{
        accounts::{check_account, check_upstream_account},
        upstreams::{self, DiscoveryProof, DiscoverySnapshot, RawRegistration},
    },
    storage::{WriteTxError, opt_id, scalar},
};

type Key = (ToolId, NonZeroU64);

#[derive(Clone, Copy, PartialEq, Eq)]
struct Account {
    pin: AccountPin,
    upstream: Option<UpstreamId>,
}

impl Account {
    fn check(&self, conn: &Connection) -> Result<(), WriteTxError<ApiError>> {
        match self.upstream {
            Some(id) => check_upstream_account(conn, id, &self.pin),
            None => check_account(conn, &self.pin),
        }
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
    pub current_nodes: Vec<NodeId>,
}

const fn expected_account_kind(kind: ToolKind) -> AccountKind {
    match kind {
        ToolKind::Command | ToolKind::Script => AccountKind::SecretKv,
        ToolKind::Http | ToolKind::UpstreamRef => AccountKind::HttpAuth,
        ToolKind::Ssh => AccountKind::SshKey,
    }
}

struct RawRow {
    key: Key,
    current_digest: Option<String>,
    previous_digest: Option<String>,
    kind: ToolKind,
    active: bool,
    definition_digest: String,
    input_schema_sha256: String,
    upstream_id: Option<UpstreamId>,
    contract_digest: Option<String>,
    account_id: Option<AccountId>,
    definition_json: String,
}

pub(super) struct RawRevisions {
    rows: Vec<RawRow>,
    plan_conflict: bool,
    accounts_check: ApiResult<()>,
    account_proofs: Vec<Account>,
    raw_destinations: BTreeMap<UpstreamId, RawRegistration>,
    snapshots: BTreeMap<UpstreamId, DiscoverySnapshot>,
    preview: bool,
}

/// Perform only indexed SQLite lookups on `ReadPool` (0 JSON parsing, 0
/// SHA-256). Track client-submitted (`current`) and retained historical
/// (`previous`) expectations independently so stale client digests return
/// `409` while corrupted or missing historical rows always return `500`.
pub(super) fn read_raw(
    conn: &Connection,
    policy: &EgressPolicy,
    ordered_bindings: &[PublicationBinding],
    dependencies: &PublicationDependencies,
    previous: Option<&ProfileEdition>,
    preview: bool,
) -> ApiResult<RawRevisions> {
    let mut stmt = conn.prepare_cached(
        "SELECT t.kind, t.disabled_at_ms IS NULL AND t.deleted_at_ms IS NULL,
                r.definition_digest, r.input_schema_sha256, r.upstream_id,
                r.contract_digest, r.account_id,
                CASE WHEN octet_length(r.definition_json) <= ?3 THEN r.definition_json END
         FROM tool_revisions r JOIN tools t USING(tool_id)
         WHERE r.tool_id = ?1 AND r.version = ?2",
    )?;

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
    let mut rows = Vec::new();
    let mut accounts = BTreeMap::new();
    let mut accounts_check: ApiResult<()> = Ok(());
    let mut current_upstreams = BTreeSet::new();
    let mut previous_upstreams = BTreeSet::new();

    for binding in ordered_bindings {
        let key = (binding.tool_id, binding.tool_version);
        if let Some(prior) = current_seen.insert(key, binding.definition_digest.as_str()) {
            if prior != binding.definition_digest {
                plan_conflict = true;
            }
            continue;
        }
        let previous_digest = before_digests.remove(&key).map(str::to_owned);
        let mut query_rows = stmt.query(params![
            key.0.to_string(),
            key.1.get(),
            MAX_TOOL_DEFINITION_BYTES,
        ])?;
        let Some(row) = query_rows.next()? else {
            if previous_digest.is_some() {
                return Err(ApiError::internal());
            }
            plan_conflict = true;
            continue;
        };
        let kind: ToolKind = scalar(row, 0)?;
        let active: bool = row.get(1)?;
        let definition_digest: String = row.get(2)?;
        let input_schema_sha256: String = row.get(3)?;
        let upstream_id: Option<UpstreamId> = opt_id(row, 4)?;
        let contract_digest: Option<String> = row.get(5)?;
        let account_id: Option<AccountId> = opt_id(row, 6)?;
        let definition_json: String = row
            .get::<_, Option<String>>(7)?
            .ok_or_else(ApiError::internal)?;
        drop(query_rows);

        if (kind == ToolKind::UpstreamRef) != (upstream_id.is_some() && contract_digest.is_some())
            || (kind != ToolKind::UpstreamRef
                && (upstream_id.is_some() || contract_digest.is_some()))
        {
            return Err(ApiError::internal());
        }
        if let Some(id) = upstream_id {
            current_upstreams.insert(id);
        }
        if let Some(acc_id) = account_id {
            let static_accounts = &dependencies.static_accounts;
            match static_accounts.binary_search_by_key(&acc_id, |a| a.account_id) {
                Ok(index) => {
                    let account = Account {
                        pin: AccountPin {
                            account_id: acc_id,
                            secret_version: static_accounts[index].secret_version,
                            kind: expected_account_kind(kind),
                        },
                        upstream: upstream_id,
                    };
                    if accounts
                        .insert(acc_id, account)
                        .is_some_and(|prior| prior != account)
                        && accounts_check.is_ok()
                    {
                        accounts_check = Err(conflict());
                    }
                }
                Err(_) if accounts_check.is_ok() => {
                    accounts_check = Err(conflict());
                }
                Err(_) => {}
            }
        }
        rows.push(RawRow {
            key,
            current_digest: Some(binding.definition_digest.clone()),
            previous_digest,
            kind,
            active,
            definition_digest,
            input_schema_sha256,
            upstream_id,
            contract_digest,
            account_id,
            definition_json,
        });
    }

    // Load remaining historical-only revisions so corrupt/missing DB rows
    // fail closed with 500 ahead of any deferred 409 conflict.
    for (key, prev_digest) in before_digests {
        let mut query_rows = stmt.query(params![
            key.0.to_string(),
            key.1.get(),
            MAX_TOOL_DEFINITION_BYTES,
        ])?;
        let Some(row) = query_rows.next()? else {
            return Err(ApiError::internal());
        };
        let kind: ToolKind = scalar(row, 0)?;
        let active: bool = row.get(1)?;
        let definition_digest: String = row.get(2)?;
        let input_schema_sha256: String = row.get(3)?;
        let upstream_id: Option<UpstreamId> = opt_id(row, 4)?;
        let contract_digest: Option<String> = row.get(5)?;
        let account_id: Option<AccountId> = opt_id(row, 6)?;
        let definition_json: String = row
            .get::<_, Option<String>>(7)?
            .ok_or_else(ApiError::internal)?;
        drop(query_rows);

        if (kind == ToolKind::UpstreamRef) != (upstream_id.is_some() && contract_digest.is_some())
            || (kind != ToolKind::UpstreamRef
                && (upstream_id.is_some() || contract_digest.is_some()))
        {
            return Err(ApiError::internal());
        }
        if preview && let Some(id) = upstream_id {
            previous_upstreams.insert(id);
        }
        rows.push(RawRow {
            key,
            current_digest: None,
            previous_digest: Some(prev_digest.to_owned()),
            kind,
            active,
            definition_digest,
            input_schema_sha256,
            upstream_id,
            contract_digest,
            account_id,
            definition_json,
        });
    }

    if accounts_check.is_ok() && accounts.len() != dependencies.static_accounts.len() {
        accounts_check = Err(conflict());
    }
    let mut account_proofs = Vec::with_capacity(accounts.len());
    for account in accounts.into_values() {
        match account.check(conn) {
            Ok(()) => account_proofs.push(account),
            Err(WriteTxError::Domain(conflict_err)) => {
                if accounts_check.is_ok() {
                    accounts_check = Err(conflict_err);
                }
            }
            Err(err) => return Err(err.into()),
        }
    }

    // Read each unique upstream strictly once; corruption fails closed with
    // 500 immediately while live availability/approval/policy conflicts are
    // carried on the snapshot so stored JSON integrity runs before any 409.
    let mut raw_destinations: BTreeMap<UpstreamId, RawRegistration> = BTreeMap::new();
    let mut snapshots: BTreeMap<UpstreamId, DiscoverySnapshot> = BTreeMap::new();
    for id in &current_upstreams {
        let (raw_reg, snapshot) = DiscoverySnapshot::read_for_profile(conn, *id, policy)?;
        raw_destinations.insert(*id, raw_reg);
        snapshots.insert(*id, snapshot);
    }
    if preview {
        for id in previous_upstreams {
            if !current_upstreams.contains(&id) {
                raw_destinations.insert(id, upstreams::raw_metadata(conn, id)?);
            }
        }
    }

    Ok(RawRevisions {
        rows,
        plan_conflict,
        accounts_check,
        account_proofs,
        raw_destinations,
        snapshots,
        preview,
    })
}

impl RawRevisions {
    /// Run all CPU-bound cryptographic, structural, policy, header-metadata,
    /// catalog-decoding, and review-projection work outside `ReadPool`.
    pub(super) fn verify(
        self,
        dependencies: &PublicationDependencies,
        max_runtime_ms: u64,
        policy: &EgressPolicy,
        budget: &mut review::Budget,
    ) -> ApiResult<Checked> {
        let mut destinations: BTreeMap<UpstreamId, Upstream> = BTreeMap::new();
        for (id, raw_reg) in self.raw_destinations {
            if self.preview {
                destinations.insert(id, raw_reg.into_public()?);
            } else {
                raw_reg.verify_stored()?;
            }
        }

        let mut first_conflict: Option<ApiError> =
            (self.plan_conflict || self.snapshots.values().any(|s| !s.is_live())).then(conflict);

        let mut proofs = Proofs::default();
        let mut facts = Facts::default();
        let mut current_nodes = BTreeSet::new();
        let mut methods: BTreeMap<UpstreamId, Vec<(String, String)>> = BTreeMap::new();

        for row in self.rows {
            let bytes = row.definition_json.as_bytes();
            let digest = sha256_hex(bytes);
            let revision = ToolRevisionDefinition::decode(bytes, row.kind)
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
            if digest != row.definition_digest
                || revision.input_schema_sha256() != row.input_schema_sha256
                || upstream != row.upstream_id
                || revision.contract_digest() != row.contract_digest.as_deref()
                || account != row.account_id
            {
                return Err(ApiError::internal());
            }
            if row.previous_digest.as_deref().is_some_and(|d| d != digest) {
                return Err(ApiError::internal());
            }
            if row.current_digest.as_deref().is_some_and(|d| d != digest) {
                first_conflict.get_or_insert_with(conflict);
                continue;
            }
            if row.current_digest.is_some() {
                if !row.active {
                    first_conflict.get_or_insert_with(conflict);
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
                            first_conflict.get_or_insert_with(conflict);
                        }
                        _ => return Err(ApiError::internal()),
                    }
                }
                current_nodes.extend(&nodes);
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
                    methods
                        .entry(*upstream_id)
                        .or_default()
                        .push((upstream_tool_name.clone(), contract_digest));
                }
                proofs.revisions.push(row.key);
            }
            if self.preview && first_conflict.is_none() {
                let destination = upstream.and_then(|id| destinations.get(&id));
                let projection =
                    review::revision(row.key.0, row.key.1, digest, revision, &nodes, destination)?;
                budget.charge(&projection)?;
                facts.reviews.push(projection);
            }
            facts.targets.insert(
                row.key,
                Targets {
                    nodes,
                    upstream,
                    account,
                },
            );
        }

        // Stream and drop each upstream catalog strictly one at a time so peak
        // AST memory stays O(1) while every 500 corruption error still surfaces
        // ahead of any 409 conflict.
        let mut selected = BTreeSet::new();
        for (upstream_id, snapshot) in self.snapshots {
            let verified = snapshot.decode_verified()?;
            if let Some(list) = methods.remove(&upstream_id) {
                selected.extend(list.iter().map(|(_, contract_digest)| {
                    UpstreamContractDependency {
                        upstream_id,
                        contract_digest: contract_digest.clone(),
                    }
                }));
                if first_conflict.is_none() && self.accounts_check.is_ok() {
                    let pairs = list
                        .iter()
                        .map(|(name, digest)| (name.as_str(), digest.as_str()));
                    match verified.check_contracts(pairs)? {
                        Some(proof) => proofs.discoveries.push(proof),
                        None => {
                            first_conflict.get_or_insert_with(conflict);
                        }
                    }
                }
            }
        }
        if !methods.is_empty() {
            return Err(ApiError::internal());
        }

        if let Some(err) = first_conflict {
            return Err(err);
        }
        self.accounts_check?;
        proofs.accounts = self.account_proofs;

        if selected
            .into_iter()
            .ne(dependencies.selected_upstreams.iter().cloned())
        {
            return Err(conflict());
        }
        Ok(Checked {
            proofs,
            facts,
            current_nodes: current_nodes.into_iter().collect(),
        })
    }
}
