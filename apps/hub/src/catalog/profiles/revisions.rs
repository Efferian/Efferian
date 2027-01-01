//! Read raw revision rows and dependency snapshots in one consistent SQLite RO
//! snapshot, then perform all SHA-256, JSON decoding, structural validation,
//! live-policy checks, upstream catalog decoding, and review projection on the
//! CPU offload pool outside `ReadPool`. Never resolve a tag here.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
};

use efferian_protocol::{
    AccountId, AccountKind, AccountPin, DEFAULT_UPSTREAM_HARD_TIMEOUT_MS, EgressPolicy,
    MAX_FIXED_TARGET_NODES, NodeId, ProfileEdition, Publication, PublicationBinding,
    RevisionReview, SsrfError, TargetSelector, ToolId, ToolKind, ToolRevisionDefinition, ToolSpec,
    Upstream, UpstreamContractDependency, UpstreamId, ValidationError, sha256_hex,
};
use rusqlite::{Connection, params};
use serde::Deserialize;

use super::{ApiError, ApiResult, conflict, review};
use crate::{
    catalog::{
        accounts::{
            check_account, check_account_tx, check_upstream_account, check_upstream_account_tx,
        },
        targets::check_nodes,
        upstreams::{self, DiscoveryProof, DiscoverySnapshot},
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
    fn check(&self, conn: &Connection) -> ApiResult<()> {
        match self.upstream {
            Some(id) => check_upstream_account(conn, id, &self.pin),
            None => check_account(conn, &self.pin),
        }
    }

    fn check_tx(&self, conn: &Connection) -> Result<(), WriteTxError<ApiError>> {
        match self.upstream {
            Some(id) => check_upstream_account_tx(conn, id, &self.pin),
            None => check_account_tx(conn, &self.pin),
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

    /// The caller verifies access_revision in this savepoint. This covers
    /// Node registration, revocation and deletion. Secret rotation, GC of
    /// an unused revision and discovery have separate checks.
    /// Immutable `(tool_id, version)` rows are never overwritten; confirming
    /// row existence + active parent tool is sufficient without duplicating
    /// 64-byte digests in the writer queue.
    pub fn confirm_tx(&self, conn: &Connection) -> Result<bool, WriteTxError<ApiError>> {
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
            account.check_tx(conn)?;
        }
        for discovery in &self.discoveries {
            if !discovery.confirm_tx(conn)? {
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

#[derive(Deserialize)]
struct RawSpecTargets {
    #[serde(default)]
    target_selector: Option<TargetSelector>,
}

#[derive(Deserialize)]
struct RawDefinitionTargets {
    spec: RawSpecTargets,
}

fn extract_fixed_nodes(bytes: &[u8]) -> ApiResult<Vec<NodeId>> {
    let parsed: RawDefinitionTargets =
        serde_json::from_slice(bytes).map_err(|_| ApiError::internal())?;
    let Some(TargetSelector::Fixed { node_ids }) = parsed.spec.target_selector else {
        return Err(ApiError::internal());
    };
    if !(1..=MAX_FIXED_TARGET_NODES).contains(&node_ids.len())
        || !node_ids.windows(2).all(|pair| pair[0] < pair[1])
    {
        return Err(ApiError::internal());
    }
    Ok(node_ids)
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
    current: bool,
    binding_digest: String,
    kind: ToolKind,
    active: bool,
    definition_digest: String,
    input_schema_sha256: String,
    upstream_id: Option<UpstreamId>,
    contract_digest: Option<String>,
    account_id: Option<AccountId>,
    definition_json: String,
    nodes: Vec<NodeId>,
}

pub(super) struct RawRevisions {
    rows: Vec<RawRow>,
    nodes_check: ApiResult<()>,
    accounts_check: ApiResult<()>,
    account_proofs: Vec<Account>,
    destinations: BTreeMap<UpstreamId, Upstream>,
    snapshots: BTreeMap<UpstreamId, ApiResult<DiscoverySnapshot>>,
    preview: bool,
}

/// Perform only indexed SQLite lookups and lightweight target-node extraction
/// on `ReadPool`. Defer 409 dependency conflicts until `verify()` confirms on
/// `cpu_offload` that no loaded database row is corrupt (500).
pub(super) fn read_raw(
    conn: &Connection,
    policy: &EgressPolicy,
    plan: &Publication,
    previous: Option<&ProfileEdition>,
    preview: bool,
) -> ApiResult<RawRevisions> {
    let mut stmt = conn.prepare_cached(
        "SELECT t.kind, t.disabled_at_ms IS NULL AND t.deleted_at_ms IS NULL,
                r.definition_digest, r.input_schema_sha256, r.upstream_id,
                r.contract_digest, r.account_id, r.definition_json
         FROM tool_revisions r JOIN tools t USING(tool_id)
         WHERE r.tool_id = ?1 AND r.version = ?2",
    )?;
    let mut seen = BTreeMap::new();
    let mut rows = Vec::new();
    let mut node_set = BTreeSet::new();
    let mut accounts = BTreeMap::new();
    let mut accounts_check: ApiResult<()> = Ok(());
    let mut current_upstreams = BTreeSet::new();
    let mut destinations: BTreeMap<UpstreamId, Upstream> = BTreeMap::new();
    let mut snapshots: BTreeMap<UpstreamId, ApiResult<DiscoverySnapshot>> = BTreeMap::new();

    let before = previous.map_or(&[] as &[PublicationBinding], |e| &e.ordered_bindings);
    for (bindings, current) in [(plan.ordered_bindings.as_slice(), true), (before, false)] {
        for binding in bindings {
            let key = (binding.tool_id, binding.tool_version);
            if let Some(prior) = seen.insert(key, &binding.definition_digest) {
                if *prior != binding.definition_digest {
                    return Err(if current {
                        conflict()
                    } else {
                        ApiError::internal()
                    });
                }
                continue;
            }

            let mut query_rows = stmt.query(params![key.0.to_string(), key.1.get()])?;
            let Some(row) = query_rows.next()? else {
                return Err(if current {
                    conflict()
                } else {
                    ApiError::internal()
                });
            };
            let kind: ToolKind = scalar(row, 0)?;
            let active: bool = row.get(1)?;
            let definition_digest: String = row.get(2)?;
            let input_schema_sha256: String = row.get(3)?;
            let upstream_id: Option<UpstreamId> = opt_id(row, 4)?;
            let contract_digest: Option<String> = row.get(5)?;
            let account_id: Option<AccountId> = opt_id(row, 6)?;
            let definition_json: String = row.get(7)?;
            drop(query_rows);

            let nodes = if kind == ToolKind::UpstreamRef {
                if upstream_id.is_none() || contract_digest.is_none() {
                    return Err(ApiError::internal());
                }
                Vec::new()
            } else {
                if upstream_id.is_some() || contract_digest.is_some() {
                    return Err(ApiError::internal());
                }
                extract_fixed_nodes(definition_json.as_bytes())?
            };

            if current {
                node_set.extend(&nodes);
                if let Some(id) = upstream_id {
                    current_upstreams.insert(id);
                }
                if let Some(acc_id) = account_id {
                    let static_accounts = &plan.dependencies.static_accounts;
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
            }

            if preview
                && let Some(id) = upstream_id
                && let std::collections::btree_map::Entry::Vacant(slot) = destinations.entry(id)
            {
                if current {
                    match DiscoverySnapshot::read_with_metadata(conn, id, policy, true) {
                        Ok((public, snapshot)) => {
                            snapshots.insert(id, Ok(snapshot));
                            slot.insert(public);
                        }
                        Err(err) => {
                            snapshots.insert(id, Err(err));
                        }
                    }
                } else {
                    slot.insert(upstreams::metadata(conn, id)?);
                }
            }

            rows.push(RawRow {
                key,
                current,
                binding_digest: binding.definition_digest.clone(),
                kind,
                active,
                definition_digest,
                input_schema_sha256,
                upstream_id,
                contract_digest,
                account_id,
                definition_json,
                nodes,
            });
        }
    }

    if accounts_check.is_ok() && accounts.len() != plan.dependencies.static_accounts.len() {
        accounts_check = Err(conflict());
    }
    let nodes_check = if node_set.is_empty() {
        Ok(())
    } else {
        check_nodes(conn, &node_set.into_iter().collect::<Vec<_>>(), None)
    };
    let mut account_proofs = Vec::with_capacity(accounts.len());
    if accounts_check.is_ok() {
        for account in accounts.into_values() {
            if let Err(err) = account.check(conn) {
                accounts_check = Err(err);
                break;
            }
            account_proofs.push(account);
        }
    }
    for id in current_upstreams {
        snapshots
            .entry(id)
            .or_insert_with(|| DiscoverySnapshot::read_approved(conn, id, policy));
    }

    Ok(RawRevisions {
        rows,
        nodes_check,
        accounts_check,
        account_proofs,
        destinations,
        snapshots,
        preview,
    })
}

impl RawRevisions {
    /// Run all CPU-bound cryptographic, structural, policy, catalog-decoding,
    /// and review-projection work outside `ReadPool`.
    pub(super) fn verify(
        mut self,
        plan: &Publication,
        max_runtime_ms: u64,
        policy: &EgressPolicy,
        budget: &mut review::Budget,
    ) -> ApiResult<Checked> {
        let mut proofs = Proofs::default();
        let mut facts = Facts::default();
        let mut methods: BTreeMap<UpstreamId, Vec<(String, String)>> = BTreeMap::new();
        let mut first_conflict: Option<ApiError> = None;

        for row in self.rows {
            let bytes = row.definition_json.as_bytes();
            let digest = sha256_hex(bytes);
            let (revision, contract) =
                ToolRevisionDefinition::decode_with_contract_digest(bytes, row.kind)
                    .map_err(|_| ApiError::internal())?;
            let spec = &revision.definition.spec;
            let (nodes, upstream) = match spec {
                ToolSpec::UpstreamRef { upstream_id, .. } => (Vec::new(), Some(*upstream_id)),
                _ => {
                    let Some(TargetSelector::Fixed { node_ids }) = spec.target_selector() else {
                        return Err(ApiError::internal());
                    };
                    if node_ids != &row.nodes {
                        return Err(ApiError::internal());
                    }
                    (row.nodes, None)
                }
            };
            let account = spec.account_id();
            if digest != row.definition_digest
                || revision.input_schema_sha256 != row.input_schema_sha256
                || upstream != row.upstream_id
                || contract != row.contract_digest
                || account != row.account_id
            {
                return Err(ApiError::internal());
            }
            if digest != row.binding_digest {
                if !row.current {
                    return Err(ApiError::internal());
                }
                first_conflict.get_or_insert_with(conflict);
                continue;
            }
            if row.current {
                if !row.active {
                    first_conflict.get_or_insert_with(conflict);
                }
                if let Err(error) = revision.definition.validate_live_policy(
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
                if let ToolSpec::UpstreamRef {
                    upstream_id,
                    upstream_tool_name,
                    ..
                } = spec
                {
                    methods.entry(*upstream_id).or_default().push((
                        upstream_tool_name.clone(),
                        contract.clone().ok_or_else(ApiError::internal)?,
                    ));
                }
                proofs.revisions.push(row.key);
            }
            if self.preview && first_conflict.is_none() {
                let destination = upstream.and_then(|id| self.destinations.get(&id));
                if upstream.is_none() || destination.is_some() {
                    let projection = review::revision(
                        row.key.0,
                        row.key.1,
                        row.binding_digest,
                        revision,
                        &nodes,
                        destination,
                        contract,
                    )?;
                    budget.charge(&projection)?;
                    facts.reviews.push(projection);
                }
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

        if let Some(err) = first_conflict {
            return Err(err);
        }
        self.nodes_check?;
        self.accounts_check?;
        proofs.accounts = self.account_proofs;

        let mut selected = BTreeSet::new();
        let mut pending = Vec::with_capacity(methods.len());
        for (upstream_id, list) in methods {
            let snapshot = self
                .snapshots
                .remove(&upstream_id)
                .ok_or_else(ApiError::internal)??;
            selected.extend(
                list.iter()
                    .map(|(_, contract_digest)| UpstreamContractDependency {
                        upstream_id,
                        contract_digest: contract_digest.clone(),
                    }),
            );
            pending.push((snapshot, list));
        }
        if selected
            .into_iter()
            .ne(plan.dependencies.selected_upstreams.iter().cloned())
        {
            return Err(conflict());
        }
        for (snapshot, list) in pending {
            let pairs = list
                .iter()
                .map(|(name, digest)| (name.as_str(), digest.as_str()));
            proofs.discoveries.push(snapshot.check_contracts(pairs)?);
        }
        Ok(Checked { proofs, facts })
    }
}
