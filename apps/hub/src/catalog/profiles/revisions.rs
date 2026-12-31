//! Read one immutable definition at a time. Reuse its target projection for
//! all aliases and both sides of the comparison. Never resolve a tag here.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
};

use efferian_protocol::{
    AccountId, AccountKind, AccountPin, DEFAULT_UPSTREAM_HARD_TIMEOUT_MS, NodeId, ProfileEdition,
    Publication, PublicationBinding, RevisionReview, TargetSelector, ToolId, ToolKind,
    ToolRevisionDefinition, ToolSpec, UpstreamContractDependency, UpstreamId, sha256_hex,
};
use rusqlite::{Connection, params};

use super::{ApiError, ApiResult, conflict, review};
use crate::{
    catalog::{
        accounts::{check_account, check_upstream_account},
        targets::check_nodes,
        upstreams::{self, DiscoveryProof},
    },
    config::Config,
    storage::{opt_id, scalar},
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
}

struct RevisionProof {
    key: Key,
    digest: String,
}

#[derive(Default)]
pub(super) struct Proofs {
    revisions: Vec<RevisionProof>,
    accounts: Vec<Account>,
    discoveries: Vec<DiscoveryProof>,
}

impl Proofs {
    pub fn keys(&self) -> impl Iterator<Item = Key> + '_ {
        self.revisions.iter().map(|proof| proof.key)
    }

    pub fn heap_bytes(&self) -> usize {
        self.revisions.capacity() * size_of::<RevisionProof>()
            + self
                .revisions
                .iter()
                .map(|proof| proof.digest.capacity())
                .sum::<usize>()
            + self.accounts.capacity() * size_of::<Account>()
            + self.discoveries.capacity() * size_of::<DiscoveryProof>()
    }

    /// The caller verifies access_revision in this savepoint. This covers
    /// Node registration, revocation and deletion. Secret rotation, GC of
    /// an unused revision and discovery have separate checks.
    pub fn confirm(&self, conn: &Connection) -> ApiResult<bool> {
        let mut query = conn.prepare_cached(
            "SELECT 1 FROM tool_revisions r JOIN tools t USING(tool_id)
             WHERE r.tool_id = ?1 AND r.version = ?2 AND r.definition_digest = ?3
               AND t.deleted_at_ms IS NULL AND t.disabled_at_ms IS NULL",
        )?;
        for proof in &self.revisions {
            let (id, version) = proof.key;
            if !query.exists(params![id.to_string(), version.get(), proof.digest])? {
                return Err(conflict());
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

struct Stored {
    revision: ToolRevisionDefinition,
    digest: String,
    targets: Targets,
    contract: Option<String>,
    active: bool,
}

fn load(conn: &Connection, (tool_id, version): Key) -> ApiResult<Stored> {
    let mut statement = conn.prepare_cached(
        "SELECT t.kind, t.disabled_at_ms IS NULL AND t.deleted_at_ms IS NULL,
                r.definition_digest, r.input_schema_sha256, r.upstream_id,
                r.contract_digest, r.account_id, r.definition_json
         FROM tool_revisions r JOIN tools t USING(tool_id)
         WHERE r.tool_id = ?1 AND r.version = ?2",
    )?;
    let mut rows = statement.query(params![tool_id.to_string(), version.get()])?;
    let row = rows.next()?.ok_or_else(conflict)?;
    let kind: ToolKind = scalar(row, 0)?;
    let bytes = row
        .get_ref(7)?
        .as_str()
        .map_err(|_| ApiError::internal())?
        .as_bytes();
    let digest = sha256_hex(bytes);
    let revision = ToolRevisionDefinition::decode(bytes, kind).map_err(|_| ApiError::internal())?;
    let spec = &revision.definition.spec;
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
    let contract = revision
        .upstream
        .as_ref()
        .map(|t| t.contract_digest())
        .transpose()
        .map_err(|_| ApiError::internal())?;
    if digest != row.get::<_, String>(2)?
        || revision.input_schema_sha256 != row.get::<_, String>(3)?
        || upstream != opt_id(row, 4)?
        || contract != row.get::<_, Option<String>>(5)?
        || account != opt_id(row, 6)?
    {
        return Err(ApiError::internal());
    }
    Ok(Stored {
        revision,
        digest,
        targets: Targets {
            nodes,
            upstream,
            account,
        },
        contract,
        active: row.get(1)?,
    })
}

#[derive(Default)]
struct Dependencies {
    nodes: BTreeSet<NodeId>,
    accounts: BTreeMap<AccountId, Account>,
    methods: BTreeMap<UpstreamId, Vec<(String, String)>>,
}

impl Dependencies {
    fn include(&mut self, stored: &Stored, plan: &Publication, config: &Config) -> ApiResult<()> {
        if !stored.active {
            return Err(conflict());
        }
        let spec = &stored.revision.definition.spec;
        if let ToolSpec::UpstreamRef {
            upstream_id,
            upstream_tool_name,
            runtime_ms,
            ..
        } = spec
        {
            if *runtime_ms > config.max_runtime_ms.min(DEFAULT_UPSTREAM_HARD_TIMEOUT_MS) {
                return Err(conflict());
            }
            self.methods.entry(*upstream_id).or_default().push((
                upstream_tool_name.clone(),
                stored.contract.clone().ok_or_else(ApiError::internal)?,
            ));
        } else {
            stored
                .revision
                .definition
                .validate(
                    config.max_runtime_ms,
                    DEFAULT_UPSTREAM_HARD_TIMEOUT_MS,
                    &config.egress_policy(),
                )
                .map_err(|_| conflict())?;
            self.nodes.extend(&stored.targets.nodes);
        }
        if let Some(account_id) = stored.targets.account {
            let accounts = &plan.dependencies.static_accounts;
            let index = accounts
                .binary_search_by_key(&account_id, |a| a.account_id)
                .map_err(|_| conflict())?;
            let account = Account {
                pin: AccountPin {
                    account_id,
                    secret_version: accounts[index].secret_version,
                    kind: spec
                        .expected_account_kind()
                        .unwrap_or(AccountKind::HttpAuth),
                },
                upstream: stored.targets.upstream,
            };
            if self
                .accounts
                .insert(account_id, account)
                .is_some_and(|prior| prior != account)
            {
                return Err(conflict());
            }
        }
        Ok(())
    }

    fn verify(
        self,
        conn: &Connection,
        config: &Config,
        plan: &Publication,
        proofs: &mut Proofs,
    ) -> ApiResult<()> {
        if self.accounts.len() != plan.dependencies.static_accounts.len() {
            return Err(conflict());
        }
        check_nodes(conn, &self.nodes.into_iter().collect::<Vec<_>>(), None)?;
        for account in self.accounts.into_values() {
            account.check(conn)?;
            proofs.accounts.push(account);
        }

        let mut selected = BTreeSet::new();
        let policy = config.egress_policy();
        for (upstream_id, methods) in self.methods {
            let pairs = methods
                .iter()
                .map(|(name, digest)| (name.as_str(), digest.as_str()));
            proofs.discoveries.push(upstreams::check_contracts(
                conn,
                upstream_id,
                pairs,
                &policy,
            )?);
            selected.extend(methods.into_iter().map(|(_, contract_digest)| {
                UpstreamContractDependency {
                    upstream_id,
                    contract_digest,
                }
            }));
        }
        if selected
            .into_iter()
            .ne(plan.dependencies.selected_upstreams.iter().cloned())
        {
            return Err(conflict());
        }
        Ok(())
    }
}

pub(super) fn inspect(
    conn: &Connection,
    config: &Config,
    plan: &Publication,
    previous: Option<&ProfileEdition>,
    preview: bool,
    budget: &mut review::Budget,
) -> ApiResult<Checked> {
    let mut proofs = Proofs::default();
    let mut facts = Facts::default();
    let mut dependencies = Dependencies::default();
    let mut destinations = BTreeMap::new();

    // Proposed references go first, so an alias also used on the old side
    // receives the full current-policy check once. Historical-only references
    // may already be disabled, revoked or absent from the upstream cache.
    let mut seen = BTreeMap::new();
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

            let stored = load(conn, key)?;
            if stored.digest != binding.definition_digest {
                return Err(if current {
                    conflict()
                } else {
                    ApiError::internal()
                });
            }
            if current {
                dependencies.include(&stored, plan, config)?;
                proofs.revisions.push(RevisionProof {
                    key,
                    digest: stored.digest,
                });
            }
            if preview {
                let destination = if let Some(id) = stored.targets.upstream {
                    if let std::collections::btree_map::Entry::Vacant(slot) = destinations.entry(id)
                    {
                        slot.insert(upstreams::metadata(conn, id)?);
                    }
                    destinations.get(&id)
                } else {
                    None
                };
                let projection = review::revision(
                    binding,
                    &stored.revision,
                    &stored.targets.nodes,
                    destination,
                    stored.contract,
                )?;
                budget.charge(&projection)?;
                facts.reviews.push(projection);
            }
            facts.targets.insert(key, stored.targets);
        }
    }
    dependencies.verify(conn, config, plan, &mut proofs)?;
    Ok(Checked { proofs, facts })
}
