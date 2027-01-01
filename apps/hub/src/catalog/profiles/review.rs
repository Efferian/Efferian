//! An allowlist of human-readable fields and per-field fingerprints. No
//! provider document, unredacted query, argument or secret is returned.

use std::collections::{BTreeMap, BTreeSet};

use efferian_protocol::{
    AccessCapability, BindingChange, BindingReview, EditionSelector, GrantImpact, NodeId, Outcome,
    ProfileDiff, ProfileEdition, Publication, PublicationBinding, PublicationDependencies,
    PublishResponse, RevisionFields, RevisionReview, StaticAccountDependency, Target, TargetImpact,
    ToolRevisionDefinition, Upstream, json_byte_len,
};
use rusqlite::{Connection, params};
use serde::Serialize;

use super::{
    ApiError, ApiResult, ProfileHead, RESPONSE_BYTES,
    revisions::{Facts, Targets},
};
use crate::storage::{id, opt_id, scalar};

/// Stop accumulating large lists as soon as their elements alone exceed
/// the cap. A final exact check includes separators, nested keys and IDs.
#[derive(Default)]
pub(super) struct Budget(usize);

impl Budget {
    pub(super) fn used(&self) -> usize {
        self.0
    }

    pub fn charge(&mut self, value: &impl Serialize) -> ApiResult<()> {
        self.0 += json_byte_len(value, RESPONSE_BYTES - self.0).ok_or_else(ApiError::too_large)?;
        Ok(())
    }

    fn charge_grant(&mut self, grant: &GrantImpact) -> ApiResult<()> {
        self.add(grant_impact_bytes(grant))
    }

    fn add(&mut self, bytes: usize) -> ApiResult<()> {
        let next = self
            .0
            .checked_add(bytes)
            .filter(|&total| total <= RESPONSE_BYTES)
            .ok_or_else(ApiError::too_large)?;
        self.0 = next;
        Ok(())
    }

    fn push_name(&mut self, list: &mut Vec<String>, name: &str) -> ApiResult<()> {
        self.add(name_bytes(name))?;
        list.push(name.to_owned());
        Ok(())
    }
}

// Validated public names are ASCII and never need JSON escapes.
fn name_bytes(name: &str) -> usize {
    name.len() + 2
}

// Exact compact JSON length of `GrantImpact`. All IDs and enum tags are fixed
// ASCII lengths, avoiding tens of thousands of `serde_json` calls when
// rejecting oversized grant tables with 413.
fn grant_impact_bytes(grant: &GrantImpact) -> usize {
    // {"grant_id":"grnt_<32>","principal_id":"<pre>_<32>","capability":"<cap>","selector":<sel>,"stays_active":<bool>}
    const FIXED: usize =
        r#"{"grant_id":"","principal_id":"","capability":"","selector":,"stays_active":}"#.len();
    const GRANT_ID_LEN: usize = "grnt_".len() + 32;
    let principal_len = match grant.principal_id.prefix() {
        efferian_protocol::PrincipalPrefix::Sp => "sp_".len() + 32,
        _ => "usr_".len() + 32,
    };
    let capability_len = match grant.capability {
        AccessCapability::Discover => "discover".len(),
        AccessCapability::Invoke => "invoke".len(),
    };
    let selector_len = match grant.selector {
        EditionSelector::Follow => r#"{"kind":"follow"}"#.len(),
        EditionSelector::Edition { .. } => r#"{"kind":"edition","edition_id":""}"#.len() + 35,
    };
    let active_len = if grant.stays_active { 4 } else { 5 };
    FIXED + GRANT_ID_LEN + principal_len + capability_len + selector_len + active_len
}

/// A lost reply must be recoverable even if the new edition covers many
/// more names than the old one. Only follow grants survive the transition.
fn check_retry(head: ProfileHead, plan: &Publication, groups: &[TargetImpact]) -> ApiResult<()> {
    let mut budget = Budget::default();
    budget.charge(&PublishResponse {
        hub_id: plan.hub_id,
        history_id: plan.history_id,
        slug: plan.slug.clone(),
        profile_id: head.profile_id,
        // All edition IDs have the same encoded length.
        edition_id: head.last_edition_id,
        version: super::next_version(head.last_version)?,
        access_revision: plan.access_revision,
        outcome: Outcome::Unchanged,
        impact: Vec::new(),
    })?;
    let mut separator = 0;
    for group in groups {
        let mut active_grants = 0usize;
        let mut grant_bytes = 0usize;
        for grant in &group.grants {
            if grant.stays_active {
                grant_bytes += grant_impact_bytes(grant);
                active_grants += 1;
            }
        }
        if active_grants == 0 {
            continue;
        }
        // Count the empty TargetImpact envelope once, then add grants + both
        // name arrays without cloning grants or duplicating names.
        budget.charge(&TargetImpact {
            target: group.target,
            before: Vec::new(),
            after: Vec::new(),
            changed: Vec::new(),
            grants: Vec::new(),
        })?;
        let names = group.after.iter().map(|n| name_bytes(n)).sum::<usize>()
            + group.after.len().saturating_sub(1);
        budget.add(separator + grant_bytes + active_grants.saturating_sub(1) + 2 * names)?;
        separator = 1;
    }
    Ok(())
}

pub(super) fn revision(
    tool_id: efferian_protocol::ToolId,
    tool_version: std::num::NonZeroU64,
    definition_digest: String,
    revision: ToolRevisionDefinition,
    nodes: &[NodeId],
    upstream: Option<&Upstream>,
) -> ApiResult<RevisionReview> {
    let RevisionFields {
        details,
        field_digests,
    } = revision
        .review_fields(upstream)
        .map_err(|_| ApiError::internal())?;
    let definition = revision.definition();
    Ok(RevisionReview {
        tool_id,
        tool_version,
        definition_digest,
        input_schema_sha256: revision.input_schema_sha256().to_owned(),
        runtime_ms: definition.spec.runtime_ms(),
        max_output_bytes: definition.spec.max_output_bytes(),
        account_id: definition.spec.account_id(),
        node_ids: nodes.to_vec(),
        details,
        field_digests,
    })
}

pub(in crate::catalog) const GRANTS_ACTIVE_SQL: &str =
    "SELECT g.grant_id, g.principal_id, g.capability, g.edition_id, g.node_id, g.upstream_id, g.follow
     FROM grants g JOIN hub_meta h ON h.id = 1
     WHERE g.profile_id = ?1 AND g.edition_id IS NULL
       AND g.principal_id IS NOT h.gc_purging_principal_id
     UNION ALL
     SELECT g.grant_id, g.principal_id, g.capability, g.edition_id, g.node_id, g.upstream_id, g.follow
     FROM grants g JOIN hub_meta h ON h.id = 1
     WHERE g.profile_id = ?1 AND g.edition_id = ?2
       AND g.principal_id IS NOT h.gc_purging_principal_id";

pub(in crate::catalog) const GRANTS_FOLLOW_SQL: &str =
    "SELECT g.grant_id, g.principal_id, g.capability, g.edition_id, g.node_id, g.upstream_id, g.follow
     FROM grants g JOIN hub_meta h ON h.id = 1
     WHERE g.profile_id = ?1 AND g.edition_id IS NULL
       AND g.principal_id IS NOT h.gc_purging_principal_id";

pub(super) struct GrantScan {
    pub groups: BTreeMap<Target, TargetImpact>,
    pub has_edition_grant: bool,
    pub too_large: bool,
}

pub(super) fn grants(
    conn: &Connection,
    head: Option<ProfileHead>,
    unchanged: bool,
    budget: &mut Budget,
) -> ApiResult<GrantScan> {
    let mut groups: BTreeMap<Target, TargetImpact> = BTreeMap::new();
    let mut has_edition_grant = false;
    let mut too_large = false;
    let Some(head) = head else {
        return Ok(GrantScan {
            groups,
            has_edition_grant,
            too_large,
        });
    };
    // A pin that was already historical is outside this transition, and an
    // agent claimed for GC is logically deleted across all Hub read views.
    // Split into UNION ALL branches so SQLite seeks both columns of
    // idx_grants_edition(profile_id, edition_id) without ANALYZE.
    let profile = head.profile_id.to_string();
    let mut push_row = |row: &rusqlite::Row<'_>| -> ApiResult<()> {
        let target = match (opt_id(row, 4)?, opt_id(row, 5)?) {
            (Some(node_id), None) => Target::Node { node_id },
            (None, Some(upstream_id)) => Target::Upstream { upstream_id },
            _ => return Err(ApiError::internal()),
        };
        let (selector, stays_active) = match (opt_id(row, 3)?, row.get::<_, i64>(6)?) {
            (None, 1) => (EditionSelector::Follow, true),
            (Some(edition_id), 0) => {
                has_edition_grant = true;
                (EditionSelector::Edition { edition_id }, unchanged)
            }
            _ => return Err(ApiError::internal()),
        };
        let grant = GrantImpact {
            grant_id: id(row, 0)?,
            principal_id: id(row, 1)?,
            capability: scalar(row, 2)?,
            selector,
            stays_active,
        };
        if too_large {
            return Ok(());
        }
        if budget.charge_grant(&grant).is_err() {
            too_large = true;
            groups.clear();
            return Ok(());
        }
        groups
            .entry(target)
            .or_insert_with(|| TargetImpact {
                target,
                before: vec![],
                after: vec![],
                changed: vec![],
                grants: vec![],
            })
            .grants
            .push(grant);
        Ok(())
    };
    if let Some(active) = head.active() {
        let mut sql = conn.prepare_cached(GRANTS_ACTIVE_SQL)?;
        let mut rows = sql.query(params![profile, active.to_string()])?;
        while let Some(row) = rows.next()? {
            push_row(row)?;
        }
    } else {
        let mut sql = conn.prepare_cached(GRANTS_FOLLOW_SQL)?;
        let mut rows = sql.query([profile])?;
        while let Some(row) = rows.next()? {
            push_row(row)?;
        }
    }
    for group in groups.values_mut() {
        group.grants.sort_unstable_by_key(|g| g.grant_id);
    }
    Ok(GrantScan {
        groups,
        has_edition_grant,
        too_large,
    })
}

impl Targets {
    fn covers(&self, target: Target) -> bool {
        match target {
            // Fixed target node_ids are validated in strictly ascending order.
            Target::Node { node_id } => self.nodes.binary_search(&node_id).is_ok(),
            Target::Upstream { upstream_id } => self.upstream == Some(upstream_id),
        }
    }
}

#[derive(PartialEq, Eq)]
struct BindingRef<'a> {
    position: u32,
    binding: &'a PublicationBinding,
    account: Option<StaticAccountDependency>,
}

impl BindingRef<'_> {
    fn to_review(&self) -> BindingReview {
        BindingReview {
            position: self.position,
            binding: self.binding.clone(),
            account: self.account,
        }
    }
}

struct Before<'a> {
    by_name: &'a BTreeMap<&'a str, BindingRef<'a>>,
    mode_changed: bool,
}

fn side<'a>(
    bindings: &'a [PublicationBinding],
    dependencies: &PublicationDependencies,
    facts: &Facts,
    groups: &mut BTreeMap<Target, TargetImpact>,
    previous: Option<Before<'_>>,
    budget: &mut Budget,
) -> ApiResult<BTreeMap<&'a str, BindingRef<'a>>> {
    let mut by_name = BTreeMap::new();
    for (index, binding) in bindings.iter().enumerate() {
        let targets = facts
            .targets
            .get(&(binding.tool_id, binding.tool_version))
            .ok_or_else(ApiError::internal)?;
        let account = targets
            .account
            .map(|id| {
                let accounts = &dependencies.static_accounts;
                let position = accounts
                    .binary_search_by_key(&id, |a| a.account_id)
                    .map_err(|_| ApiError::internal())?;
                Ok::<_, ApiError>(accounts[position])
            })
            .transpose()?;
        let entry = BindingRef {
            position: index as u32 + 1,
            binding,
            account,
        };
        let name = binding.public_name.as_str();
        if !groups.is_empty() {
            // Compare a name once, before projecting it onto its destinations.
            let changed_from = previous
                .as_ref()
                .and_then(|old| {
                    let prior = old.by_name.get(name)?;
                    (old.mode_changed || prior != &entry).then_some(prior.binding)
                })
                .map(|prior| {
                    facts
                        .targets
                        .get(&(prior.tool_id, prior.tool_version))
                        .ok_or_else(ApiError::internal)
                })
                .transpose()?;
            let nodes = targets
                .nodes
                .iter()
                .map(|&node_id| Target::Node { node_id });
            let upstream = targets
                .upstream
                .map(|upstream_id| Target::Upstream { upstream_id });
            for target in nodes.chain(upstream) {
                if let Some(group) = groups.get_mut(&target) {
                    if previous.is_some() {
                        budget.push_name(&mut group.after, name)?;
                        if changed_from.is_some_and(|prior| prior.covers(target)) {
                            budget.push_name(&mut group.changed, name)?;
                        }
                    } else {
                        budget.push_name(&mut group.before, name)?;
                    }
                }
            }
        }
        by_name.insert(name, entry);
    }
    Ok(by_name)
}

pub(super) fn project(
    mut groups: BTreeMap<Target, TargetImpact>,
    head: Option<ProfileHead>,
    previous: Option<&ProfileEdition>,
    plan: &Publication,
    unchanged: bool,
    facts: Facts,
    budget: &mut Budget,
) -> ApiResult<(ProfileDiff, Vec<TargetImpact>)> {
    let previous_mode = previous.map(|e| e.discovery_mode);
    let mut diff = ProfileDiff {
        previous_mode,
        disabled_at_ms: head.and_then(|h| h.disabled_at_ms),
        bindings: Vec::new(),
        revisions: Vec::new(),
    };
    if groups.is_empty() && facts.reviews.is_empty() {
        return Ok((diff, Vec::new()));
    }
    let old = match previous {
        Some(edition) => side(
            &edition.ordered_bindings,
            &edition.dependencies,
            &facts,
            &mut groups,
            None,
            budget,
        )?,
        None => BTreeMap::new(),
    };
    let new = side(
        &plan.ordered_bindings,
        &plan.dependencies,
        &facts,
        &mut groups,
        Some(Before {
            by_name: &old,
            mode_changed: previous_mode != Some(plan.discovery_mode),
        }),
        budget,
    )?;

    if !facts.reviews.is_empty() {
        diff.revisions = facts.reviews;
        let names: BTreeSet<_> = old.keys().chain(new.keys()).copied().collect();
        for name in names {
            let before = old.get(name);
            let after = new.get(name);
            if before != after {
                let change = BindingChange {
                    public_name: name.to_owned(),
                    before: before.map(BindingRef::to_review),
                    after: after.map(BindingRef::to_review),
                };
                budget.charge(&change)?;
                diff.bindings.push(change);
            }
        }
    }
    let impact: Vec<_> = groups.into_values().collect();
    if !unchanged
        && !impact.is_empty()
        && let Some(head) = head
    {
        check_retry(head, plan, &impact)?;
    }
    Ok((diff, impact))
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use efferian_protocol::{EditionId, GrantId, PrincipalId, ProfileId};

    use super::*;

    #[test]
    fn grant_impact_byte_formula_matches_serde_json_for_all_variants()
    -> crate::test_support::TestResult {
        for principal_id in [
            PrincipalId::new_user(),
            PrincipalId::new_agent(),
            PrincipalId::new_service(),
        ] {
            for capability in [AccessCapability::Discover, AccessCapability::Invoke] {
                for selector in [
                    EditionSelector::Follow,
                    EditionSelector::Edition {
                        edition_id: EditionId::new(),
                    },
                ] {
                    for stays_active in [false, true] {
                        let grant = GrantImpact {
                            grant_id: GrantId::new(),
                            principal_id,
                            capability,
                            selector,
                            stays_active,
                        };
                        let actual = serde_json::to_vec(&grant)?.len();
                        assert_eq!(grant_impact_bytes(&grant), actual);
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn grants_overflow_clears_groups_and_keeps_validating_trailing_rows()
    -> crate::test_support::TestResult {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(
            "CREATE TABLE hub_meta (id INTEGER PRIMARY KEY, gc_purging_principal_id TEXT);
             INSERT INTO hub_meta (id, gc_purging_principal_id) VALUES (1, NULL);
             CREATE TABLE grants (
                 grant_id TEXT PRIMARY KEY,
                 profile_id TEXT NOT NULL,
                 principal_id TEXT NOT NULL,
                 capability TEXT NOT NULL,
                 edition_id TEXT,
                 node_id TEXT,
                 upstream_id TEXT,
                 follow INTEGER NOT NULL
             );",
        )?;
        let profile_id = ProfileId::new();
        let active_edition = EditionId::new();
        let head = ProfileHead {
            profile_id,
            last_edition_id: active_edition,
            previous_edition_id: None,
            last_version: NonZeroU64::MIN,
            disabled_at_ms: None,
            deleted: false,
        };
        let principal = PrincipalId::new_user().to_string();
        let node = NodeId::new().to_string();
        let g1 = GrantId::new().to_string();
        let g2 = GrantId::new().to_string();
        let g3 = GrantId::new().to_string();
        conn.execute(
            "INSERT INTO grants (grant_id, profile_id, principal_id, capability, edition_id, node_id, upstream_id, follow)
             VALUES (?1, ?2, ?3, 'discover', NULL, ?4, NULL, 1),
                    (?5, ?2, ?3, 'invoke', NULL, ?4, NULL, 1),
                    (?6, ?2, ?3, 'discover', NULL, ?4, NULL, 1)",
            params![g1, profile_id.to_string(), principal, node, g2, g3],
        )?;

        // Budget fits g1 (~182 B, populating `groups`), overflows on g2
        // (clearing `groups`), and still validates g3.
        let mut budget = Budget(RESPONSE_BYTES - 200);
        let scan = grants(&conn, Some(head), false, &mut budget)?;
        assert!(scan.too_large);
        assert!(scan.groups.is_empty());
        assert!(budget.used() <= RESPONSE_BYTES);

        // Corrupt trailing row after overflow: must still fail closed with 500
        // rather than letting 413 mask catalog corruption.
        conn.execute(
            "UPDATE grants SET follow = 0 WHERE grant_id = ?1",
            params![g3],
        )?;
        let mut budget = Budget(RESPONSE_BYTES - 200);
        let err = grants(&conn, Some(head), false, &mut budget)
            .err()
            .ok_or("expected 500 on corrupt trailing grant row")?;
        assert_eq!(
            axum::response::IntoResponse::into_response(err).status(),
            http::StatusCode::INTERNAL_SERVER_ERROR
        );
        Ok(())
    }
}
