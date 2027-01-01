//! An allowlist of human-readable fields and per-field fingerprints. No
//! provider document, unredacted query, argument or secret is returned.

use std::collections::{BTreeMap, BTreeSet};

use efferian_protocol::{
    BindingChange, BindingReview, EditionSelector, GrantImpact, NodeId, Outcome, ProfileDiff,
    ProfileEdition, Publication, PublicationBinding, PublicationDependencies, PublishResponse,
    RevisionDetails, RevisionReview, Target, TargetImpact, ToolRevisionDefinition, ToolSpec,
    Upstream, canonical_json_sha256, json_byte_len, sha256_hex,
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
    pub fn charge(&mut self, value: &impl Serialize) -> ApiResult<()> {
        self.0 += json_byte_len(value, RESPONSE_BYTES - self.0).ok_or_else(ApiError::too_large)?;
        Ok(())
    }

    fn add(&mut self, bytes: usize) -> ApiResult<()> {
        self.0 += bytes;
        if self.0 > RESPONSE_BYTES {
            return Err(ApiError::too_large());
        }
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
        let grants: Vec<_> = group
            .grants
            .iter()
            .filter(|g| g.stays_active)
            .cloned()
            .collect();
        if grants.is_empty() {
            continue;
        }
        // Count the exact envelope, then fill both empty arrays without
        // allocating a second copy of all the names.
        budget.charge(&TargetImpact {
            target: group.target,
            before: Vec::new(),
            after: Vec::new(),
            changed: Vec::new(),
            grants,
        })?;
        let names = group.after.iter().map(|n| name_bytes(n)).sum::<usize>()
            + group.after.len().saturating_sub(1);
        budget.add(separator + 2 * names)?;
        separator = 1;
    }
    Ok(())
}

fn digest(value: &impl Serialize) -> ApiResult<String> {
    let json = serde_json::to_value(value).map_err(|_| ApiError::internal())?;
    canonical_json_sha256(&json).map_err(|_| ApiError::internal())
}

pub(super) fn revision(
    binding: &PublicationBinding,
    revision: &ToolRevisionDefinition,
    nodes: &[NodeId],
    upstream: Option<&Upstream>,
    contract: Option<String>,
) -> ApiResult<RevisionReview> {
    let definition = &revision.definition;
    let mut field_digests = BTreeMap::new();
    field_digests.insert("description".into(), digest(&definition.description)?);
    field_digests.insert("annotations".into(), digest(&definition.annotations)?);
    let details = match &definition.spec {
        ToolSpec::Command {
            program,
            cwd,
            io,
            args,
            env,
            ..
        } => {
            field_digests.insert("args".into(), digest(args)?);
            field_digests.insert("env".into(), digest(env)?);
            RevisionDetails::Command {
                program: program.clone(),
                cwd: cwd.clone(),
                io: *io,
            }
        }
        ToolSpec::Script {
            interpreter,
            cwd,
            io,
            args,
            env,
            code,
            ..
        } => {
            field_digests.insert("args".into(), digest(args)?);
            field_digests.insert("env".into(), digest(env)?);
            RevisionDetails::Script {
                interpreter: interpreter.clone(),
                cwd: cwd.clone(),
                io: *io,
                code_sha256: sha256_hex(code.as_bytes()),
            }
        }
        ToolSpec::Http {
            method,
            base_url,
            path_segments,
            query,
            headers,
            body,
            ..
        } => {
            field_digests.insert("query".into(), digest(query)?);
            field_digests.insert("headers".into(), digest(headers)?);
            field_digests.insert("body".into(), digest(body)?);
            RevisionDetails::Http {
                method: *method,
                base_url: base_url.clone(),
                path_segments: path_segments.clone(),
            }
        }
        ToolSpec::Ssh {
            host,
            port,
            user,
            command,
            args,
            known_hosts_file,
            identity_file,
            ..
        } => {
            field_digests.insert("args".into(), digest(args)?);
            field_digests.insert("command".into(), digest(command)?);
            RevisionDetails::Ssh {
                host: host.clone(),
                port: *port,
                user: user.clone(),
                known_hosts_file: known_hosts_file.clone(),
                identity_file: identity_file.clone(),
            }
        }

        ToolSpec::UpstreamRef {
            upstream_id,
            upstream_tool_name,
            account_mode,
            ..
        } => {
            let service = upstream.ok_or_else(ApiError::internal)?;
            let method = revision.upstream.as_ref().ok_or_else(ApiError::internal)?;
            RevisionDetails::UpstreamRef {
                upstream_id: *upstream_id,
                address: service.address.clone(),
                destination_digest: service.destination_digest.clone(),
                tool_name: upstream_tool_name.clone(),
                contract_digest: contract.ok_or_else(ApiError::internal)?,
                account_mode: *account_mode,
                output_schema_sha256: method.output_schema.as_ref().map(digest).transpose()?,
            }
        }
    };
    Ok(RevisionReview {
        tool_id: binding.tool_id,
        tool_version: binding.tool_version,
        definition_digest: binding.definition_digest.clone(),
        input_schema_sha256: revision.input_schema_sha256.clone(),
        runtime_ms: definition.spec.runtime_ms(),
        max_output_bytes: definition.spec.max_output_bytes(),
        account_id: definition.spec.account_id(),
        node_ids: nodes.to_vec(),
        details,
        field_digests,
    })
}

fn grants(
    conn: &Connection,
    head: Option<ProfileHead>,
    unchanged: bool,
    budget: &mut Budget,
) -> ApiResult<BTreeMap<Target, TargetImpact>> {
    let mut groups = BTreeMap::new();
    let Some(head) = head else { return Ok(groups) };
    // A pin that was already historical is outside this transition.
    let mut sql = conn.prepare_cached(
        "SELECT grant_id, principal_id, capability, edition_id, node_id, upstream_id
         FROM grants WHERE profile_id = ?1 AND (edition_id IS NULL OR edition_id = ?2)",
    )?;
    let mut rows = sql.query(params![
        head.profile_id.to_string(),
        head.active().map(|id| id.to_string())
    ])?;
    while let Some(row) = rows.next()? {
        let target = match (opt_id(row, 4)?, opt_id(row, 5)?) {
            (Some(node_id), None) => Target::Node { node_id },
            (None, Some(upstream_id)) => Target::Upstream { upstream_id },
            _ => return Err(ApiError::internal()),
        };
        let edition = opt_id(row, 3)?;
        let grant = GrantImpact {
            grant_id: id(row, 0)?,
            principal_id: id(row, 1)?,
            capability: scalar(row, 2)?,
            selector: edition.map_or(EditionSelector::Follow {}, |edition_id| {
                EditionSelector::Edition { edition_id }
            }),
            stays_active: edition.is_none() || unchanged,
        };
        budget.charge(&grant)?;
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
    }
    for group in groups.values_mut() {
        group.grants.sort_unstable_by_key(|g| g.grant_id);
    }
    Ok(groups)
}

impl Targets {
    fn covers(&self, target: Target) -> bool {
        match target {
            Target::Node { node_id } => self.nodes.contains(&node_id),
            Target::Upstream { upstream_id } => self.upstream == Some(upstream_id),
        }
    }
}

struct Before<'a> {
    by_name: &'a BTreeMap<&'a str, BindingReview>,
    mode_changed: bool,
}

fn side<'a>(
    bindings: &'a [PublicationBinding],
    dependencies: &PublicationDependencies,
    facts: &Facts,
    groups: &mut BTreeMap<Target, TargetImpact>,
    previous: Option<Before<'_>>,
    budget: &mut Budget,
) -> ApiResult<BTreeMap<&'a str, BindingReview>> {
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
        let entry = BindingReview {
            position: index as u32 + 1,
            binding: binding.clone(),
            account,
        };
        let name = binding.public_name.as_str();
        if !groups.is_empty() {
            // Compare a name once, before projecting it onto its destinations.
            let changed_from = previous
                .as_ref()
                .and_then(|old| {
                    let prior = old.by_name.get(name)?;
                    (old.mode_changed || prior != &entry).then_some(&prior.binding)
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
    conn: &Connection,
    head: Option<ProfileHead>,
    previous: Option<&ProfileEdition>,
    plan: &Publication,
    unchanged: bool,
    facts: Facts,
    budget: &mut Budget,
) -> ApiResult<(ProfileDiff, Vec<TargetImpact>)> {
    let mut groups = grants(conn, head, unchanged, budget)?;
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
    let mut old = match previous {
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
    let mut new = side(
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
            let before = old.remove(name);
            let after = new.remove(name);
            if before != after {
                let change = BindingChange {
                    public_name: name.to_owned(),
                    before,
                    after,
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
