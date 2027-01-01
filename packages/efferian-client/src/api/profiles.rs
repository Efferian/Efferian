mod order;

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
};

use efferian_protocol::{
    ArgBinding, DEFAULT_UPSTREAM_HARD_TIMEOUT_MS, EditionBase, EditionId, EditionSelector,
    ExecutionMode, IoMode, MAX_API_BODY_BYTES, MAX_DISCOVERED_TOOLS, MAX_FIXED_TARGET_NODES,
    MAX_HTTP_URL_BYTES, MAX_OUTPUT_BYTES, MAX_PROFILE_BINDINGS, MAX_RUNTIME_MS, Outcome,
    PrincipalKind, ProfileTarget, PublicationBinding, PublicationDependencies, RevisionDetails,
    RevisionReview, Target, TargetImpact, ToolId, UpstreamAccountMode, ValidationError,
    is_sha256_hex, json_fits_byte_limit, resolve_http_url, validate_absolute_path_syntax,
    validate_command_program, validate_egress_url_syntax, validate_publication_bindings,
    validate_script_interpreter, validate_ssh_host, validate_ssh_path, validate_ssh_port,
    validate_ssh_user, validate_upstream_tool_name,
};
use reqwest::{Method, StatusCode as Status};

use super::{OK, UPSERT, bounded_copy, check_slug};
use crate::{
    ClientError, DisableProfileRequest, DisableProfileResponse, HubClient, ProfilePlan,
    ProfilePlanRequest, ProfileState, Publication, PublishResponse, transport::Auth,
};

impl HubClient {
    /// Review one complete, ordered composition. Planning reserves neither a
    /// profile name nor a revision. Keep the returned publication for the write.
    pub async fn plan_profile(
        &self,
        slug: &str,
        body: &ProfilePlanRequest,
    ) -> Result<ProfilePlan, ClientError> {
        check_slug(slug)?;
        let mut expected = bounded_copy(body)?;
        expected.normalize().map_err(ClientError::InvalidRequest)?;
        let request = self
            .catalog_request(Method::POST, &["profiles", slug, "plan"], &expected)
            .await?;
        let plan: ProfilePlan = self.json(request, OK).await?;
        let publication = &plan.publication;
        self.check_identity(publication.hub_id, publication.history_id)?;
        if publication.slug != slug
            || !json_fits_byte_limit(publication, MAX_API_BODY_BYTES)
            || publication.validate_shape().is_err()
            || publication.composition() != expected
            || !grants_match(
                &plan.impact,
                plan.outcome,
                plan.diff.previous_mode.and(base_id(publication)),
            )
            || !review_matches(&plan)
        {
            return Err(ClientError::ResponseMismatch);
        }
        Ok(plan)
    }

    /// Publish exactly the reviewed composition. To resolve an uncertain outcome,
    /// submit the same publication again without refreshing its base or pins.
    pub async fn publish_profile(
        &self,
        slug: &str,
        body: &Publication,
    ) -> Result<PublishResponse, ClientError> {
        check_slug(slug)?;
        self.check_identity(body.hub_id, body.history_id)?;
        if body.slug != slug {
            return Err(ClientError::InvalidRequest(ValidationError::InvalidField(
                "publication slug",
            )));
        }
        let mut publication = bounded_copy(body)?;
        publication
            .normalize()
            .map_err(ClientError::InvalidRequest)?;
        let request = self
            .catalog_request(Method::POST, &["profiles", slug, "publish"], &publication)
            .await?;
        let (status, result): (_, PublishResponse) = self.json_with_status(request, UPSERT).await?;
        self.check_identity(result.hub_id, result.history_id)?;
        let base = base_id(body);
        let transition_ok = match result.outcome {
            Outcome::Created => base.is_none() && result.version == NonZeroU64::MIN,
            Outcome::Updated => {
                base.is_some_and(|id| id != result.edition_id) && result.version > NonZeroU64::MIN
            }
            // An equal retry can name an older base or be a repeated creation.
            Outcome::Unchanged => true,
        };
        let active_before = if result.outcome == Outcome::Unchanged {
            Some(result.edition_id)
        } else {
            base
        };
        if (status == Status::OK) != (result.outcome == Outcome::Unchanged)
            || result.slug != slug
            || result.access_revision != body.access_revision
            || matches!(body.profile, ProfileTarget::Existing { profile_id } if profile_id != result.profile_id)
            || !transition_ok
            || !consistent_bindings(&publication.ordered_bindings, &publication.dependencies)
            || !grants_match(&result.impact, result.outcome, active_before)
            || !published_names_match(&publication, &result.impact, result.outcome)
        {
            return Err(ClientError::ResponseMismatch);
        }
        Ok(result)
    }

    /// Read the active state or an exact retained edition. A missing edition is
    /// never replaced with the current one. Its original history can differ from
    /// the installation history used to authorize the read.
    pub async fn get_profile(
        &self,
        slug: &str,
        edition_id: Option<EditionId>,
    ) -> Result<ProfileState, ClientError> {
        check_slug(slug)?;
        let mut request = self
            .request(Method::GET, &["profiles", slug], Auth::PinnedApi)
            .await?;
        if let Some(id) = edition_id {
            request = request.query(&[("edition_id", id)]);
        }
        let state: ProfileState = self.json(request, OK).await?;
        self.check_identity(state.hub_id, state.history_id)?;
        if state.slug != slug
            || i64::try_from(state.access_revision).is_err()
            || state.active_edition_id
                != state
                    .disabled_at_ms
                    .is_none()
                    .then_some(state.last_edition_id)
            || state.edition.as_ref().map(|e| e.edition_id)
                != edition_id.or(state.active_edition_id)
        {
            return Err(ClientError::ResponseMismatch);
        }
        if let Some(edition) = &state.edition {
            let mut composition = edition.composition();
            if edition.profile_id != state.profile_id
                || !edition.published_by.matches_kind(PrincipalKind::Admin)
                || edition.version > state.last_version
                || (edition.edition_id == state.last_edition_id)
                    != (edition.version == state.last_version)
                || (Some(edition.edition_id) == state.active_edition_id)
                    != edition.archive_expires_at_ms.is_none()
                || composition.normalize().is_err()
                || composition.ordered_bindings != edition.ordered_bindings
                || composition.dependencies != edition.dependencies
                || !json_fits_byte_limit(&composition, MAX_API_BODY_BYTES)
                || !consistent_bindings(&edition.ordered_bindings, &edition.dependencies)
            {
                return Err(ClientError::ResponseMismatch);
            }
        }
        Ok(state)
    }

    /// Disable the active edition only if all three expectations still hold.
    pub async fn disable_profile(
        &self,
        slug: &str,
        body: &DisableProfileRequest,
    ) -> Result<DisableProfileResponse, ClientError> {
        check_slug(slug)?;
        if i64::try_from(body.access_revision).is_err() {
            return Err(ClientError::InvalidRequest(ValidationError::InvalidField(
                "access revision",
            )));
        }
        let request = self
            .catalog_request(Method::POST, &["profiles", slug, "disable"], body)
            .await?;
        let result: DisableProfileResponse = self.json(request, OK).await?;
        self.check_identity(result.hub_id, result.history_id)?;
        if result.slug != slug
            || result.profile_id != body.profile_id
            || result.edition_id != body.edition_id
            || i64::try_from(result.access_revision).is_err()
            || body.access_revision.checked_add(1) != Some(result.access_revision)
        {
            return Err(ClientError::ResponseMismatch);
        }
        Ok(result)
    }
}

fn base_id(publication: &Publication) -> Option<EditionId> {
    match publication.base {
        EditionBase::Absent {} => None,
        EditionBase::Edition { edition_id } => Some(edition_id),
    }
}

// Repeating a fact in the same response cannot change its value.
fn record<K: Ord, V: Copy + Eq>(index: &mut BTreeMap<K, V>, key: K, value: V) -> bool {
    index.insert(key, value).is_none_or(|prior| prior == value)
}

// GET and publish have no revision reviews. Each distinct definition can
// reference at most one static account and one external contract. Normalized
// dependencies group the distinct contracts by upstream.
fn consistent_bindings(
    bindings: &[PublicationBinding],
    dependencies: &PublicationDependencies,
) -> bool {
    let mut digests = BTreeMap::new();
    let mut definitions = BTreeSet::new();
    for binding in bindings {
        let revision = (binding.tool_id, binding.tool_version);
        if !record(&mut digests, revision, &binding.definition_digest) {
            return false;
        }
        definitions.insert(&binding.definition_digest);
    }
    dependencies.static_accounts.len() <= definitions.len()
        && dependencies.selected_upstreams.len() <= definitions.len()
        && dependencies
            .selected_upstreams
            .chunk_by(|a, b| a.upstream_id == b.upstream_id)
            .all(|contracts| contracts.len() <= MAX_DISCOVERED_TOOLS)
}

fn valid_review(review: &RevisionReview) -> bool {
    let fields = review.details.field_digest_keys();
    if !is_sha256_hex(&review.definition_digest)
        || !is_sha256_hex(&review.input_schema_sha256)
        || review
            .field_digests
            .keys()
            .map(String::as_str)
            .ne(fields.iter().copied())
        || !review.field_digests.values().all(|d| is_sha256_hex(d))
        || !(1..=MAX_RUNTIME_MS).contains(&review.runtime_ms)
    {
        return false;
    }
    let valid_details = match &review.details {
        RevisionDetails::Command { program, cwd, io } => {
            validate_command_program(program).is_ok()
                && validate_absolute_path_syntax(cwd).is_ok()
                && (*io != IoMode::Json || review.max_output_bytes != Some(0))
        }
        RevisionDetails::Script {
            interpreter,
            cwd,
            io,
            code_sha256,
        } => {
            validate_script_interpreter(interpreter).is_ok()
                && validate_absolute_path_syntax(cwd).is_ok()
                && (*io != IoMode::Json || review.max_output_bytes != Some(0))
                && is_sha256_hex(code_sha256)
        }
        RevisionDetails::Ssh {
            host,
            port,
            user,
            known_hosts_file,
            identity_file,
        } => {
            validate_ssh_host(host).is_ok()
                && validate_ssh_port(*port).is_ok()
                && validate_ssh_user(user).is_ok()
                && validate_ssh_path(known_hosts_file).is_ok()
                && identity_file.is_some() != review.account_id.is_some()
                && identity_file
                    .as_ref()
                    .is_none_or(|path| validate_ssh_path(path).is_ok())
        }
        RevisionDetails::Http {
            base_url,
            path_segments,
            ..
        } => {
            // The Hub's egress policy is unknown here. Each argument must
            // contribute at least one path byte, as in source validation.
            validate_egress_url_syntax(base_url).is_ok_and(|base| {
                let parts: Vec<_> = path_segments
                    .iter()
                    .map(|part| match part {
                        ArgBinding::Literal { value } => value.clone(),
                        ArgBinding::Arg { .. } => "x".to_owned(),
                    })
                    .collect();
                resolve_http_url(&base, &parts, &BTreeMap::new()).is_ok()
            })
        }
        RevisionDetails::UpstreamRef {
            address,
            destination_digest,
            tool_name,
            contract_digest,
            account_mode,
            output_schema_sha256,
            ..
        } => {
            return review.node_ids.is_empty()
                && review.max_output_bytes.is_none()
                && review.runtime_ms <= DEFAULT_UPSTREAM_HARD_TIMEOUT_MS
                && review.account_id.is_some()
                    == (*account_mode == UpstreamAccountMode::SharedAccount)
                && address.len() <= MAX_HTTP_URL_BYTES
                && validate_egress_url_syntax(address)
                    .is_ok_and(|url| url.query().is_none() && url.as_str() == address)
                && validate_upstream_tool_name(tool_name).is_ok()
                && is_sha256_hex(destination_digest)
                && is_sha256_hex(contract_digest)
                && output_schema_sha256.as_deref().is_none_or(is_sha256_hex);
        }
    };
    valid_details
        && (1..=MAX_FIXED_TARGET_NODES).contains(&review.node_ids.len())
        && review.node_ids.windows(2).all(|pair| pair[0] < pair[1])
        && review
            .max_output_bytes
            .is_some_and(|n| n <= MAX_OUTPUT_BYTES)
}

type ReviewIndex<'a> = BTreeMap<(ToolId, NonZeroU64), &'a RevisionReview>;

// Both sides describe the same catalog identities. Versions may change,
// but a tool keeps its kind and an account keeps its kind and destination.
fn index_reviews(revisions: &[RevisionReview]) -> Option<ReviewIndex<'_>> {
    let mut reviews = BTreeMap::new();
    let mut definitions = BTreeMap::new();
    let mut tools = BTreeMap::new();
    let mut accounts = BTreeMap::new();
    let mut destinations = BTreeMap::new();
    let mut addresses = BTreeMap::new();
    let mut contracts = BTreeMap::new();
    for review in revisions {
        // The same frozen bytes can be staged under several tool IDs and
        // versions. Compare their public projection without copying it.
        let definition = (
            &review.input_schema_sha256,
            review.runtime_ms,
            review.max_output_bytes,
            &review.node_ids,
            review.account_id,
            &review.details,
            &review.field_digests,
        );
        if reviews
            .insert((review.tool_id, review.tool_version), review)
            .is_some()
            || !valid_review(review)
            || !record(&mut tools, review.tool_id, review.details.kind())
            || !record(&mut definitions, &review.definition_digest, definition)
        {
            return None;
        }
        if let Some(id) = review.account_id
            && !record(&mut accounts, id, review.details.account_requirement())
        {
            return None;
        }
        // A destination is immutable across editions. The contract binds
        // the method and its schemas before any local overrides.
        if let RevisionDetails::UpstreamRef {
            upstream_id,
            address,
            destination_digest,
            tool_name,
            contract_digest,
            output_schema_sha256,
            ..
        } = &review.details
        {
            let method = (tool_name, &review.input_schema_sha256, output_schema_sha256);
            if !record(&mut destinations, upstream_id, destination_digest)
                || !record(&mut addresses, destination_digest, address)
                || !record(&mut contracts, contract_digest, method)
            {
                return None;
            }
        }
    }
    Some(reviews)
}

// Bind the information an operator sees to the exact references the client
// would send. Only the Hub knows whether the previous snapshot was current.
fn review_matches(plan: &ProfilePlan) -> bool {
    let publication = &plan.publication;
    let diff = &plan.diff;
    let active = diff.previous_mode.is_some();
    let transition_ok = match plan.outcome {
        Outcome::Created => {
            base_id(publication).is_none() && !active && diff.disabled_at_ms.is_none()
        }
        Outcome::Updated => {
            base_id(publication).is_some()
                && active != diff.disabled_at_ms.is_some()
                && (diff.previous_mode != Some(publication.discovery_mode)
                    || !diff.bindings.is_empty())
        }
        Outcome::Unchanged => {
            base_id(publication).is_some()
                && diff.disabled_at_ms.is_none()
                && diff.previous_mode == Some(publication.discovery_mode)
                && diff.bindings.is_empty()
        }
    };
    if !transition_ok
        || diff.revisions.len() > MAX_PROFILE_BINDINGS * 2
        || diff.bindings.len() > MAX_PROFILE_BINDINGS * 2
    {
        return false;
    }

    let Some(reviews) = index_reviews(&diff.revisions) else {
        return false;
    };
    let dependencies = &publication.dependencies;
    let current_account = |id| {
        dependencies
            .static_accounts
            .binary_search_by_key(&id, |a| a.account_id)
            .ok()
            .map(|i| dependencies.static_accounts[i])
    };
    let mut used = BTreeSet::new();
    let mut selected = BTreeMap::new();
    let mut accounts = BTreeSet::new();
    let mut upstreams = BTreeSet::new();
    for (index, binding) in publication.ordered_bindings.iter().enumerate() {
        used.insert((binding.tool_id, binding.tool_version));
        let Some(review) = reviews.get(&(binding.tool_id, binding.tool_version)) else {
            return false;
        };
        let account = review.account_id.and_then(|id| {
            accounts.insert(id);
            current_account(id)
        });
        if review.definition_digest != binding.definition_digest
            || review.account_id.is_some() != account.is_some()
        {
            return false;
        }
        if let RevisionDetails::UpstreamRef {
            upstream_id,
            contract_digest,
            ..
        } = &review.details
        {
            upstreams.insert((*upstream_id, contract_digest));
        }
        selected.insert(&binding.public_name, (index + 1, binding, account));
    }
    if accounts.len() != dependencies.static_accounts.len()
        || upstreams.into_iter().ne(dependencies
            .selected_upstreams
            .iter()
            .map(|u| (u.upstream_id, &u.contract_digest)))
    {
        return false;
    }
    let mut names = BTreeSet::new();
    let mut old = BTreeMap::new();
    for change in &diff.bindings {
        if let Some(before) = &change.before {
            let binding = &before.binding;
            let Some(review) = reviews.get(&(binding.tool_id, binding.tool_version)) else {
                return false;
            };
            if !active
                || binding.public_name != change.public_name
                || !(1..=MAX_PROFILE_BINDINGS).contains(&(before.position as usize))
                || old
                    .insert(before.position as usize, (binding, before.account))
                    .is_some()
                || validate_publication_bindings(std::slice::from_ref(binding)).is_err()
                || (binding.execution_mode == ExecutionMode::Auto
                    && binding.inline_wait_ms.is_none())
                || review.definition_digest != binding.definition_digest
                || review.account_id != before.account.map(|a| a.account_id)
            {
                return false;
            }
            used.insert((binding.tool_id, binding.tool_version));
        }
        if !names.insert(&change.public_name)
            || change.before == change.after
            || change
                .after
                .as_ref()
                .map(|b| (b.position as usize, &b.binding, b.account))
                != selected.get(&change.public_name).copied()
        {
            return false;
        }
    }
    // Unchanged bindings keep their positions and are omitted from the diff.
    for (name, (position, binding, account)) in selected {
        if !names.contains(name) && old.insert(position, (binding, account)).is_some() {
            return false;
        }
    }
    if used.len() != reviews.len()
        || active == old.is_empty()
        || old.keys().copied().ne(1..=old.len())
    {
        return false;
    }
    // Every alias in an edition uses the same version of a given account.
    // A later publication may skip rotations but cannot undo them.
    let mut previous_accounts = BTreeMap::new();
    for pin in old.values().filter_map(|(_, account)| *account) {
        if !record(&mut previous_accounts, pin.account_id, pin.secret_version)
            || current_account(pin.account_id)
                .is_some_and(|now| pin.secret_version > now.secret_version)
        {
            return false;
        }
    }
    if plan.impact.is_empty()
        && !diff
            .revisions
            .iter()
            .any(|r| matches!(r.details, RevisionDetails::UpstreamRef { .. }))
    {
        return true;
    }
    side_matches(
        &plan.impact,
        |g| &g.before,
        old.into_values().map(|(binding, _)| binding),
        &reviews,
    ) && side_matches(
        &plan.impact,
        |g| &g.after,
        publication.ordered_bindings.iter(),
        &reviews,
    ) && plan.impact.iter().all(|group| {
        let before: BTreeSet<_> = group.before.iter().collect();
        let mode_changed = diff.previous_mode != Some(publication.discovery_mode);
        group.changed.iter().eq(group
            .after
            .iter()
            .filter(|name| before.contains(*name) && (mode_changed || names.contains(*name))))
    })
}

// Each edition was checked against one catalog. A method can change or
// disappear between editions. Targets without grants have no impact group.
fn side_matches<'a>(
    groups: &[TargetImpact],
    names: fn(&TargetImpact) -> &[String],
    bindings: impl Iterator<Item = &'a PublicationBinding>,
    reviews: &ReviewIndex<'_>,
) -> bool {
    let has_grants = !groups.is_empty();
    let mut groups: BTreeMap<_, _> = groups.iter().map(|g| (g.target, names(g).iter())).collect();
    let mut methods = BTreeMap::new();
    for binding in bindings {
        let Some(review) = reviews.get(&(binding.tool_id, binding.tool_version)) else {
            return false;
        };
        let mut covers = |target| {
            groups
                .get_mut(&target)
                .is_none_or(|list| list.next() == Some(&binding.public_name))
        };
        if let RevisionDetails::UpstreamRef {
            upstream_id,
            tool_name,
            contract_digest,
            ..
        } = &review.details
        {
            let catalog = methods.entry(upstream_id).or_insert_with(BTreeMap::new);
            if !record(catalog, tool_name, contract_digest)
                || catalog.len() > MAX_DISCOVERED_TOOLS
                || !covers(Target::Upstream {
                    upstream_id: *upstream_id,
                })
            {
                return false;
            }
        } else if has_grants
            && !review
                .node_ids
                .iter()
                .all(|&node_id| covers(Target::Node { node_id }))
        {
            return false;
        }
    }
    groups.values().all(|list| list.len() == 0)
}

fn grants_match(
    groups: &[TargetImpact],
    outcome: Outcome,
    active_before: Option<EditionId>,
) -> bool {
    if outcome == Outcome::Created {
        return groups.is_empty();
    }
    let mut targets = BTreeSet::new();
    let mut grants = BTreeSet::new();
    for group in groups {
        if !targets.insert(group.target) || group.grants.is_empty() {
            return false;
        }
        let mut assignments = BTreeSet::new();
        for grant in &group.grants {
            let valid = match grant.selector {
                EditionSelector::Follow {} => grant.stays_active,
                EditionSelector::Edition { edition_id } => {
                    Some(edition_id) == active_before
                        && grant.stays_active == (outcome == Outcome::Unchanged)
                }
            };
            if !valid
                || !grants.insert(grant.grant_id)
                || !assignments.insert((grant.principal_id, grant.capability, grant.selector))
            {
                return false;
            }
        }
    }
    true
}

// Groups are unique by target. A binding can cover multiple Nodes or one
// upstream. Some of its targets may have no grants and hence no group.
#[derive(Default)]
struct Coverage {
    nodes: usize,
    upstream: bool,
}

impl Coverage {
    fn add(&mut self, target: Target) -> bool {
        if self.upstream {
            return false;
        }
        match target {
            Target::Node { .. } => {
                self.nodes += 1;
                self.nodes <= MAX_FIXED_TARGET_NODES
            }
            Target::Upstream { .. } => {
                self.upstream = true;
                self.nodes == 0
            }
        }
    }
}

// Publish does not return the revision details. Check the names and their
// order against the submitted edition without looking up a moving target.
fn published_names_match(
    publication: &Publication,
    groups: &[TargetImpact],
    outcome: Outcome,
) -> bool {
    if groups.is_empty() {
        return true;
    }
    let mut order = BTreeMap::new();
    let mut aliases = BTreeMap::<_, Vec<_>>::new();
    for (index, binding) in publication.ordered_bindings.iter().enumerate() {
        order.insert(&binding.public_name, (index, binding));
        aliases
            .entry(&binding.definition_digest)
            .or_default()
            .push(binding.tool_id);
    }
    let mut contracts = BTreeMap::new();
    for selection in &publication.dependencies.selected_upstreams {
        *contracts.entry(selection.upstream_id).or_insert(0usize) += 1;
    }
    let mut previous_order = order::Previous::default();
    let mut current_targets = BTreeMap::<_, Coverage>::new();
    // An unchanged name keeps its global position on every visible target.
    // None records a change, including arrival at or departure from a target.
    let mut retained_positions = BTreeMap::new();
    for group in groups {
        if group.before.len() > MAX_PROFILE_BINDINGS
            || group.after.len() > order.len()
            || group.changed.len() > group.after.len()
            || (outcome == Outcome::Unchanged
                && (group.before != group.after || !group.changed.is_empty()))
        {
            return false;
        }
        let upstream = match group.target {
            Target::Node { .. } => None,
            Target::Upstream { upstream_id } => Some(upstream_id),
        };
        let Some(mut before) = previous_order.include(group) else {
            return false;
        };
        let mut previous = None;
        let mut changed = group.changed.iter().peekable();
        let mut covered = BTreeSet::new();
        for name in &group.after {
            let Some(&(index, binding)) = order.get(name) else {
                return false;
            };
            let marked = changed.next_if_eq(&name).is_some();
            let retained = before.remove(name);
            let position = (retained && !marked).then_some(index);
            if previous.replace(index).is_some_and(|last| last >= index)
                || (marked && !retained)
                || !record(&mut retained_positions, name, position)
            {
                return false;
            }
            covered.insert(&binding.definition_digest);
        }
        for removed in before {
            if !record(&mut retained_positions, removed, None) {
                return false;
            }
        }
        // Every alias of the same frozen definition travels together, even
        // if the bytes were staged under different IDs or versions.
        if changed.next().is_some()
            || covered.iter().map(|key| aliases[key].len()).sum::<usize>() != group.after.len()
            || covered
                .iter()
                .any(|&digest| !current_targets.entry(digest).or_default().add(group.target))
        {
            return false;
        }
        if let Some(id) = upstream {
            let count = contracts.remove(&id).unwrap_or_default();
            if (count == 0) != covered.is_empty() || count > covered.len() {
                return false;
            }
        }
    }
    // At capacity there is no room on either side for a hidden change
    // if every position is known to have been retained unchanged.
    if outcome == Outcome::Updated
        && retained_positions.len() == MAX_PROFILE_BINDINGS
        && retained_positions.values().all(Option::is_some)
    {
        return false;
    }
    target_kinds_match(aliases, &current_targets, contracts.values().sum())
        && (outcome == Outcome::Unchanged || previous_order.fits(&retained_positions))
}

// All versions of a tool have one kind. Two tools sharing a definition
// must therefore agree even when that definition has no visible targets.
fn target_kinds_match(
    mut aliases: BTreeMap<&String, Vec<ToolId>>,
    visible: &BTreeMap<&String, Coverage>,
    hidden_contracts: usize,
) -> bool {
    let mut tools = BTreeMap::<_, Vec<_>>::new();
    for (&digest, ids) in &aliases {
        for &id in ids {
            tools.entry(id).or_default().push(digest);
        }
    }
    let mut available = 0;
    // Visit each connected set once, consuming both indexes as we go.
    while let Some((_, mut pending)) = tools.pop_first() {
        let mut upstream = None;
        let mut hidden = 0;
        while let Some(digest) = pending.pop() {
            let Some(ids) = aliases.remove(digest) else {
                continue;
            };
            if let Some(targets) = visible.get(digest) {
                if upstream
                    .replace(targets.upstream)
                    .is_some_and(|was| was != targets.upstream)
                {
                    return false;
                }
            } else {
                hidden += 1;
            }
            for id in ids {
                if let Some(others) = tools.remove(&id) {
                    pending.extend(others);
                }
            }
        }
        // A hidden upstream definition needs a provider outside the report.
        // Each contract there needs at least one distinct external definition.
        match upstream {
            Some(false) => {}
            Some(true) if hidden > 0 && hidden_contracts == 0 => return false,
            _ => available += hidden,
        }
    }
    available >= hidden_contracts
}
