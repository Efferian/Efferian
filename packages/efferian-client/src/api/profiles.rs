use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
};

use efferian_protocol::{
    AccountId, EditionId, EditionSelector, MAX_API_BODY_BYTES, MAX_PROFILE_BINDINGS, Outcome,
    PrincipalKind, ProfileExpected, PublicationBinding, RevisionDetails, RevisionReview,
    StaticAccountDependency, Target, TargetImpact, ToolId, UpstreamContractDependency, UpstreamId,
    ValidationError, json_fits_byte_limit, validate_public_tool_name,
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
        expected
            .normalize()
            .map_err(|issue| ClientError::InvalidRequest(issue.error))?;
        let request = self
            .catalog_request(Method::POST, &["profiles", slug, "plan"], &expected)
            .await?;
        let plan: ProfilePlan = self.json(request, OK).await?;
        let publication = &plan.publication;
        self.check_identity(publication.hub_id, publication.history_id)?;
        if publication.slug != slug {
            return Err(ClientError::ResponseMismatch("profile plan slug"));
        }
        if !json_fits_byte_limit(publication, MAX_API_BODY_BYTES)
            || publication.validate_shape().is_err()
        {
            return Err(ClientError::ResponseMismatch("profile plan shape"));
        }
        if !publication.matches_composition(&expected) {
            return Err(ClientError::ResponseMismatch("profile plan composition"));
        }
        let active_before = plan.diff.previous_mode.and(base_edition(publication));
        let checked = check_plan_review(&plan)?;
        check_plan_impact(&plan, active_before, &checked)?;
        Ok(plan)
    }

    /// Publish exactly the reviewed composition. To resolve an uncertain outcome,
    /// submit the same publication again without refreshing its base or pins.
    pub async fn publish_profile(
        &self,
        body: &Publication,
    ) -> Result<PublishResponse, ClientError> {
        check_slug(&body.slug)?;
        self.check_identity(body.hub_id, body.history_id)?;
        let mut publication = bounded_copy(body)?;
        publication
            .normalize()
            .map_err(|issue| ClientError::InvalidRequest(issue.error))?;
        let request = self
            .catalog_request(
                Method::POST,
                &["profiles", &publication.slug, "publish"],
                &publication,
            )
            .await?;
        let (status, result): (_, PublishResponse) = self.json_with_status(request, UPSERT).await?;
        self.check_identity(result.hub_id, result.history_id)?;
        let base = base_edition(body);
        let transition_ok = match result.outcome {
            Outcome::Created => base.is_none() && result.version == NonZeroU64::MIN,
            Outcome::Updated => {
                base.is_some_and(|id| id != result.edition_id) && result.version > NonZeroU64::MIN
            }
            // An equal retry can name an older base or be a repeated creation,
            // but switching to a different edition ID always requires version > 1.
            Outcome::Unchanged => {
                base.is_none_or(|id| id == result.edition_id || result.version > NonZeroU64::MIN)
            }
        };
        let active_before = if result.outcome == Outcome::Unchanged {
            Some(result.edition_id)
        } else {
            base
        };
        if (status == Status::OK) != (result.outcome == Outcome::Unchanged)
            || result.slug != body.slug
            || result.access_revision != body.access_revision
            || matches!(
                body.expected,
                ProfileExpected::Existing { profile_id, .. } if profile_id != result.profile_id
            )
            || !transition_ok
        {
            return Err(ClientError::ResponseMismatch("profile publish outcome"));
        }
        check_publish_impact(
            &result.impact,
            result.outcome,
            active_before,
            &publication.ordered_bindings,
            &publication.dependencies.selected_upstreams,
        )?;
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
            return Err(ClientError::ResponseMismatch("profile state"));
        }
        if let Some(edition) = &state.edition {
            #[derive(serde::Serialize)]
            struct BorrowedComposition<'a> {
                discovery_mode: efferian_protocol::DiscoveryMode,
                ordered_bindings: &'a [PublicationBinding],
                dependencies: &'a efferian_protocol::PublicationDependencies,
            }
            let composition = BorrowedComposition {
                discovery_mode: edition.discovery_mode,
                ordered_bindings: &edition.ordered_bindings,
                dependencies: &edition.dependencies,
            };
            if edition.profile_id != state.profile_id
                || !edition.published_by.matches_kind(PrincipalKind::Admin)
                || edition.version > state.last_version
                || (edition.edition_id == state.last_edition_id)
                    != (edition.version == state.last_version)
                || (Some(edition.edition_id) == state.active_edition_id)
                    != edition.archive_expires_at_ms.is_none()
                || !edition.is_normalized()
                || !json_fits_byte_limit(&composition, MAX_API_BODY_BYTES)
            {
                return Err(ClientError::ResponseMismatch("profile edition"));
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
            return Err(ClientError::ResponseMismatch("profile disable outcome"));
        }
        Ok(result)
    }
}

fn base_edition(publication: &Publication) -> Option<EditionId> {
    match publication.expected {
        ProfileExpected::Absent => None,
        ProfileExpected::Existing { edition_id, .. } => Some(edition_id),
    }
}

struct PlanReview<'a> {
    reviews: BTreeMap<(ToolId, NonZeroU64), &'a RevisionReview>,
    previous_ordered: Vec<(&'a str, &'a RevisionReview)>,
}

/// Bind the reviewed plan's selected revisions, dependencies, reconstructed
/// prior edition, and outcome to the exact publication the client would submit.
fn check_plan_review(plan: &ProfilePlan) -> Result<PlanReview<'_>, ClientError> {
    let publication = &plan.publication;
    let diff = &plan.diff;
    let active = diff.previous_mode.is_some();
    let transition_ok = match plan.outcome {
        Outcome::Created => {
            base_edition(publication).is_none() && !active && diff.disabled_at_ms.is_none()
        }
        Outcome::Updated => {
            base_edition(publication).is_some()
                && active != diff.disabled_at_ms.is_some()
                && (diff.previous_mode != Some(publication.discovery_mode)
                    || !diff.bindings.is_empty())
        }
        Outcome::Unchanged => {
            base_edition(publication).is_some()
                && diff.disabled_at_ms.is_none()
                && diff.previous_mode == Some(publication.discovery_mode)
                && diff.bindings.is_empty()
        }
    };
    if !transition_ok
        || diff.revisions.len() > MAX_PROFILE_BINDINGS * 2
        || diff.bindings.len() > MAX_PROFILE_BINDINGS * 2
    {
        return Err(ClientError::ResponseMismatch(
            "profile plan diff transition",
        ));
    }

    let mut reviews = BTreeMap::new();
    for review in &diff.revisions {
        if review.validate().is_err()
            || reviews
                .insert((review.tool_id, review.tool_version), review)
                .is_some()
        {
            return Err(ClientError::ResponseMismatch("profile plan revisions"));
        }
    }

    let dependencies = &publication.dependencies;
    let current_account = |id| {
        dependencies
            .static_accounts
            .binary_search_by_key(&id, |a| a.account_id)
            .ok()
            .map(|i| dependencies.static_accounts[i])
    };
    let mut selected = BTreeMap::new();
    let mut used_revisions = BTreeSet::new();
    let mut accounts = BTreeSet::new();
    let mut upstreams = BTreeSet::new();
    for (index, binding) in publication.ordered_bindings.iter().enumerate() {
        let key = (binding.tool_id, binding.tool_version);
        let Some(review) = reviews.get(&key) else {
            return Err(ClientError::ResponseMismatch(
                "missing selected revision review",
            ));
        };
        used_revisions.insert(key);
        let account = review.account_id.and_then(|id| {
            accounts.insert(id);
            current_account(id)
        });
        if review.definition_digest != binding.definition_digest
            || review.account_id.is_some() != account.is_some()
        {
            return Err(ClientError::ResponseMismatch("selected revision mismatch"));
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
        return Err(ClientError::ResponseMismatch("profile plan dependencies"));
    }

    let mut seen_names = BTreeSet::new();
    let mut before_by_pos: BTreeMap<u32, (&str, &RevisionReview, Option<StaticAccountDependency>)> =
        BTreeMap::new();
    for change in &diff.bindings {
        if !seen_names.insert(&change.public_name)
            || change.before == change.after
            || (change.before.is_some() && !active)
            || change
                .after
                .as_ref()
                .map(|b| (b.position as usize, &b.binding, b.account))
                != selected.get(&change.public_name).copied()
        {
            return Err(ClientError::ResponseMismatch("profile plan binding diff"));
        }
        if let Some(before) = &change.before {
            let pos = before.position as usize;
            let key = (before.binding.tool_id, before.binding.tool_version);
            let Some(&review) = reviews.get(&key) else {
                return Err(ClientError::ResponseMismatch("profile plan binding diff"));
            };
            used_revisions.insert(key);
            if !(1..=MAX_PROFILE_BINDINGS).contains(&pos)
                || !before.binding.is_normalized()
                || before.binding.public_name != change.public_name
                || review.definition_digest != before.binding.definition_digest
                || review.account_id != before.account.map(|a| a.account_id)
                || before
                    .account
                    .is_some_and(|a| i64::try_from(a.secret_version.get()).is_err())
                || before_by_pos
                    .insert(
                        before.position,
                        (change.public_name.as_str(), review, before.account),
                    )
                    .is_some()
            {
                return Err(ClientError::ResponseMismatch("profile plan binding diff"));
            }
        }
    }
    let previous_ordered = if active {
        for (index, binding) in publication.ordered_bindings.iter().enumerate() {
            if !seen_names.contains(&binding.public_name) {
                let Some(&review) = reviews.get(&(binding.tool_id, binding.tool_version)) else {
                    return Err(ClientError::ResponseMismatch("profile plan binding diff"));
                };
                let account = selected.get(&binding.public_name).and_then(|entry| entry.2);
                let pos = index as u32 + 1;
                if before_by_pos
                    .insert(pos, (binding.public_name.as_str(), review, account))
                    .is_some()
                {
                    return Err(ClientError::ResponseMismatch("profile plan binding diff"));
                }
            }
        }
        let len = before_by_pos.len();
        if !(1..=MAX_PROFILE_BINDINGS).contains(&len) {
            return Err(ClientError::ResponseMismatch("profile plan binding diff"));
        }
        let mut before_accounts: BTreeMap<AccountId, NonZeroU64> = BTreeMap::new();
        let mut ordered = Vec::with_capacity(len);
        for (expected_pos, (pos, (name, review, account))) in (1u32..).zip(before_by_pos) {
            if pos != expected_pos {
                return Err(ClientError::ResponseMismatch("profile plan binding diff"));
            }
            if let Some(acc) = account
                && before_accounts
                    .insert(acc.account_id, acc.secret_version)
                    .is_some_and(|prior| prior != acc.secret_version)
            {
                return Err(ClientError::ResponseMismatch("profile plan binding diff"));
            }
            ordered.push((name, review));
        }
        ordered
    } else {
        if seen_names.len() != selected.len() || !before_by_pos.is_empty() {
            return Err(ClientError::ResponseMismatch("profile plan binding diff"));
        }
        Vec::new()
    };
    if used_revisions.len() != reviews.len() {
        return Err(ClientError::ResponseMismatch("profile plan revisions"));
    }
    Ok(PlanReview {
        reviews,
        previous_ordered,
    })
}

fn check_grant_entries(
    groups: &[TargetImpact],
    outcome: Outcome,
    active_before: Option<EditionId>,
) -> Result<(), ClientError> {
    if outcome == Outcome::Created {
        return if groups.is_empty() {
            Ok(())
        } else {
            Err(ClientError::ResponseMismatch("created profile impact"))
        };
    }
    let mut targets = BTreeSet::new();
    let mut grants = BTreeSet::new();
    for group in groups {
        if !targets.insert(group.target) || group.grants.is_empty() {
            return Err(ClientError::ResponseMismatch("impact target groups"));
        }
        let mut assignments = BTreeSet::new();
        for grant in &group.grants {
            let valid = match grant.selector {
                EditionSelector::Follow => grant.stays_active,
                EditionSelector::Edition { edition_id } => {
                    Some(edition_id) == active_before
                        && grant.stays_active == (outcome == Outcome::Unchanged)
                }
            };
            if !valid
                || !grants.insert(grant.grant_id)
                || !assignments.insert((grant.principal_id, grant.capability, grant.selector))
            {
                return Err(ClientError::ResponseMismatch("impact grants"));
            }
        }
    }
    Ok(())
}

fn validate_unique_names(names: &[String]) -> Result<BTreeSet<&str>, ClientError> {
    if names.len() > MAX_PROFILE_BINDINGS {
        return Err(ClientError::ResponseMismatch("impact bindings"));
    }
    let mut seen = BTreeSet::new();
    for name in names {
        if validate_public_tool_name(name).is_err() || !seen.insert(name.as_str()) {
            return Err(ClientError::ResponseMismatch("impact bindings"));
        }
    }
    Ok(seen)
}

fn is_subsequence<'a>(
    needle: impl IntoIterator<Item = &'a str>,
    haystack: impl IntoIterator<Item = &'a str>,
) -> bool {
    let mut hay = haystack.into_iter();
    for item in needle {
        if !hay.any(|candidate| candidate == item) {
            return false;
        }
    }
    true
}

fn for_each_target(review: &RevisionReview, mut visit: impl FnMut(Target)) {
    match &review.details {
        RevisionDetails::UpstreamRef { upstream_id, .. } => {
            visit(Target::Upstream {
                upstream_id: *upstream_id,
            });
        }
        _ => {
            for &node_id in &review.node_ids {
                visit(Target::Node { node_id });
            }
        }
    }
}

fn check_plan_impact(
    plan: &ProfilePlan,
    active_before: Option<EditionId>,
    checked: &PlanReview<'_>,
) -> Result<(), ClientError> {
    check_grant_entries(&plan.impact, plan.outcome, active_before)?;
    if plan.impact.is_empty() {
        return Ok(());
    }
    let active = plan.diff.previous_mode.is_some();
    let mode_changed = plan.diff.previous_mode != Some(plan.publication.discovery_mode);
    let changes: BTreeSet<&str> = plan
        .diff
        .bindings
        .iter()
        .map(|change| change.public_name.as_str())
        .collect();
    #[derive(Default)]
    struct ExpectedImpact<'a> {
        before: Vec<&'a str>,
        after: Vec<&'a str>,
        changed: Vec<&'a str>,
    }

    let mut expected: BTreeMap<Target, ExpectedImpact<'_>> = plan
        .impact
        .iter()
        .map(|group| (group.target, ExpectedImpact::default()))
        .collect();
    let mut before_by_name: BTreeMap<&str, &RevisionReview> = BTreeMap::new();
    if active {
        for &(name, review) in &checked.previous_ordered {
            before_by_name.insert(name, review);
            for_each_target(review, |target| {
                if let Some(slot) = expected.get_mut(&target) {
                    slot.before.push(name);
                }
            });
        }
    }
    for binding in &plan.publication.ordered_bindings {
        let Some(&review) = checked
            .reviews
            .get(&(binding.tool_id, binding.tool_version))
        else {
            return Err(ClientError::ResponseMismatch("impact bindings"));
        };
        let name = binding.public_name.as_str();
        let prior_changed = (active && (mode_changed || changes.contains(name)))
            .then(|| before_by_name.get(name).copied())
            .flatten();
        for_each_target(review, |target| {
            if let Some(slot) = expected.get_mut(&target) {
                slot.after.push(name);
                if prior_changed.is_some_and(|prior| prior.covers(target)) {
                    slot.changed.push(name);
                }
            }
        });
    }
    for group in &plan.impact {
        let Some(exp) = expected.get(&group.target) else {
            return Err(ClientError::ResponseMismatch("impact bindings"));
        };
        if group
            .before
            .iter()
            .map(String::as_str)
            .ne(exp.before.iter().copied())
            || group
                .after
                .iter()
                .map(String::as_str)
                .ne(exp.after.iter().copied())
            || group
                .changed
                .iter()
                .map(String::as_str)
                .ne(exp.changed.iter().copied())
        {
            return Err(ClientError::ResponseMismatch("impact bindings"));
        }
    }
    Ok(())
}

fn check_publish_impact(
    groups: &[TargetImpact],
    outcome: Outcome,
    active_before: Option<EditionId>,
    ordered_bindings: &[PublicationBinding],
    selected_upstreams: &[UpstreamContractDependency],
) -> Result<(), ClientError> {
    check_grant_entries(groups, outcome, active_before)?;
    if groups.is_empty() {
        return Ok(());
    }
    let positions: BTreeMap<&str, usize> = ordered_bindings
        .iter()
        .enumerate()
        .map(|(index, binding)| (binding.public_name.as_str(), index))
        .collect();
    let upstreams: BTreeSet<UpstreamId> = selected_upstreams
        .iter()
        .map(|entry| entry.upstream_id)
        .collect();
    for group in groups {
        let before_set = validate_unique_names(&group.before)?;
        let mut prev_pos = None;
        for name in &group.after {
            let Some(&pos) = positions.get(name.as_str()) else {
                return Err(ClientError::ResponseMismatch("impact bindings"));
            };
            if prev_pos.is_some_and(|prev| pos <= prev) {
                return Err(ClientError::ResponseMismatch("impact bindings"));
            }
            prev_pos = Some(pos);
        }
        if let Target::Upstream { upstream_id } = group.target
            && !group.after.is_empty()
            && !upstreams.contains(&upstream_id)
        {
            return Err(ClientError::ResponseMismatch("impact bindings"));
        }
        if !is_subsequence(
            group.changed.iter().map(String::as_str),
            group.after.iter().map(String::as_str),
        ) || !group
            .changed
            .iter()
            .all(|name| before_set.contains(name.as_str()))
            || (outcome == Outcome::Unchanged
                && (group.before != group.after || !group.changed.is_empty()))
        {
            return Err(ClientError::ResponseMismatch("impact bindings"));
        }
    }
    Ok(())
}
