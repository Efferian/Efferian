use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
};

use efferian_protocol::{
    DEFAULT_UPSTREAM_HARD_TIMEOUT_MS, EditionBase, EditionId, EditionSelector, MAX_API_BODY_BYTES,
    MAX_FIXED_TARGET_NODES, MAX_OUTPUT_BYTES, MAX_PROFILE_BINDINGS, MAX_RUNTIME_MS, Outcome,
    ProfileTarget, RevisionDetails, RevisionReview, TargetImpact, UpstreamAccountMode,
    ValidationError, is_sha256_hex, json_fits_byte_limit, validate_egress_url_syntax,
    validate_public_tool_name, validate_upstream_tool_name,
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
            || !review_matches(&plan)
            || !impact_matches(
                publication,
                &plan.impact,
                plan.outcome,
                plan.diff.previous_mode.and(base_id(publication)),
            )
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
            || !impact_matches(body, &result.impact, result.outcome, active_before)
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
                || edition.version > state.last_version
                || (edition.edition_id == state.last_edition_id)
                    != (edition.version == state.last_version)
                || (Some(edition.edition_id) == state.active_edition_id)
                    != edition.archive_expires_at_ms.is_none()
                || composition.normalize().is_err()
                || composition.ordered_bindings != edition.ordered_bindings
                || composition.dependencies != edition.dependencies
                || !json_fits_byte_limit(&composition, MAX_API_BODY_BYTES)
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

fn valid_review(review: &RevisionReview) -> bool {
    if !is_sha256_hex(&review.definition_digest)
        || !is_sha256_hex(&review.input_schema_sha256)
        || !review.field_digests.values().all(|d| is_sha256_hex(d))
        || !(1..=MAX_RUNTIME_MS).contains(&review.runtime_ms)
    {
        return false;
    }
    if let RevisionDetails::UpstreamRef {
        address,
        destination_digest,
        tool_name,
        contract_digest,
        account_mode,
        output_schema_sha256,
        ..
    } = &review.details
    {
        return review.node_ids.is_empty()
            && review.max_output_bytes.is_none()
            && review.runtime_ms <= DEFAULT_UPSTREAM_HARD_TIMEOUT_MS
            && review.account_id.is_some()
                == (*account_mode == UpstreamAccountMode::SharedAccount)
            && validate_egress_url_syntax(address)
                .is_ok_and(|url| url.query().is_none() && url.as_str() == address)
            && validate_upstream_tool_name(tool_name).is_ok()
            && is_sha256_hex(destination_digest)
            && is_sha256_hex(contract_digest)
            && output_schema_sha256.as_deref().is_none_or(is_sha256_hex);
    }
    (1..=MAX_FIXED_TARGET_NODES).contains(&review.node_ids.len())
        && review.node_ids.windows(2).all(|pair| pair[0] < pair[1])
        && review
            .max_output_bytes
            .is_some_and(|n| n <= MAX_OUTPUT_BYTES)
        && !matches!(&review.details, RevisionDetails::Script {code_sha256, ..} if !is_sha256_hex(code_sha256))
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

    let mut reviews = BTreeMap::new();
    for review in &diff.revisions {
        if reviews
            .insert((review.tool_id, review.tool_version), review)
            .is_some()
            || !valid_review(review)
        {
            return false;
        }
    }
    let dependencies = &publication.dependencies;
    let mut selected = BTreeMap::new();
    let mut accounts = BTreeSet::new();
    let mut upstreams = BTreeSet::new();
    for (index, binding) in publication.ordered_bindings.iter().enumerate() {
        let Some(review) = reviews.get(&(binding.tool_id, binding.tool_version)) else {
            return false;
        };
        let account = review.account_id.and_then(|id| {
            accounts.insert(id);
            dependencies
                .static_accounts
                .binary_search_by_key(&id, |a| a.account_id)
                .ok()
                .map(|i| dependencies.static_accounts[i])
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
    for change in &diff.bindings {
        if let Some(before) = &change.before {
            let binding = &before.binding;
            let Some(review) = reviews.get(&(binding.tool_id, binding.tool_version)) else {
                return false;
            };
            if !active
                || binding.public_name != change.public_name
                || !(1..=MAX_PROFILE_BINDINGS).contains(&(before.position as usize))
                || validate_public_tool_name(&change.public_name).is_err()
                || review.definition_digest != binding.definition_digest
                || review.account_id != before.account.map(|a| a.account_id)
            {
                return false;
            }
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
    active || names.len() == selected.len()
}

fn impact_matches(
    publication: &Publication,
    groups: &[TargetImpact],
    outcome: Outcome,
    active_before: Option<EditionId>,
) -> bool {
    if groups.is_empty() {
        return true;
    }
    if outcome == Outcome::Created {
        return false;
    }
    let names: BTreeSet<_> = publication
        .ordered_bindings
        .iter()
        .map(|b| &b.public_name)
        .collect();
    let mut targets = BTreeSet::new();
    let mut grants = BTreeSet::new();
    for group in groups {
        if !targets.insert(group.target)
            || group.grants.is_empty()
            || group.before.len() > MAX_PROFILE_BINDINGS
            || group.after.len() > names.len()
            || group.changed.len() > group.after.len()
            || (active_before.is_none() && !group.before.is_empty())
        {
            return false;
        }
        let before: BTreeSet<_> = group.before.iter().collect();
        let after: BTreeSet<_> = group.after.iter().collect();
        if before.len() != group.before.len()
            || after.len() != group.after.len()
            || before
                .iter()
                .any(|name| validate_public_tool_name(name).is_err())
            || !after.is_subset(&names)
            || group.changed.iter().collect::<BTreeSet<_>>().len() != group.changed.len()
            || group
                .changed
                .iter()
                .any(|name| !before.contains(name) || !after.contains(name))
            || (outcome == Outcome::Unchanged
                && (group.before != group.after || !group.changed.is_empty()))
        {
            return false;
        }
        for grant in &group.grants {
            let valid = match grant.selector {
                EditionSelector::Follow {} => grant.stays_active,
                EditionSelector::Edition { edition_id } => {
                    Some(edition_id) == active_before
                        && grant.stays_active == (outcome == Outcome::Unchanged)
                }
            };
            if !valid || !grants.insert(grant.grant_id) {
                return false;
            }
        }
    }
    true
}
