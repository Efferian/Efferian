use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
};

use efferian_protocol::{
    DEFAULT_UPSTREAM_HARD_TIMEOUT_MS, EditionId, EditionSelector, IoMode, MAX_API_BODY_BYTES,
    MAX_FIXED_TARGET_NODES, MAX_OUTPUT_BYTES, MAX_PROFILE_BINDINGS, MAX_RUNTIME_MS, Outcome,
    PrincipalKind, ProfileExpected, RevisionDetails, RevisionReview, TargetImpact,
    UpstreamAccountMode, ValidationError, is_sha256_hex, json_fits_byte_limit,
    validate_upstream_address, validate_upstream_tool_name,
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
        check_grants(&plan.impact, plan.outcome, active_before)?;
        check_plan_review(&plan)?;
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
            // An equal retry can name an older base or be a repeated creation.
            Outcome::Unchanged => true,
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
        check_grants(&result.impact, result.outcome, active_before)?;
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
        if let Some(edition) = &state.edition
            && (edition.profile_id != state.profile_id
                || !edition.published_by.matches_kind(PrincipalKind::Admin)
                || edition.version > state.last_version
                || (edition.edition_id == state.last_edition_id)
                    != (edition.version == state.last_version)
                || (Some(edition.edition_id) == state.active_edition_id)
                    != edition.archive_expires_at_ms.is_none()
                || !edition.is_normalized()
                || !json_fits_byte_limit(&edition.composition(), MAX_API_BODY_BYTES))
        {
            return Err(ClientError::ResponseMismatch("profile edition"));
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

fn valid_revision_review(review: &RevisionReview) -> bool {
    let expected_keys = review.details.field_digest_keys();
    if !(1..=MAX_RUNTIME_MS).contains(&review.runtime_ms)
        || !is_sha256_hex(&review.definition_digest)
        || !is_sha256_hex(&review.input_schema_sha256)
        || review
            .field_digests
            .keys()
            .map(String::as_str)
            .ne(expected_keys.iter().copied())
        || !review.field_digests.values().all(|d| is_sha256_hex(d))
    {
        return false;
    }
    match &review.details {
        RevisionDetails::UpstreamRef {
            address,
            tool_name,
            destination_digest,
            contract_digest,
            account_mode,
            output_schema_sha256,
            ..
        } => {
            review.runtime_ms <= DEFAULT_UPSTREAM_HARD_TIMEOUT_MS
                && (*account_mode == UpstreamAccountMode::SharedAccount)
                    == review.account_id.is_some()
                && review.max_output_bytes.is_none()
                && review.node_ids.is_empty()
                && validate_upstream_address(address).is_ok()
                && validate_upstream_tool_name(tool_name).is_ok()
                && is_sha256_hex(destination_digest)
                && is_sha256_hex(contract_digest)
                && output_schema_sha256.as_deref().is_none_or(is_sha256_hex)
        }
        details => {
            let Some(output_bytes) = review.max_output_bytes else {
                return false;
            };
            if output_bytes > MAX_OUTPUT_BYTES
                || !(1..=MAX_FIXED_TARGET_NODES).contains(&review.node_ids.len())
                || !review.node_ids.windows(2).all(|pair| pair[0] < pair[1])
            {
                return false;
            }
            match details {
                RevisionDetails::Command { io, .. } => *io != IoMode::Json || output_bytes >= 1,
                RevisionDetails::Script {
                    io, code_sha256, ..
                } => (*io != IoMode::Json || output_bytes >= 1) && is_sha256_hex(code_sha256),
                RevisionDetails::Http { .. } => true,
                RevisionDetails::Ssh {
                    port,
                    identity_file,
                    ..
                } => *port >= 1 && review.account_id.is_some() != identity_file.is_some(),
                RevisionDetails::UpstreamRef { .. } => false,
            }
        }
    }
}

/// Bind the reviewed plan's selected revisions, dependencies, and outcome to
/// the exact publication the client would submit.
fn check_plan_review(plan: &ProfilePlan) -> Result<(), ClientError> {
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
        if !valid_revision_review(review)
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
    let mut accounts = BTreeSet::new();
    let mut upstreams = BTreeSet::new();
    for (index, binding) in publication.ordered_bindings.iter().enumerate() {
        let Some(review) = reviews.get(&(binding.tool_id, binding.tool_version)) else {
            return Err(ClientError::ResponseMismatch(
                "missing selected revision review",
            ));
        };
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
    let mut before_positions = BTreeSet::new();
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
            let Some(review) = reviews.get(&(before.binding.tool_id, before.binding.tool_version))
            else {
                return Err(ClientError::ResponseMismatch("profile plan binding diff"));
            };
            if !(1..=MAX_PROFILE_BINDINGS).contains(&pos)
                || !before_positions.insert(before.position)
                || before.binding.public_name != change.public_name
                || review.definition_digest != before.binding.definition_digest
                || review.account_id != before.account.map(|a| a.account_id)
            {
                return Err(ClientError::ResponseMismatch("profile plan binding diff"));
            }
        }
    }
    if !active && seen_names.len() != selected.len() {
        return Err(ClientError::ResponseMismatch("profile plan binding diff"));
    }
    Ok(())
}

fn check_grants(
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
