mod review;
pub use review::RevisionFields;

use std::{collections::BTreeSet, num::NonZeroU64};

use crate::{
    AccessCapability, AccountId, DiscoveryMode, EditionId, EditionSelector, ExecutionMode, GrantId,
    HistoryId, HttpMethod, HubId, IoMode, Outcome, PrincipalId, ProfileId, Target, ToolId,
    UpstreamAccountMode, UpstreamId, ValidationError,
    digest::is_sha256_hex,
    validate_public_tool_name, validate_slug,
    wire::{strict_enum, strict_struct},
};

pub const MAX_WAIT_MS: u32 = 25_000;
pub const DEFAULT_INLINE_WAIT_MS: u32 = 15_000;
pub const DEFAULT_MCP_EXECUTION_GET_WAIT_MS: u32 = 20_000;
pub const MAX_PROFILE_BINDINGS: usize = 1024;
pub const RESERVED_CONTROL_TOOL_NAMES: [&str; 5] = [
    "efferian_search",
    "efferian_inspect",
    "efferian_invoke",
    "efferian_execution_get",
    "efferian_execution_cancel",
];

strict_enum! {
    tag = "kind",
    decode = object,
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ProfileExpected {
        Absent,
        Existing {
            profile_id: ProfileId,
            edition_id: EditionId,
        },
    }
}

strict_struct! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub struct StaticAccountDependency {
        pub account_id: AccountId,
        #[serde(deserialize_with = "crate::wire::deserialize_version")]
        pub secret_version: NonZeroU64 => (value_type = u64, minimum = 1),
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub struct UpstreamContractDependency {
        pub upstream_id: UpstreamId,
        pub contract_digest: String => (pattern = "^[0-9a-f]{64}$"),
    }
}

strict_struct! {
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct PublicationDependencies {
        pub static_accounts: Vec<StaticAccountDependency>,
        pub selected_upstreams: Vec<UpstreamContractDependency>,
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PublicationBinding {
        pub public_name: String => (pattern = "^[a-zA-Z0-9._-]{1,128}$"),
        #[serde(default, deserialize_with = "crate::wire::deserialize_present", skip_serializing_if = "Option::is_none")]
        pub description_override: Option<String> => (nullable = false, min_length = 1),
        #[serde(default)]
        pub curated_featured: bool,
        pub execution_mode: ExecutionMode,
        #[serde(default, deserialize_with = "crate::wire::deserialize_present", skip_serializing_if = "Option::is_none")]
        pub inline_wait_ms: Option<u32> => (nullable = false, maximum = 25_000),
        pub tool_id: ToolId,
        #[serde(deserialize_with = "crate::wire::deserialize_version")]
        pub tool_version: NonZeroU64 => (value_type = u64, minimum = 1),
        pub definition_digest: String => (pattern = "^[0-9a-f]{64}$"),
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Publication {
        pub hub_id: HubId,
        pub history_id: HistoryId,
        pub slug: String,
        pub expected: ProfileExpected,
        #[serde(deserialize_with = "crate::wire::deserialize_nonneg_i64")]
        pub access_revision: u64,
        pub discovery_mode: DiscoveryMode,
        pub ordered_bindings: Vec<PublicationBinding> => (min_items = 1, max_items = 1024),
        pub dependencies: PublicationDependencies,
    }
}

impl Publication {
    /// Check the plan's shape, returning the exact RFC 6901 JSON Pointer for
    /// any invalid field.
    pub fn validate_shape(&self) -> Result<(), crate::ToolValidationError> {
        use crate::validation_error::at;
        validate_slug(&self.slug).map_err(at("/slug"))?;
        validate_publication_bindings(&self.ordered_bindings)?;
        if i64::try_from(self.access_revision).is_err() {
            return Err(crate::ToolValidationError::new(
                "/access_revision",
                ValidationError::InvalidField("access revision"),
            ));
        }
        self.dependencies.validate()
    }
}

impl PublicationBinding {
    /// Validate one binding's public name, description override, version
    /// bounds, digest format and execution-mode wait invariants.
    pub fn validate_shape(&self) -> Result<(), crate::ToolValidationError> {
        use crate::ToolValidationError;
        if let Err(error) = validate_public_tool_name(&self.public_name) {
            return Err(ToolValidationError::new("/public_name", error));
        }
        if self
            .description_override
            .as_ref()
            .is_some_and(|text| !crate::tool::has_description_text(text))
        {
            return Err(ToolValidationError::new(
                "/description_override",
                ValidationError::InvalidField("description override"),
            ));
        }
        if i64::try_from(self.tool_version.get()).is_err() {
            return Err(ToolValidationError::new(
                "/tool_version",
                ValidationError::InvalidField("tool version"),
            ));
        }
        if !is_sha256_hex(&self.definition_digest) {
            return Err(ToolValidationError::new(
                "/definition_digest",
                ValidationError::InvalidField("tool definition digest"),
            ));
        }
        if let Some(wait) = self.inline_wait_ms
            && (wait > MAX_WAIT_MS || self.execution_mode == ExecutionMode::Async)
        {
            return Err(ToolValidationError::new(
                "/inline_wait_ms",
                ValidationError::InvalidField("inline wait"),
            ));
        }
        Ok(())
    }

    /// Whether this binding is both structurally valid and normalized for
    /// persisted profile editions (`Auto` always has an explicit wait).
    pub fn is_normalized(&self) -> bool {
        self.validate_shape().is_ok()
            && (self.execution_mode != ExecutionMode::Auto || self.inline_wait_ms.is_some())
    }
}

pub fn validate_publication_bindings(
    bindings: &[PublicationBinding],
) -> Result<(), crate::ToolValidationError> {
    use crate::ToolValidationError;
    if !(1..=MAX_PROFILE_BINDINGS).contains(&bindings.len()) {
        return Err(ToolValidationError::new(
            "/ordered_bindings",
            ValidationError::InvalidField("profile bindings count"),
        ));
    }
    let mut names = BTreeSet::new();
    for (index, binding) in bindings.iter().enumerate() {
        binding.validate_shape().map_err(|issue| {
            ToolValidationError::new(
                format!("/ordered_bindings/{index}{}", issue.path),
                issue.error,
            )
        })?;
        if !names.insert(&binding.public_name) {
            return Err(ToolValidationError::new(
                format!("/ordered_bindings/{index}/public_name"),
                ValidationError::InvalidField("duplicate public tool name"),
            ));
        }
    }
    Ok(())
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ProfilePlanRequest {
        pub discovery_mode: DiscoveryMode,
        pub ordered_bindings: Vec<PublicationBinding> => (min_items = 1, max_items = 1024),
        pub dependencies: PublicationDependencies,
    }
}

impl PublicationDependencies {
    fn validate(&self) -> Result<(), crate::ToolValidationError> {
        use crate::ToolValidationError;
        let mut accounts = BTreeSet::new();
        for (index, entry) in self.static_accounts.iter().enumerate() {
            if i64::try_from(entry.secret_version.get()).is_err() {
                return Err(ToolValidationError::new(
                    format!("/dependencies/static_accounts/{index}/secret_version"),
                    ValidationError::InvalidField("static account dependency"),
                ));
            }
            if !accounts.insert(entry.account_id) {
                return Err(ToolValidationError::new(
                    format!("/dependencies/static_accounts/{index}"),
                    ValidationError::InvalidField("static account dependency"),
                ));
            }
        }
        let mut contracts = BTreeSet::new();
        for (index, entry) in self.selected_upstreams.iter().enumerate() {
            if !is_sha256_hex(&entry.contract_digest) {
                return Err(ToolValidationError::new(
                    format!("/dependencies/selected_upstreams/{index}/contract_digest"),
                    ValidationError::InvalidField("upstream contract dependency"),
                ));
            }
            if !contracts.insert(entry) {
                return Err(ToolValidationError::new(
                    format!("/dependencies/selected_upstreams/{index}"),
                    ValidationError::InvalidField("upstream contract dependency"),
                ));
            }
        }
        Ok(())
    }
}

fn normalize(bindings: &mut [PublicationBinding], dependencies: &mut PublicationDependencies) {
    for binding in bindings {
        if binding.execution_mode == ExecutionMode::Auto {
            binding.inline_wait_ms.get_or_insert(DEFAULT_INLINE_WAIT_MS);
        }
    }
    dependencies.static_accounts.sort_unstable();
    dependencies.selected_upstreams.sort_unstable();
}

/// Check whether bindings and dependencies are already valid and normalized
/// without cloning either collection.
fn is_normalized_composition(
    bindings: &[PublicationBinding],
    dependencies: &PublicationDependencies,
) -> bool {
    validate_publication_bindings(bindings).is_ok()
        && dependencies.validate().is_ok()
        && bindings
            .iter()
            .all(|b| b.execution_mode != ExecutionMode::Auto || b.inline_wait_ms.is_some())
        && dependencies
            .static_accounts
            .windows(2)
            .all(|pair| pair[0] < pair[1])
        && dependencies
            .selected_upstreams
            .windows(2)
            .all(|pair| pair[0] < pair[1])
}

impl ProfilePlanRequest {
    /// Expand defaults and order sets. Binding order is part of the reviewed content.
    pub fn normalize(&mut self) -> Result<(), crate::ToolValidationError> {
        validate_publication_bindings(&self.ordered_bindings)?;
        self.dependencies.validate()?;
        normalize(&mut self.ordered_bindings, &mut self.dependencies);
        Ok(())
    }
}

impl Publication {
    /// Compares normalized compositions. `self` must have been normalized via
    /// [`Publication::normalize`] and `expected` via
    /// [`ProfilePlanRequest::normalize`] first.
    pub fn matches_composition(&self, expected: &ProfilePlanRequest) -> bool {
        self.discovery_mode == expected.discovery_mode
            && self.ordered_bindings == expected.ordered_bindings
            && self.dependencies == expected.dependencies
    }

    pub fn normalize(&mut self) -> Result<(), crate::ToolValidationError> {
        self.validate_shape()?;
        normalize(&mut self.ordered_bindings, &mut self.dependencies);
        Ok(())
    }
}

strict_enum! {
    tag = "kind", decode = object,
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum RevisionDetails {
        Command { program: String, cwd: String, io: IoMode },
        Script {
            interpreter: String, cwd: String, io: IoMode,
            code_sha256: String => (pattern = "^[0-9a-f]{64}$"),
        },
        Http { method: HttpMethod, base_url: String, path_segments: Vec<crate::ArgBinding> },
        Ssh {
            host: String, port: u16 => (minimum = 1, maximum = 65_535),
            user: String, known_hosts_file: String,
            #[serde(deserialize_with = "Option::deserialize")]
            identity_file: Option<String> => (required = true),
        },
        UpstreamRef {
            upstream_id: UpstreamId, address: String,
            destination_digest: String => (pattern = "^[0-9a-f]{64}$"),
            tool_name: String => (min_length = 1, max_length = 128, pattern = "^(?!\\.{1,2}$)[a-zA-Z0-9._-]+$"),
            contract_digest: String => (pattern = "^[0-9a-f]{64}$"),
            account_mode: UpstreamAccountMode,
            #[serde(deserialize_with = "Option::deserialize")]
            output_schema_sha256: Option<String> => (required = true, pattern = "^[0-9a-f]{64}$"),
        },
    }
}

strict_struct! {
    /// Arguments, bodies, header values, credentials and executable code stay private.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct RevisionReview {
        pub tool_id: ToolId,
        #[serde(deserialize_with = "crate::wire::deserialize_version")]
        pub tool_version: NonZeroU64 => (value_type = u64, minimum = 1),
        pub definition_digest: String => (pattern = "^[0-9a-f]{64}$"),
        pub input_schema_sha256: String => (pattern = "^[0-9a-f]{64}$"),
        pub runtime_ms: u64 => (minimum = 1, maximum = 86_400_000),
        pub node_ids: Vec<crate::NodeId> => (max_items = 64),
        #[serde(deserialize_with = "Option::deserialize")]
        pub max_output_bytes: Option<u32> => (required = true, maximum = 1_048_576),
        #[serde(deserialize_with = "Option::deserialize")]
        pub account_id: Option<AccountId> => (required = true),
        pub details: RevisionDetails,
        #[serde(deserialize_with = "crate::wire::deserialize_unique_map")]
        pub field_digests: std::collections::BTreeMap<String, String>,
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct BindingReview {
        pub position: u32 => (minimum = 1, maximum = 1024),
        pub binding: PublicationBinding,
        #[serde(deserialize_with = "Option::deserialize")]
        pub account: Option<StaticAccountDependency> => (required = true),
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct BindingChange {
        pub public_name: String => (pattern = "^[a-zA-Z0-9._-]{1,128}$"),
        #[serde(deserialize_with = "Option::deserialize")]
        pub before: Option<BindingReview> => (required = true),
        #[serde(deserialize_with = "Option::deserialize")]
        pub after: Option<BindingReview> => (required = true),
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ProfileDiff {
        #[serde(deserialize_with = "Option::deserialize")]
        pub previous_mode: Option<DiscoveryMode> => (required = true),
        #[serde(deserialize_with = "Option::deserialize")]
        pub disabled_at_ms: Option<i64> => (required = true),
        pub bindings: Vec<BindingChange>,
        pub revisions: Vec<RevisionReview>,
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct GrantImpact {
        pub grant_id: GrantId,
        pub principal_id: PrincipalId,
        pub capability: AccessCapability,
        pub selector: EditionSelector,
        pub stays_active: bool,
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct TargetImpact {
        pub target: Target,
        pub before: Vec<String>,
        pub after: Vec<String>,
        pub changed: Vec<String>,
        pub grants: Vec<GrantImpact>,
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ProfilePlan {
        pub publication: Publication,
        pub outcome: Outcome,
        pub diff: ProfileDiff,
        pub impact: Vec<TargetImpact>,
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PublishResponse {
        pub hub_id: HubId,
        pub history_id: HistoryId,
        pub slug: String,
        pub profile_id: ProfileId,
        pub edition_id: EditionId,
        #[serde(deserialize_with = "crate::wire::deserialize_version")]
        pub version: NonZeroU64 => (value_type = u64, minimum = 1),
        #[serde(deserialize_with = "crate::wire::deserialize_nonneg_i64")]
        pub access_revision: u64,
        pub outcome: Outcome,
        pub impact: Vec<TargetImpact>,
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ProfileEdition {
        pub profile_id: ProfileId,
        pub edition_id: EditionId,
        pub history_id: HistoryId,
        #[serde(deserialize_with = "crate::wire::deserialize_version")]
        pub version: NonZeroU64 => (value_type = u64, minimum = 1),
        pub published_by: PrincipalId,
        pub published_at_ms: i64,
        #[serde(deserialize_with = "Option::deserialize")]
        pub archive_expires_at_ms: Option<i64> => (required = true),
        pub discovery_mode: DiscoveryMode,
        pub ordered_bindings: Vec<PublicationBinding> => (min_items = 1, max_items = 1024),
        pub dependencies: PublicationDependencies,
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ProfileState {
        pub hub_id: HubId,
        pub history_id: HistoryId,
        pub slug: String,
        pub profile_id: ProfileId,
        #[serde(deserialize_with = "Option::deserialize")]
        pub active_edition_id: Option<EditionId> => (required = true),
        pub last_edition_id: EditionId,
        #[serde(deserialize_with = "crate::wire::deserialize_version")]
        pub last_version: NonZeroU64 => (value_type = u64, minimum = 1),
        #[serde(deserialize_with = "Option::deserialize")]
        pub disabled_at_ms: Option<i64> => (required = true),
        #[serde(deserialize_with = "crate::wire::deserialize_nonneg_i64")]
        pub access_revision: u64,
        #[serde(deserialize_with = "Option::deserialize")]
        pub edition: Option<ProfileEdition> => (required = true),
    }
}

strict_struct! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct DisableProfileRequest {
        pub profile_id: ProfileId,
        pub edition_id: EditionId,
        #[serde(deserialize_with = "crate::wire::deserialize_nonneg_i64")]
        pub access_revision: u64,
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct DisableProfileResponse {
        pub hub_id: HubId,
        pub history_id: HistoryId,
        pub slug: String,
        pub profile_id: ProfileId,
        pub edition_id: EditionId,
        #[serde(deserialize_with = "crate::wire::deserialize_nonneg_i64")]
        pub access_revision: u64,
        pub disabled_at_ms: i64,
    }
}

impl ProfileEdition {
    pub fn composition(&self) -> ProfilePlanRequest {
        ProfilePlanRequest {
            discovery_mode: self.discovery_mode,
            ordered_bindings: self.ordered_bindings.clone(),
            dependencies: self.dependencies.clone(),
        }
    }

    /// Check whether this edition's `ProfilePlanRequest` wire composition fits
    /// within `limit` bytes without cloning `ordered_bindings` or `dependencies`.
    pub fn composition_fits_byte_limit(&self, limit: usize) -> bool {
        #[derive(serde::Serialize)]
        struct BorrowedComposition<'a> {
            discovery_mode: DiscoveryMode,
            ordered_bindings: &'a [PublicationBinding],
            dependencies: &'a PublicationDependencies,
        }
        crate::json_fits_byte_limit(
            &BorrowedComposition {
                discovery_mode: self.discovery_mode,
                ordered_bindings: &self.ordered_bindings,
                dependencies: &self.dependencies,
            },
            limit,
        )
    }

    pub fn is_normalized(&self) -> bool {
        is_normalized_composition(&self.ordered_bindings, &self.dependencies)
    }
}
