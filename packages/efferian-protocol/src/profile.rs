use std::{collections::BTreeSet, num::NonZeroU64};

use crate::{
    AccountId, DiscoveryMode, EditionId, ExecutionMode, HistoryId, HubId, ProfileId, ToolId,
    UpstreamId, ValidationError,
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
    pub enum ProfileTarget {
        CreateIfAbsent {},
        Existing { profile_id: ProfileId },
    }
}

strict_enum! {
    tag = "kind",
    decode = object,
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum EditionBase {
        Absent {},
        Edition { edition_id: EditionId },
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct StaticAccountDependency {
        pub account_id: AccountId,
        pub secret_version: NonZeroU64 => (value_type = u64, minimum = 1),
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct UpstreamContractDependency {
        pub upstream_id: UpstreamId,
        pub contract_digest: String,
    }
}

strict_struct! {
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct PublicationDependencies {
        #[serde(default)]
        pub static_accounts: Vec<StaticAccountDependency>,
        #[serde(default)]
        pub selected_upstreams: Vec<UpstreamContractDependency>,
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PublicationBinding {
        pub public_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description_override: Option<String>,
        #[serde(default)]
        pub curated_featured: bool,
        pub execution_mode: ExecutionMode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub inline_wait_ms: Option<u32> => (maximum = 25_000),
        pub tool_id: ToolId,
        pub tool_version: NonZeroU64 => (value_type = u64, minimum = 1),
        pub definition_digest: String,
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Publication {
        pub hub_id: HubId,
        pub history_id: HistoryId,
        pub slug: String,
        pub profile: ProfileTarget,
        pub base: EditionBase,
        pub access_revision: u64,
        pub discovery_mode: DiscoveryMode,
        pub ordered_bindings: Vec<PublicationBinding>,
        pub dependencies: PublicationDependencies,
    }
}

impl Publication {
    /// Check the plan's shape before looking up its base and dependencies.
    pub fn validate_shape(&self) -> Result<(), ValidationError> {
        validate_slug(&self.slug)?;
        if !matches!(
            (self.profile, self.base),
            (ProfileTarget::CreateIfAbsent {}, EditionBase::Absent {})
                | (ProfileTarget::Existing { .. }, EditionBase::Edition { .. })
        ) {
            return Err(ValidationError::InvalidField("publication base"));
        }
        validate_publication_bindings(&self.ordered_bindings)?;
        if self
            .dependencies
            .selected_upstreams
            .iter()
            .any(|entry| !is_sha256_hex(&entry.contract_digest))
        {
            return Err(ValidationError::InvalidField("upstream contract digest"));
        }
        Ok(())
    }
}

pub fn validate_publication_bindings(
    bindings: &[PublicationBinding],
) -> Result<(), ValidationError> {
    if bindings.len() > MAX_PROFILE_BINDINGS {
        return Err(ValidationError::InvalidField("profile bindings count"));
    }
    let mut names = BTreeSet::new();
    for binding in bindings {
        validate_public_tool_name(&binding.public_name)?;
        if !names.insert(&binding.public_name) {
            return Err(ValidationError::InvalidField("duplicate public tool name"));
        }
        if !is_sha256_hex(&binding.definition_digest) {
            return Err(ValidationError::InvalidField("tool definition digest"));
        }
        if let Some(wait) = binding.inline_wait_ms
            && (wait > MAX_WAIT_MS || binding.execution_mode == ExecutionMode::Async)
        {
            return Err(ValidationError::InvalidField("inline wait"));
        }
    }
    Ok(())
}
