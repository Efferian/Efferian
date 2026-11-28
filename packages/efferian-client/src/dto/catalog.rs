use std::collections::BTreeMap;

use efferian_protocol::{
    AccountId, AccountKind, AccountSecretPayload, AccountVisibility, DiscoveryMode, PrincipalId,
    ProfileId, ProfileToolBinding, ToolAnnotations, ToolDefinition, ToolId, ToolKind, UpstreamId,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{Outcome, PageQuery, present};

/// Selects an account namespace. Omitted selectors use the Hub's caller defaults.
#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct AccountScope {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub visibility: Option<AccountVisibility>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<PrincipalId>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct AccountListQuery {
    #[serde(flatten)]
    pub scope: AccountScope,
    #[serde(flatten)]
    pub page: PageQuery,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AccountMetadata {
    pub account_id: AccountId,
    pub slug: String,
    pub owner_principal_id: PrincipalId,
    pub visibility: AccountVisibility,
    pub kind: AccountKind,
    pub upstream_id: Option<UpstreamId>,
    pub secret_version: u64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AccountPut {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_id: Option<UpstreamId>,
    pub secret: AccountSecretPayload,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AccountPutResponse {
    pub outcome: Outcome,
    pub account: AccountMetadata,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct AccountBindingQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<PrincipalId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_id: Option<UpstreamId>,
    #[serde(flatten)]
    pub page: PageQuery,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum AccountBindingPut {
    ById {
        account_id: AccountId,
    },
    BySlug {
        account_slug: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        visibility: Option<AccountVisibility>,
        #[serde(skip_serializing_if = "Option::is_none")]
        owner: Option<PrincipalId>,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AccountBindingMetadata {
    pub principal_id: PrincipalId,
    pub upstream_id: UpstreamId,
    pub upstream_slug: String,
    pub account_id: AccountId,
    pub account_slug: String,
    pub created_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AccountBindingPutResponse {
    pub outcome: Outcome,
    pub binding: AccountBindingMetadata,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct UpstreamSummary {
    pub upstream_id: UpstreamId,
    pub slug: String,
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub config_version: u64,
    pub discovered_at_ms: Option<i64>,
    pub discovered_tool_count: usize,
    pub disabled_at_ms: Option<i64>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct UpstreamDetail {
    #[serde(flatten)]
    pub summary: UpstreamSummary,
    pub discovered_tools: Vec<DiscoveredToolSummary>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PutUpstream {
    pub url: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub headers: Option<BTreeMap<String, String>>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PutUpstreamResponse {
    pub outcome: Outcome,
    pub upstream: UpstreamSummary,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum DiscoverSelection {
    ById {
        account_id: AccountId,
    },
    BySlug {
        account_slug: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        visibility: Option<AccountVisibility>,
    },
    /// Use the caller's bound account when available.
    Bound {},
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DiscoverResponse {
    pub upstream_id: UpstreamId,
    pub config_version: u64,
    pub discovered_at_ms: i64,
    pub discovered_tool_count: usize,
    pub tools: Vec<DiscoveredToolSummary>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DiscoveredToolSummary {
    pub tool_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub input_schema: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annotations: Option<ToolAnnotations>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ToolSummary {
    pub tool_id: ToolId,
    pub slug: String,
    pub kind: ToolKind,
    pub current_version: u64,
    pub input_schema_sha256: String,
    pub disabled_at_ms: Option<i64>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ToolDetail {
    #[serde(flatten)]
    pub summary: ToolSummary,
    pub definition: ToolDefinition,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ToolPutResponse {
    pub outcome: Outcome,
    pub tool: ToolDetail,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProfileSummary {
    pub profile_id: ProfileId,
    pub slug: String,
    pub discovery_mode: DiscoveryMode,
    pub published_version: u64,
    pub disabled_at_ms: Option<i64>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProfileDetail {
    #[serde(flatten)]
    pub summary: ProfileSummary,
    pub draft_bindings: Vec<ProfileToolBinding>,
    pub published_edition: Option<ProfileEditionSummary>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProfileEditionSummary {
    pub profile_id: ProfileId,
    pub version: u64,
    pub discovery_mode: DiscoveryMode,
    pub published_by: PrincipalId,
    pub published_at_ms: i64,
    pub disabled_at_ms: Option<i64>,
    pub bindings: Vec<ProfileToolBinding>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProfilePut {
    pub discovery_mode: DiscoveryMode,
    pub bindings: Vec<ProfileToolBinding>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProfilePutResponse {
    pub outcome: Outcome,
    pub profile: ProfileDetail,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PublishResponse {
    pub outcome: Outcome,
    pub edition: ProfileEditionSummary,
}
