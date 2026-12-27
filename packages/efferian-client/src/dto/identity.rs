use std::collections::BTreeSet;

use efferian_protocol::{
    Capability, EnrollmentId, HistoryId, HubId, Limit, NodeId, PlatformOs, PrincipalId,
    PrincipalKind, SecretString, TokenId, UpstreamId,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{Outcome, PageQuery, present};
use crate::{ApiToken, EnrollmentToken, NodeToken};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct OwnIdentity {
    pub principal: Principal,
    pub token_scope: CurrentTokenScope,
    pub owned_agents: Vec<OwnedAgent>,
    pub caller_bound_upstreams: Vec<CallerBoundUpstream>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentTokenScope {
    pub token_id: TokenId,
    pub label: String,
    pub max_capability: Option<Capability>,
    #[serde(default, with = "efferian_protocol::token_limits")]
    pub limits: Option<Vec<Limit>>,
    pub withhold_sensitive: bool,
    pub expires_at_ms: Option<i64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct OwnedAgent {
    pub principal_id: PrincipalId,
    pub name: String,
    pub disabled_at_ms: Option<i64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CallerBoundUpstream {
    pub upstream_id: UpstreamId,
    pub slug: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Principal {
    pub principal_id: PrincipalId,
    pub name: String,
    pub kind: PrincipalKind,
    pub owner_principal_id: Option<PrincipalId>,
    pub managed_by_principal_id: Option<PrincipalId>,
    pub inherit_owner_bindings: bool,
    pub is_orchestrator: bool,
    pub allowed_node_tags: BTreeSet<String>,
    pub observe_executions: bool,
    pub disabled_at_ms: Option<i64>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// A principal parent field that distinguishes server defaults from an explicit
/// absence of a parent.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ParentField {
    #[default]
    Absent,
    Null,
    Value(PrincipalId),
}

impl ParentField {
    fn is_absent(&self) -> bool {
        *self == Self::Absent
    }
}

impl Serialize for ParentField {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Value(value) => value.serialize(serializer),
            Self::Null => serializer.serialize_none(),
            Self::Absent => Err(serde::ser::Error::custom(
                "absent parent field must be omitted",
            )),
        }
    }
}

impl<'de> Deserialize<'de> for ParentField {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Option::deserialize(deserializer).map(|value| value.map_or(Self::Null, Self::Value))
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalPut {
    /// Administrators must specify a kind. A Member or orchestrator can omit it
    /// to create an agent.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub kind: Option<PrincipalKind>,
    #[serde(default, skip_serializing_if = "ParentField::is_absent")]
    pub owner_principal_id: ParentField,
    #[serde(default, skip_serializing_if = "ParentField::is_absent")]
    pub managed_by_principal_id: ParentField,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub inherit_owner_bindings: Option<bool>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub is_orchestrator: Option<bool>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub allowed_node_tags: Option<Vec<String>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub observe_executions: Option<bool>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PrincipalPutResponse {
    pub outcome: Outcome,
    pub principal: Principal,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct NodeSummary {
    pub node_id: NodeId,
    pub name: String,
    pub tags: Vec<String>,
    pub managed_by_principal_id: Option<PrincipalId>,
    pub revoked_at_ms: Option<i64>,
    pub platform_os: Option<PlatformOs>,
    pub platform_arch: Option<String>,
    pub allowed_cwd_roots: Vec<String>,
    pub max_concurrent_executions: Option<u32>,
    pub last_connected_at_ms: Option<i64>,
    pub last_disconnected_at_ms: Option<i64>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub live_status: NodeLiveStatus,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeLiveStatus {
    Offline,
    Syncing,
    Ready,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MintEnrollment {
    pub target_node_name: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub tags: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<i64>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MintReenrollment {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<i64>,
}

/// A one-time enrollment credential. Expose it explicitly when handing it to a node.
#[derive(Debug, Deserialize)]
pub struct EnrollmentIssued {
    pub enrollment_id: EnrollmentId,
    pub hub_id: HubId,
    pub history_id: HistoryId,
    #[serde(deserialize_with = "enrollment_token")]
    pub enrollment_token: EnrollmentToken,
    pub expires_at_ms: i64,
}

/// The credential for a node after a successful enrollment exchange.
#[derive(Debug, Deserialize)]
pub struct EnrollmentExchanged {
    pub hub_id: HubId,
    pub history_id: HistoryId,
    pub node_id: NodeId,
    #[serde(deserialize_with = "node_token")]
    pub node_token: NodeToken,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct SubjectPageQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<PrincipalId>,
    #[serde(flatten)]
    pub page: PageQuery,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TokenMetadata {
    pub token_id: TokenId,
    pub principal_id: PrincipalId,
    pub label: String,
    pub max_capability: Option<Capability>,
    #[serde(default, with = "efferian_protocol::token_limits")]
    pub limits: Option<Vec<Limit>>,
    pub withhold_sensitive: bool,
    pub created_at_ms: i64,
    pub expires_at_ms: Option<i64>,
    pub revoked_at_ms: Option<i64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MintToken {
    pub principal_id: PrincipalId,
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_capability: Option<Capability>,
    /// Omit for no additional filter, or send an empty list to exclude all targets.
    /// The Hub rejects nonempty limits until target assignments are available.
    #[serde(
        default,
        with = "efferian_protocol::token_limits",
        skip_serializing_if = "Option::is_none"
    )]
    pub limits: Option<Vec<Limit>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub withhold_sensitive: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
}

/// An API credential returned at creation time. Later reads return metadata only.
#[derive(Debug, Deserialize)]
pub struct MintedToken {
    pub token_id: TokenId,
    #[serde(deserialize_with = "api_token")]
    pub token: ApiToken,
}

fn enrollment_token<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<EnrollmentToken, D::Error> {
    EnrollmentToken::from_secret(SecretString::deserialize(deserializer)?)
        .map_err(serde::de::Error::custom)
}

fn node_token<'de, D: Deserializer<'de>>(deserializer: D) -> Result<NodeToken, D::Error> {
    NodeToken::from_secret(SecretString::deserialize(deserializer)?)
        .map_err(serde::de::Error::custom)
}

fn api_token<'de, D: Deserializer<'de>>(deserializer: D) -> Result<ApiToken, D::Error> {
    ApiToken::from_secret(SecretString::deserialize(deserializer)?)
        .map_err(serde::de::Error::custom)
}
