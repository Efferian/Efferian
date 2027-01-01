use std::num::NonZeroU64;

use crate::{
    AccountId, EditionId, ExecutionId, HistoryId, HubId, NodeId, PrincipalId, ProfileId, RequestId,
    ToolId, UpstreamId,
    wire::{strict_enum, strict_struct},
};

macro_rules! wire_enum {
    ($($definition:tt)*) => {
        crate::wire::string_enum! {
            #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
            #[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
            $($definition)*
        }
    };
}

wire_enum! {
    pub enum PrincipalKind {
        Admin => "admin",
        Member => "member",
        Agent => "agent",
        Service => "service",
    }
}

wire_enum! {
    #[derive(PartialOrd, Ord)]
    pub enum Capability {
        Discover => "discover",
        Invoke => "invoke",
        Admin => "admin",
    }
}

strict_enum! {
    tag = "kind",
    decode = object,
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ExchangeEnrollment {
        New,
        Rotate { expected_node_id: NodeId },
    }
}

wire_enum! {
    pub enum HubMode {
        Live => "live",
        Snapshot => "snapshot",
        Recovery => "recovery",
    }
}

impl HubMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Snapshot => "snapshot",
            Self::Recovery => "recovery",
        }
    }
}

impl std::str::FromStr for HubMode {
    type Err = crate::ValidationError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        crate::wire::parse_tag(value).map_err(|_| crate::ValidationError::InvalidField("Hub mode"))
    }
}

strict_enum! {
    tag = "kind",
    decode = object,
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Target {
        Node { node_id: NodeId },
        Upstream { upstream_id: UpstreamId },
    }
}

strict_enum! {
    tag = "kind",
    decode = object,
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum EditionSelector {
        Edition { edition_id: EditionId },
        Follow,
    }
}

wire_enum! {
    #[derive(PartialOrd, Ord)]
    pub enum AccessCapability {
        Discover => "discover",
        Invoke => "invoke",
    }
}

strict_struct! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct Limit {
        pub profile_id: ProfileId,
        pub edition: EditionSelector,
        pub target: Target,
        pub capability: AccessCapability,
    }
}

strict_enum! {
    tag = "kind",
    decode = object,
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum GrantEntry {
        Admin,
        Limit { limit: Limit },
    }
}

strict_struct! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct Grant {
        pub principal_id: PrincipalId,
        pub entry: GrantEntry,
    }
}

pub const MAX_TOKEN_LIMITS: usize = 256;

wire_enum! {
    pub enum DiscoveryMode {
        Full => "full",
        Curated => "curated",
        Search => "search",
    }
}

wire_enum! {
    #[derive(Default)]
    pub enum ExecutionMode {
        #[default] Auto => "auto",
        Async => "async",
    }
}

wire_enum! {
    pub enum InvokeKind {
        Profile => "profile",
        ToolTest => "tool_test",
    }
}

wire_enum! {
    pub enum ExecutorKind {
        Node => "node",
        Upstream => "upstream",
    }
}

wire_enum! {
    pub enum PlatformOs {
        Linux => "linux",
        Macos => "macos",
    }
}

wire_enum! {
    pub enum AccountVisibility {
        Private => "private",
        Shared => "shared",
    }
}

wire_enum! {
    pub enum AccountKind {
        HttpAuth => "http_auth",
        SshKey => "ssh_key",
        SecretKv => "secret_kv",
    }
}

wire_enum! {
    pub enum UpstreamAccountMode {
        None => "none",
        SharedAccount => "shared_account",
        CallerBound => "caller_bound",
    }
}

wire_enum! {
    pub enum AccountNotBoundReason {
        MissingBinding => "missing_binding",
        OwnerDisabled => "owner_disabled",
        InheritDisabled => "inherit_disabled",
    }
}

wire_enum! {
    pub enum ToolKind {
        Command => "command",
        Script => "script",
        Http => "http",
        Ssh => "ssh",
        UpstreamRef => "upstream_ref",
    }
}

impl ToolKind {
    /// Account kind used by tools of this family whenever an account is bound.
    pub const fn expected_account_kind(self) -> AccountKind {
        match self {
            Self::Command | Self::Script => AccountKind::SecretKv,
            Self::Http | Self::UpstreamRef => AccountKind::HttpAuth,
            Self::Ssh => AccountKind::SshKey,
        }
    }
}

wire_enum! {
    pub enum IoMode {
        Text => "text",
        Json => "json",
    }
}

wire_enum! {
    pub enum HttpMethod {
        Get => "GET",
        Post => "POST",
        Put => "PUT",
        Patch => "PATCH",
        Delete => "DELETE",
        Head => "HEAD",
    }
}

wire_enum! {
    pub enum ExecutionState {
        Accepted => "accepted",
        Running => "running",
        Succeeded => "succeeded",
        Failed => "failed",
        Cancelled => "cancelled",
        TimedOut => "timed_out",
        Unknown => "unknown",
    }
}

impl ExecutionState {
    pub const fn is_terminal(self) -> bool {
        !matches!(self, Self::Accepted | Self::Running)
    }
}

wire_enum! {
    pub enum TerminalExecutionState {
        Succeeded => "succeeded",
        Failed => "failed",
        Cancelled => "cancelled",
        TimedOut => "timed_out",
        Unknown => "unknown",
    }
}

impl From<TerminalExecutionState> for ExecutionState {
    fn from(state: TerminalExecutionState) -> Self {
        match state {
            TerminalExecutionState::Succeeded => Self::Succeeded,
            TerminalExecutionState::Failed => Self::Failed,
            TerminalExecutionState::Cancelled => Self::Cancelled,
            TerminalExecutionState::TimedOut => Self::TimedOut,
            TerminalExecutionState::Unknown => Self::Unknown,
        }
    }
}

wire_enum! {
    pub enum OutputLossReason {
        RamCap => "ram_cap",
        NodeRestarted => "node_restarted",
    }
}

wire_enum! {
    /// Loss recorded by the Hub, including eviction after delivery.
    pub enum ResultLossReason {
        RamCap => "ram_cap",
        NodeRestarted => "node_restarted",
        StoragePressure => "storage_pressure",
    }
}

impl From<OutputLossReason> for ResultLossReason {
    fn from(value: OutputLossReason) -> Self {
        match value {
            OutputLossReason::RamCap => Self::RamCap,
            OutputLossReason::NodeRestarted => Self::NodeRestarted,
        }
    }
}

wire_enum! {
    pub enum AggregateType {
        Execution => "execution",
        Node => "node",
        Profile => "profile",
        Principal => "principal",
        Token => "token",
    }
}

strict_struct! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct RequestKey {
        pub origin_history_id: HistoryId,
        pub caller_principal_id: PrincipalId,
        pub request_id: RequestId,
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq)]
    pub struct InvokeRequest {
        pub hub_id: HubId,
        pub history_id: HistoryId,
        pub caller_principal_id: PrincipalId,
        pub request_id: RequestId,
        pub profile_id: ProfileId,
        pub edition_id: EditionId,
        pub public_name: String,
        pub target: Target,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub binding_ref: Option<String>,
        #[serde(default)]
        pub arguments: serde_json::Map<String, serde_json::Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub wait_ms: Option<u64>,
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ExecutionFact {
        pub execution_id: ExecutionId,
        pub request_key: RequestKey,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub owner_at_accept: Option<PrincipalId>,
        pub invoke_kind: InvokeKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile_id: Option<ProfileId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub edition_id: Option<EditionId>,
        pub public_name: String,
        pub tool_id: ToolId,
        #[serde(deserialize_with = "crate::wire::deserialize_version")]
        pub tool_version: NonZeroU64 => (value_type = u64, minimum = 1),
        pub target: Target,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub account_id: Option<AccountId>,
        #[serde(default, deserialize_with = "crate::wire::deserialize_optional_version", skip_serializing_if = "Option::is_none")]
        pub credential_version: Option<NonZeroU64> => (value_type = Option<u64>, minimum = 1),
    }
}

wire_enum! {
    pub enum ResultStatus {
        Available => "available",
        Expired => "expired",
        Lost => "lost",
        None => "none",
    }
}

wire_enum! {
    pub enum ResultAccess {
        Available => "available",
        Withheld => "withheld",
        Expired => "expired",
        Lost => "lost",
        None => "none",
    }
}

impl InvokeRequest {
    pub const fn request_key(&self) -> RequestKey {
        RequestKey {
            origin_history_id: self.history_id,
            caller_principal_id: self.caller_principal_id,
            request_id: self.request_id,
        }
    }
}
