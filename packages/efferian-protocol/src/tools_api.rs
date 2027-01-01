//! Administrative preparation of exact revisions and explicit testing on Nodes.

use std::{fmt, num::NonZeroU64};

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

use crate::{
    AccountId, AccountKind, AccountSecretPayload, ExecutionId, ExecutionState, ExecutionSummary,
    HistoryId, HubId, InvokeKind, NodeId, OutputBudget, PrincipalId, RequestId, RequestKey,
    ResultAccess, StoredResult, ToolAnnotations, ToolDefinition, ToolId, ToolSpec,
    UpstreamAccountMode, UpstreamId, ValidationError, ZeroizingBytes,
    wire::{
        BoundedJsonError, deserialize_object_forbidding_tag, deserialize_object_requiring_tag,
        encode_json, strict_enum, strict_struct,
    },
};

pub const MAX_API_BODY_BYTES: usize = 256 * 1024;

/// Bound the allocation before encoding, including for bodies containing secrets.
pub fn encode_api_body(value: &impl Serialize) -> Result<ZeroizingBytes, ValidationError> {
    encode_json(value, MAX_API_BODY_BYTES).map_err(|error| match error {
        BoundedJsonError::TooLarge => ValidationError::BodyLimit,
        BoundedJsonError::Serialization => ValidationError::InvalidJson,
    })
}

crate::wire::string_enum! {
    /// The outcome of a conditional write, or its prediction in a plan.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
    pub enum Outcome {
        Created => "created",
        Updated => "updated",
        Unchanged => "unchanged",
    }
}

fn deserialize_managed_spec<'de, D: Deserializer<'de>>(d: D) -> Result<ToolSpec, D::Error> {
    deserialize_object_forbidding_tag(d, "kind", "upstream_ref", "expected a managed tool")
}

fn managed<'de, D: Deserializer<'de>>(d: D) -> Result<ToolDefinition, D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ManagedDefinition {
        #[serde(default, deserialize_with = "crate::wire::deserialize_present")]
        description: Option<String>,
        #[serde(
            default,
            deserialize_with = "crate::strict_json::deserialize_optional_value"
        )]
        input_schema: Option<Value>,
        #[serde(default, deserialize_with = "crate::wire::deserialize_present")]
        annotations: Option<ToolAnnotations>,
        #[serde(deserialize_with = "deserialize_managed_spec")]
        spec: ToolSpec,
    }

    let ManagedDefinition {
        description,
        input_schema,
        annotations,
        spec,
    } = crate::wire::deserialize_object(d)?;
    Ok(ToolDefinition {
        description,
        input_schema,
        annotations,
        spec,
    })
}

fn deserialize_upstream_spec<'de, D: Deserializer<'de>>(d: D) -> Result<ToolSpec, D::Error> {
    deserialize_object_requiring_tag(
        d,
        "kind",
        "upstream_ref",
        "expected an upstream reference tool",
    )
}

fn upstream<'de, D: Deserializer<'de>>(d: D) -> Result<ToolDefinition, D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct UpstreamDefinition {
        #[serde(default, deserialize_with = "crate::wire::deserialize_present")]
        description: Option<String>,
        #[serde(default, deserialize_with = "crate::wire::deserialize_present")]
        annotations: Option<ToolAnnotations>,
        #[serde(deserialize_with = "deserialize_upstream_spec")]
        spec: ToolSpec,
    }

    let UpstreamDefinition {
        description,
        annotations,
        spec,
    } = crate::wire::deserialize_object(d)?;
    Ok(ToolDefinition {
        description,
        input_schema: None,
        annotations,
        spec,
    })
}

strict_enum! {
    tag = "kind", decode = object,
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum AccountTarget {
        Managed,
        Upstream { upstream_id: UpstreamId },
    }
}

strict_enum! {
    tag = "kind", decode = object,
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum AccountExpected {
        Absent,
        Existing {
            account_id: AccountId,
            #[serde(deserialize_with = "crate::wire::deserialize_version")]
            secret_version: NonZeroU64 => (value_type = u64, minimum = 1),
        },
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct AccountPutRequest {
        pub expected: AccountExpected,
        pub target: AccountTarget,
        pub secret: AccountSecretPayload,
    }
}

impl AccountPutRequest {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if let AccountExpected::Existing { secret_version, .. } = self.expected
            && i64::try_from(secret_version.get()).is_err()
        {
            return Err(ValidationError::InvalidField("account secret version"));
        }
        self.secret.validate()?;
        if matches!(self.target, AccountTarget::Upstream { .. }) {
            let AccountSecretPayload::HttpAuth { auth } = &self.secret else {
                return Err(ValidationError::InvalidAccount);
            };
            crate::validate_upstream_mcp_auth_header_name(auth.header_name())?;
        }
        Ok(())
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct SharedAccount {
        pub slug: String,
        pub account_id: AccountId,
        pub kind: AccountKind,
        pub target: AccountTarget,
        #[serde(deserialize_with = "crate::wire::deserialize_version")]
        pub secret_version: NonZeroU64 => (value_type = u64, minimum = 1),
        pub available: bool,
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct AccountPutResponse {
        pub outcome: Outcome,
        pub account: SharedAccount,
    }
}

strict_struct! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct AccountPin {
        pub account_id: AccountId,
        pub kind: AccountKind,
        #[serde(deserialize_with = "crate::wire::deserialize_version")]
        pub secret_version: NonZeroU64 => (value_type = u64, minimum = 1),
    }
}

strict_enum! {
    tag = "kind", decode = object,
    #[derive(Clone, PartialEq)]
    pub enum ToolCandidate {
        Managed {
            #[serde(deserialize_with = "managed")]
            definition: ToolDefinition,
            #[serde(deserialize_with = "crate::strict_json::deserialize_arguments")]
            example: Map<String, Value> => (value_type = std::collections::BTreeMap<String, Value>),
            #[serde(default, deserialize_with = "crate::wire::deserialize_present", skip_serializing_if = "Option::is_none")]
            pinned_node_ids: Option<Vec<NodeId>> => (nullable = false, min_items = 1, max_items = 64),
            #[serde(default, deserialize_with = "crate::wire::deserialize_present", skip_serializing_if = "Option::is_none")]
            account: Option<AccountPin> => (nullable = false),
        },
        Upstream {
            #[serde(deserialize_with = "upstream")]
            definition: ToolDefinition,
            contract_digest: String => (pattern = "^[0-9a-f]{64}$"),
            #[serde(default, deserialize_with = "crate::wire::deserialize_present", skip_serializing_if = "Option::is_none")]
            account: Option<AccountPin> => (nullable = false),
        },
    }
}

strict_enum! {
    tag = "kind", decode = object,
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ToolExpected {
        Absent,
        Existing {
            tool_id: ToolId,
            #[serde(deserialize_with = "crate::wire::deserialize_version")]
            last_version: NonZeroU64 => (value_type = u64, minimum = 1),
        },
    }
}

strict_enum! {
    tag = "kind", decode = object,
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum ToolPins {
        Managed {
            node_ids: Vec<NodeId> => (min_items = 1, max_items = 64),
            #[serde(default, deserialize_with = "crate::wire::deserialize_present", skip_serializing_if = "Option::is_none")]
            account: Option<AccountPin> => (nullable = false),
        },
        Upstream {
            upstream_id: UpstreamId,
            contract_digest: String => (pattern = "^[0-9a-f]{64}$"),
            #[serde(default, deserialize_with = "crate::wire::deserialize_present", skip_serializing_if = "Option::is_none")]
            account: Option<AccountPin> => (nullable = false),
        },
    }
}

strict_enum! {
    tag = "kind", decode = object,
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum ToolSummary {
        Managed {
            max_output_bytes: u32 => (maximum = 1_048_576),
            output_budget: OutputBudget,
        },
        Upstream {
            tool_name: String => (min_length = 1, max_length = 128, pattern = "^(?!\\.{1,2}$)[a-zA-Z0-9._-]+$"),
            account_mode: UpstreamAccountMode,
            context_approved: bool,
        },
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq)]
    pub struct ToolPlanRequest {
        pub candidate: ToolCandidate,
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ToolPlan {
        pub slug: String,
        pub expected: ToolExpected,
        pub pins: ToolPins,
        #[serde(deserialize_with = "crate::wire::deserialize_version")]
        pub proposed_version: NonZeroU64 => (value_type = u64, minimum = 1),
        pub change: Outcome,
        pub definition_digest: String => (pattern = "^[0-9a-f]{64}$"),
        pub runtime_ms: u64 => (minimum = 1, maximum = 86_400_000),
        pub summary: ToolSummary,
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq)]
    pub struct ToolPutRequest {
        pub candidate: ToolCandidate,
        pub expected: ToolExpected,
        pub pins: ToolPins,
        #[serde(deserialize_with = "crate::wire::deserialize_version")]
        pub proposed_version: NonZeroU64 => (value_type = u64, minimum = 1),
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ToolPutResponse {
        pub outcome: Outcome,
        pub slug: String,
        pub tool_id: ToolId,
        #[serde(deserialize_with = "crate::wire::deserialize_version")]
        pub tool_version: NonZeroU64 => (value_type = u64, minimum = 1),
        pub definition_digest: String => (pattern = "^[0-9a-f]{64}$"),
        pub pins: ToolPins,
    }
}

strict_struct! {
    #[derive(Clone, PartialEq)]
    pub struct ToolTestRequest {
        pub hub_id: HubId,
        pub history_id: HistoryId,
        pub caller_principal_id: PrincipalId,
        pub request_id: RequestId,
        pub tool_id: ToolId,
        #[serde(deserialize_with = "crate::wire::deserialize_version")]
        pub tool_version: NonZeroU64 => (value_type = u64, minimum = 1),
        pub definition_digest: String => (pattern = "^[0-9a-f]{64}$"),
        pub node_id: NodeId,
        #[serde(default, deserialize_with = "crate::wire::deserialize_present", skip_serializing_if = "Option::is_none")]
        pub account: Option<AccountPin> => (nullable = false),
        #[serde(deserialize_with = "crate::strict_json::deserialize_arguments")]
        pub arguments: Map<String, Value> => (value_type = std::collections::BTreeMap<String, Value>),
        #[serde(default, deserialize_with = "crate::wire::deserialize_present", skip_serializing_if = "Option::is_none")]
        pub wait_ms: Option<u32> => (nullable = false, maximum = 25_000),
    }
}

impl SharedAccount {
    pub fn pin(&self) -> AccountPin {
        AccountPin {
            account_id: self.account_id,
            kind: self.kind,
            secret_version: self.secret_version,
        }
    }
}

impl ToolCandidate {
    pub const fn definition(&self) -> &ToolDefinition {
        match self {
            Self::Managed { definition, .. } | Self::Upstream { definition, .. } => definition,
        }
    }

    pub const fn account(&self) -> Option<AccountPin> {
        match self {
            Self::Managed { account, .. } | Self::Upstream { account, .. } => *account,
        }
    }
}

impl ToolPins {
    pub const fn account(&self) -> Option<AccountPin> {
        match self {
            Self::Managed { account, .. } | Self::Upstream { account, .. } => *account,
        }
    }

    /// Rebuild the managed definition from its local source and reviewed target
    /// set. A deployment can narrow a fixed set, but cannot add targets to it.
    pub fn fixed_digest(
        &self,
        definition: &ToolDefinition,
        explicit: Option<&[NodeId]>,
    ) -> Result<String, ValidationError> {
        let invalid = ValidationError::InvalidField("fixed target nodes");
        let Self::Managed { node_ids, account } = self else {
            return Err(invalid);
        };
        if !(1..=crate::MAX_FIXED_TARGET_NODES).contains(&node_ids.len())
            || !node_ids.windows(2).all(|pair| pair[0] < pair[1])
            || explicit.is_some_and(|ids| {
                ids.len() != node_ids.len() || !node_ids.iter().all(|id| ids.contains(id))
            })
        {
            return Err(invalid);
        }
        if let crate::TargetSelector::Fixed { node_ids: allowed } =
            definition.spec.target_selector().ok_or(invalid)?
            && ((explicit.is_none() && node_ids.len() != allowed.len())
                || !node_ids.iter().all(|id| allowed.contains(id)))
        {
            return Err(invalid);
        }
        // A local source has no resolved account ID. An already resolved
        // definition must agree with the pin before we hash it.
        let account_id = account.map(|pin| pin.account_id);
        if definition
            .spec
            .account_id()
            .is_some_and(|id| Some(id) != account_id)
            || account.is_some_and(|pin| Some(pin.kind) != definition.spec.expected_account_kind())
        {
            return Err(ValidationError::InvalidAccount);
        }
        let mut fixed = definition.clone();
        fixed
            .spec
            .set_target_selector(crate::TargetSelector::Fixed {
                node_ids: node_ids.clone(),
            })?;
        fixed.spec.set_account_id(account_id)?;
        let value = serde_json::to_value(fixed).map_err(|_| ValidationError::InvalidJson)?;
        crate::canonical_json_sha256(&value).map_err(|_| ValidationError::InvalidJson)
    }
}

impl ToolExpected {
    /// A plan predicts a single version. A retry of that plan may report
    /// unchanged at the predicted version even if the original plan was a write.
    pub fn predicts(self, change: Outcome, version: NonZeroU64) -> bool {
        if i64::try_from(version.get()).is_err() {
            return false;
        }
        match (self, change) {
            (Self::Absent, Outcome::Created) => version == NonZeroU64::MIN,
            (Self::Existing { last_version, .. }, Outcome::Unchanged) => last_version == version,
            (Self::Existing { last_version, .. }, Outcome::Updated) => {
                last_version.checked_add(1) == Some(version)
            }
            _ => false,
        }
    }
}

impl fmt::Debug for ToolCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ToolCandidate")
            .field("kind", &self.definition().kind())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for ToolTestRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ToolTestRequest")
            .field("request_key", &self.request_key())
            .finish_non_exhaustive()
    }
}

impl ToolTestRequest {
    pub const fn request_key(&self) -> RequestKey {
        RequestKey {
            origin_history_id: self.history_id,
            caller_principal_id: self.caller_principal_id,
            request_id: self.request_id,
        }
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq)]
    pub struct ExecutionDetail {
        pub hub_id: HubId,
        pub history_id: HistoryId,
        pub origin_history_id: HistoryId,
        pub caller_principal_id: PrincipalId,
        pub request_id: RequestId,
        pub execution_id: ExecutionId,
        pub invoke_kind: InvokeKind,
        pub tool_id: ToolId,
        #[serde(deserialize_with = "crate::wire::deserialize_version")]
        pub tool_version: NonZeroU64 => (value_type = u64, minimum = 1),
        pub definition_digest: String => (pattern = "^[0-9a-f]{64}$"),
        pub public_name: String,
        pub node_id: NodeId,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub account_id: Option<AccountId>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub account_kind: Option<AccountKind>,
        #[serde(
            default,
            deserialize_with = "crate::wire::deserialize_optional_version",
            skip_serializing_if = "Option::is_none"
        )]
        pub credential_version: Option<NonZeroU64> => (value_type = Option<u64>, minimum = 1),
        pub runtime_ms: u64 => (minimum = 1, maximum = 86_400_000),
        pub max_output_bytes: u32 => (maximum = 1_048_576),
        pub output_budget: OutputBudget,
        #[serde(deserialize_with = "crate::wire::deserialize_nonneg_i64")]
        pub revision: u64,
        pub state: ExecutionState,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub error_code: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub effect_may_have_occurred: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub cancel_requested_at_ms: Option<i64>,
        pub summary: ExecutionSummary,
        pub access: ResultAccess,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub payload: Option<StoredResult>,
        pub preview_truncated: bool,
    }
}
