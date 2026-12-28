//! Administrative preparation and explicit testing of fixed managed revisions.

use std::{fmt, num::NonZeroU64};

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::{
    AccountId, AccountKind, AccountSecretPayload, ExecutionId, ExecutionState, ExecutionSummary,
    HistoryId, HubId, InvokeKind, NodeId, OutputBudget, PrincipalId, RequestId, RequestKey,
    ResultAccess, StoredResult, ToolAnnotations, ToolDefinition, ToolId, ToolSpec, ValidationError,
    wire::{
        BoundedJsonError, deserialize_object_forbidding_tag, encode_json, strict_enum,
        strict_struct,
    },
};

pub const MAX_API_BODY_BYTES: usize = 256 * 1024;

/// Bound the allocation before encoding, including for bodies containing secrets.
pub fn encode_api_body(value: &impl Serialize) -> Result<Zeroizing<Vec<u8>>, ValidationError> {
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

strict_enum! {
    tag = "kind", decode = object,
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum AccountExpected {
        Absent {},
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
        pub secret: AccountSecretPayload,
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct SharedAccount {
        pub slug: String,
        pub account_id: AccountId,
        pub kind: AccountKind,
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

strict_struct! {
    #[derive(Clone, PartialEq)]
    pub struct ToolCandidate {
        #[serde(deserialize_with = "managed")]
        pub definition: ToolDefinition,
        #[serde(deserialize_with = "crate::strict_json::deserialize_arguments")]
        pub example: Map<String, Value> => (value_type = std::collections::BTreeMap<String, Value>),
        #[serde(default, deserialize_with = "crate::wire::deserialize_present", skip_serializing_if = "Option::is_none")]
        pub pinned_node_ids: Option<Vec<NodeId>> => (nullable = false, min_items = 1, max_items = 64),
        #[serde(default, deserialize_with = "crate::wire::deserialize_present", skip_serializing_if = "Option::is_none")]
        pub account: Option<AccountPin> => (nullable = false),
    }
}

strict_enum! {
    tag = "kind", decode = object,
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ToolExpected {
        Absent {},
        Existing {
            tool_id: ToolId,
            #[serde(deserialize_with = "crate::wire::deserialize_version")]
            last_version: NonZeroU64 => (value_type = u64, minimum = 1),
        },
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ToolPins {
        pub node_ids: Vec<NodeId> => (min_items = 1, max_items = 64),
        #[serde(default, deserialize_with = "crate::wire::deserialize_present", skip_serializing_if = "Option::is_none")]
        pub account: Option<AccountPin> => (nullable = false),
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
        pub max_output_bytes: u32 => (maximum = 1_048_576),
        pub output_budget: OutputBudget,
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq)]
    pub struct ToolPutRequest {
        pub candidate: ToolCandidate,
        pub expected: ToolExpected,
        pub pins: ToolPins,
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

impl fmt::Debug for ToolCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ToolCandidate")
            .field("kind", &self.definition.kind())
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
