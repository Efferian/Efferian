use efferian_protocol::{
    ExecutionId, ExecutionMode, ExecutionState, ExecutionSummary, ExecutorKind, InvokeKind, NodeId,
    OutputDiscardedReason, PrincipalId, ProfileId, RequestId, StoredResult, ToolAnnotations,
    ToolId, UpstreamId,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{PageQuery, present};

#[derive(Clone, Debug, Default, Serialize)]
pub struct ProfileToolQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub q: Option<String>,
    #[serde(flatten)]
    pub page: PageQuery,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DiscoveredProfileTool {
    pub public_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub execution_mode: ExecutionMode,
    pub curated_featured: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annotations: Option<ToolAnnotations>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DiscoveredProfileToolDetail {
    #[serde(flatten)]
    pub summary: DiscoveredProfileTool,
    pub input_schema: Map<String, Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed_node_id: Option<NodeId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub available_targets: Option<Vec<AvailableTarget>>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AvailableTarget {
    pub node_id: NodeId,
    pub name: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileInvokeRequest {
    pub public_name: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub arguments: Option<Map<String, Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<RequestId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wait_ms: Option<u32>,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ToolTestRequest {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub arguments: Option<Map<String, Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<RequestId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wait_ms: Option<u32>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ExecutionQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<ExecutionState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<PrincipalId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<ProfileId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_id: Option<NodeId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_id: Option<ToolId>,
    #[serde(flatten)]
    pub page: PageQuery,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ExecutionReadQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wait_ms: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sensitive: Option<bool>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ExecutionFields {
    pub execution_id: ExecutionId,
    pub request_id: RequestId,
    pub invoke_kind: InvokeKind,
    pub state: ExecutionState,
    pub caller_principal_id: PrincipalId,
    pub profile_id: Option<ProfileId>,
    pub profile_version: Option<u64>,
    pub tool_id: ToolId,
    pub tool_version: u64,
    pub public_name: String,
    pub executor_kind: ExecutorKind,
    pub node_id: Option<NodeId>,
    pub upstream_id: Option<UpstreamId>,
    pub result_truncated: bool,
    pub result_expired: bool,
    pub cancel_requested_at_ms: Option<i64>,
    pub created_at_ms: i64,
    pub started_at_ms: Option<i64>,
    pub finished_at_ms: Option<i64>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct SafeExecutionSummary {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effect_may_have_occurred: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_discarded_reason: Option<OutputDiscardedReason>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ExecutionMetadata {
    #[serde(flatten)]
    pub fields: ExecutionFields,
    pub summary: SafeExecutionSummary,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultAccess {
    NotRequested,
    Denied,
    Expired,
    Unavailable,
    Available,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ExecutionDetail {
    #[serde(flatten)]
    pub fields: ExecutionFields,
    pub summary: ExecutionSummary,
    pub result_access: ResultAccess,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<StoredResult>,
}

/// A completed execution (HTTP 200) or one still active (HTTP 202).
#[derive(Clone, Debug)]
pub enum Invocation {
    Finished(ExecutionDetail),
    Accepted(ExecutionMetadata),
}

/// The execution was already terminal (HTTP 200) or cancellation was requested
/// and may still be in progress (HTTP 202).
#[derive(Clone, Debug)]
pub enum Cancellation {
    Finished(ExecutionMetadata),
    Accepted(ExecutionMetadata),
}
