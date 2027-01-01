//! Request and response types for the Hub API.

mod identity;
mod system;

pub use efferian_protocol::{
    AccessCapability, AccountExpected, AccountId, AccountKind, AccountPin, AccountPutRequest,
    AccountPutResponse, AccountSecretPayload, AccountTarget, ActorId, ArgBinding, BindingChange,
    BindingReview, BodyTruncationReason, Capability, DisableProfileRequest, DisableProfileResponse,
    DiscoveredUpstreamTool, DiscoveryMode, EditionId, EditionSelector, EnrollmentId, EnvBinding,
    Event, EventEnvelope, EventId, EventKind, EventStreamFrame, ExchangeEnrollment,
    ExecutionDetail, ExecutionEventPayload, ExecutionId, ExecutionMode, ExecutionState,
    ExecutionSummary, GrantId, GrantImpact, HistoryId, HttpAuthSecret, HttpBodyBinding, HttpMethod,
    HubId, HubMode, InvokeKind, IoMode, Limit, NodeId, Outcome, OutputBudget, PlatformOs,
    PrincipalId, PrincipalKind, ProblemDetails, ProfileDiff, ProfileEdition, ProfileExpected,
    ProfileId, ProfilePlan, ProfilePlanRequest, ProfileState, Publication, PublicationBinding,
    PublicationDependencies, PublishResponse, RegistrationMode, RequestId, ResultAccess,
    ResultLossReason, RevisionDetails, RevisionReview, SecretString, SharedAccount, SshKeyError,
    SsrfError, StaticAccountDependency, StoredResult, Target, TargetImpact, TargetSelector,
    TokenId, ToolAnnotations, ToolCandidate, ToolDefinition, ToolExpected, ToolId, ToolKind,
    ToolPins, ToolPlan, ToolPlanRequest, ToolPutRequest, ToolPutResponse, ToolSpec, ToolSummary,
    ToolTestRequest, ToolValidationError, TraceId, Upstream, UpstreamAccountMode, UpstreamContract,
    UpstreamContractDependency, UpstreamDetail, UpstreamDiscoverRequest, UpstreamExpected,
    UpstreamId, UpstreamPutRequest, UpstreamPutResponse, ValidationError,
};
pub use identity::*;
pub use system::*;

use efferian_protocol::PageCursor;
use serde::{Deserialize, Deserializer, Serialize};

/// A page returned by a list operation. Pass the cursor back unchanged with
/// the same filters to read the next page.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    #[serde(deserialize_with = "page_cursor")]
    pub next_cursor: Option<String>,
}

fn page_cursor<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    let cursor = Option::<String>::deserialize(deserializer)?;
    if let Some(value) = &cursor {
        PageCursor::parse(value).map_err(serde::de::Error::custom)?;
    }
    Ok(cursor)
}

/// Standard pagination parameters. An omitted limit uses the Hub's default.
#[derive(Clone, Debug, Default, Serialize)]
pub struct PageQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

/// Read execution metadata immediately by default. Request the output explicitly
/// and allow the Hub up to 25 seconds to wait for completion.
#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct ExecutionQuery {
    pub wait_ms: u32,
    pub sensitive: bool,
}

// A field can be omitted on the wire but reject explicit null when specified.
pub(crate) fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}
