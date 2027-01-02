use efferian_protocol::{EditionId, ProfileId};

use super::*;

pub(crate) enum InvokeResource {
    Profile {
        profile_id: ProfileId,
        edition_id: EditionId,
    },
    ToolTest {
        tool_id: ToolId,
        tool_version: NonZeroU64,
    },
}

pub(crate) struct InvokeWrite {
    pub key: RequestKey,
    pub token: TokenId,
    pub resource: InvokeResource,
    pub public_name: String,
    pub target: Target,
    pub node_epoch: Option<u64>,
    pub binding_ref: Option<String>,
    pub arguments: serde_json::Map<String, serde_json::Value>,
    pub credential: Option<(AccountId, NonZeroU64)>,
    pub deadline_at_ms: i64,
}

impl super::super::StorageHandle {
    pub(crate) async fn invoke(
        &self,
        request: InvokeWrite,
    ) -> Result<InvokeOutcome, WriteError<InvokeWriteError>> {
        let arguments = PreparedArgumentsDigest::new(&request.arguments)
            .map_err(|error| WriteError::Domain(InvokeWriteError::Digest(error)))?;
        let work_bytes = request
            .public_name
            .len()
            .saturating_add(request.binding_ref.as_ref().map_or(0, String::len));
        let hub_id = *self.hub_id();
        let generation = self
            .admission_generation()
            .ok_or(StorageError::AdmissionClosed)?;
        self.execute_invocation(generation, work_bytes, move |tx, permit| {
            let profile;
            let invocation = match request.resource {
                InvokeResource::Profile {
                    profile_id,
                    edition_id,
                } => {
                    profile = InvokeRequest {
                        hub_id,
                        history_id: request.key.origin_history_id,
                        caller_principal_id: request.key.caller_principal_id,
                        request_id: request.key.request_id,
                        profile_id,
                        edition_id,
                        public_name: request.public_name,
                        target: request.target,
                        binding_ref: request.binding_ref,
                        arguments: Default::default(),
                        wait_ms: None,
                    };
                    Invocation::Profile(&profile)
                }
                InvokeResource::ToolTest {
                    tool_id,
                    tool_version,
                } => Invocation::ToolTest {
                    key: request.key,
                    tool_id,
                    tool_version,
                    public_name: &request.public_name,
                    target: request.target,
                    binding_ref: request.binding_ref.as_deref(),
                },
            };
            tx.insert_execution(
                permit,
                request.key.caller_principal_id,
                NewExecutionWrite {
                    execution_id: ExecutionId::new(),
                    invocation,
                    token: request.token,
                    arguments: &arguments,
                    node_epoch: request.node_epoch,
                    credential: request.credential,
                    deadline_at_ms: request.deadline_at_ms,
                },
            )
        })
        .await
    }
}
