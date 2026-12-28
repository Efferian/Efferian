mod resolve;
mod source;

pub use resolve::CheckedExample;

use crate::wire::strict_enum;

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::{
    AccountId, AccountKind, AccountSecretPayload, ArgBinding, EgressPolicy, EnvBinding,
    HttpBodyBinding, HttpMethod, IoMode, NodeId, OutputBudget, ToolKind, UpstreamAccountMode,
    UpstreamId, ValidationError,
    action::validate_runtime_structure,
    compute_input_schema_sha256,
    validate::*,
    wire::{BoundedJsonError, bounded_json_len, strict_struct},
};

pub const MAX_TOOL_DEFINITION_BYTES: usize = 256 * 1024;
pub const MAX_FIXED_TARGET_NODES: usize = 64;
pub const DEFAULT_UPSTREAM_HARD_TIMEOUT_MS: u64 = 300_000;

strict_enum! {
    tag = "kind",
    decode = object,
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum TargetSelector {
        Fixed { node_ids: Vec<NodeId> => (min_items = 1, max_items = 64) },
        Tag { tag: String => (pattern = "^[a-z0-9][a-z0-9._-]{0,63}$") },
    }
}

impl TargetSelector {
    pub fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::Fixed { node_ids } => {
                if !(1..=MAX_FIXED_TARGET_NODES).contains(&node_ids.len())
                    || node_ids.iter().collect::<BTreeSet<_>>().len() != node_ids.len()
                {
                    return Err(ValidationError::InvalidField("fixed target nodes"));
                }
                Ok(())
            }
            Self::Tag { tag } => validate_node_tag(tag),
        }
    }
}

strict_struct! {
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct ToolAnnotations {
        #[serde(default, deserialize_with = "crate::wire::deserialize_present", skip_serializing_if = "Option::is_none")]
        pub title: Option<String> => (nullable = false),
        #[serde(default, deserialize_with = "crate::wire::deserialize_present", skip_serializing_if = "Option::is_none")]
        pub read_only_hint: Option<bool> => (nullable = false),
        #[serde(default, deserialize_with = "crate::wire::deserialize_present", skip_serializing_if = "Option::is_none")]
        pub destructive_hint: Option<bool> => (nullable = false),
        #[serde(default, deserialize_with = "crate::wire::deserialize_present", skip_serializing_if = "Option::is_none")]
        pub idempotent_hint: Option<bool> => (nullable = false),
        #[serde(default, deserialize_with = "crate::wire::deserialize_present", skip_serializing_if = "Option::is_none")]
        pub open_world_hint: Option<bool> => (nullable = false),
    }
}

strict_struct! {
    #[derive(Clone, Debug, PartialEq)]
    pub struct ToolDefinition {
        #[serde(default, deserialize_with = "crate::wire::deserialize_present", skip_serializing_if = "Option::is_none")]
        pub description: Option<String> => (nullable = false),
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "crate::strict_json::deserialize_optional_value")]
        pub input_schema: Option<Value>,
        #[serde(default, deserialize_with = "crate::wire::deserialize_present", skip_serializing_if = "Option::is_none")]
        pub annotations: Option<ToolAnnotations> => (nullable = false),
        pub spec: ToolSpec,
    }
}

strict_enum! {
    tag = "kind",
    decode = object,
    #[derive(Clone, Debug, PartialEq)]
    pub enum ToolSpec {
        Command {
            program: String,
            io: IoMode,
            args: Vec<ArgBinding>,
            cwd: String,
            #[serde(deserialize_with = "crate::wire::deserialize_unique_map")]
            env: BTreeMap<String, EnvBinding>,
            #[serde(default, deserialize_with = "crate::wire::deserialize_present", skip_serializing_if = "Option::is_none")]
            account_id: Option<AccountId> => (nullable = false),
            target_selector: TargetSelector,
            runtime_ms: u64 => (minimum = 1, maximum = 86_400_000),
            max_output_bytes: u32 => (maximum = 1_048_576),
        },
        Script {
            interpreter: String,
            code: String,
            io: IoMode,
            args: Vec<ArgBinding>,
            cwd: String,
            #[serde(deserialize_with = "crate::wire::deserialize_unique_map")]
            env: BTreeMap<String, EnvBinding>,
            #[serde(default, deserialize_with = "crate::wire::deserialize_present", skip_serializing_if = "Option::is_none")]
            account_id: Option<AccountId> => (nullable = false),
            target_selector: TargetSelector,
            runtime_ms: u64 => (minimum = 1, maximum = 86_400_000),
            max_output_bytes: u32 => (maximum = 1_048_576),
        },
        Http {
            method: HttpMethod,
            base_url: String,
            path_segments: Vec<ArgBinding>,
            #[serde(deserialize_with = "crate::wire::deserialize_unique_map")]
            query: BTreeMap<String, ArgBinding>,
            #[serde(deserialize_with = "crate::wire::deserialize_unique_map")]
            headers: BTreeMap<String, ArgBinding>,
            #[serde(default, deserialize_with = "crate::wire::deserialize_present", skip_serializing_if = "Option::is_none")]
            body: Option<HttpBodyBinding> => (nullable = false),
            #[serde(default, deserialize_with = "crate::wire::deserialize_present", skip_serializing_if = "Option::is_none")]
            account_id: Option<AccountId> => (nullable = false),
            target_selector: TargetSelector,
            runtime_ms: u64 => (minimum = 1, maximum = 86_400_000),
            max_output_bytes: u32 => (maximum = 1_048_576),
        },
        Ssh {
            host: String,
            port: u16 => (minimum = 1, maximum = 65_535),
            user: String,
            command: String,
            args: Vec<ArgBinding>,
            known_hosts_file: String,
            #[serde(default, deserialize_with = "crate::wire::deserialize_present", skip_serializing_if = "Option::is_none")]
            account_id: Option<AccountId> => (nullable = false),
            #[serde(default, deserialize_with = "crate::wire::deserialize_present", skip_serializing_if = "Option::is_none")]
            identity_file: Option<String> => (nullable = false),
            target_selector: TargetSelector,
            runtime_ms: u64 => (minimum = 1, maximum = 86_400_000),
            max_output_bytes: u32 => (maximum = 1_048_576),
        },
        UpstreamRef {
            upstream_id: UpstreamId,
            upstream_tool_name: String,
            account_mode: UpstreamAccountMode,
            #[serde(skip_serializing_if = "Option::is_none")]
            shared_account_id: Option<AccountId>,
            runtime_ms: u64 => (minimum = 1, maximum = 86_400_000),
        },
    }
}

impl ToolSpec {
    pub const fn io_mode(&self) -> Option<IoMode> {
        match self {
            Self::Command { io, .. } | Self::Script { io, .. } => Some(*io),
            Self::Http { .. } | Self::Ssh { .. } | Self::UpstreamRef { .. } => None,
        }
    }

    pub const fn expected_account_kind(&self) -> Option<AccountKind> {
        match self {
            Self::Command { .. } | Self::Script { .. } => Some(AccountKind::SecretKv),
            Self::Http { .. } => Some(AccountKind::HttpAuth),
            Self::Ssh { .. } => Some(AccountKind::SshKey),
            Self::UpstreamRef { .. } => None,
        }
    }

    pub fn output_budget(&self) -> Option<OutputBudget> {
        self.max_output_bytes()
            .map(|total| OutputBudget::for_tool(self.kind(), self.io_mode(), total))
    }

    pub const fn account_id(&self) -> Option<AccountId> {
        match self {
            Self::Command { account_id, .. }
            | Self::Script { account_id, .. }
            | Self::Http { account_id, .. }
            | Self::Ssh { account_id, .. } => *account_id,
            Self::UpstreamRef {
                shared_account_id, ..
            } => *shared_account_id,
        }
    }

    pub fn set_account_id(&mut self, id: Option<AccountId>) -> Result<(), ValidationError> {
        match self {
            Self::Command { account_id, .. }
            | Self::Script { account_id, .. }
            | Self::Http { account_id, .. }
            | Self::Ssh { account_id, .. } => *account_id = id,
            Self::UpstreamRef { .. } => {
                return Err(ValidationError::InvalidField("managed tool kind"));
            }
        }
        Ok(())
    }

    pub fn set_target_selector(&mut self, selector: TargetSelector) -> Result<(), ValidationError> {
        match self {
            Self::Command {
                target_selector, ..
            }
            | Self::Script {
                target_selector, ..
            }
            | Self::Http {
                target_selector, ..
            }
            | Self::Ssh {
                target_selector, ..
            } => *target_selector = selector,
            Self::UpstreamRef { .. } => {
                return Err(ValidationError::InvalidField("managed tool kind"));
            }
        }
        Ok(())
    }

    pub const fn kind(&self) -> ToolKind {
        match self {
            Self::Command { .. } => ToolKind::Command,
            Self::Script { .. } => ToolKind::Script,
            Self::Http { .. } => ToolKind::Http,
            Self::Ssh { .. } => ToolKind::Ssh,
            Self::UpstreamRef { .. } => ToolKind::UpstreamRef,
        }
    }

    pub const fn target_selector(&self) -> Option<&TargetSelector> {
        match self {
            Self::Command {
                target_selector, ..
            }
            | Self::Script {
                target_selector, ..
            }
            | Self::Http {
                target_selector, ..
            }
            | Self::Ssh {
                target_selector, ..
            } => Some(target_selector),
            Self::UpstreamRef { .. } => None,
        }
    }

    pub const fn runtime_ms(&self) -> u64 {
        match self {
            Self::Command { runtime_ms, .. }
            | Self::Script { runtime_ms, .. }
            | Self::Http { runtime_ms, .. }
            | Self::Ssh { runtime_ms, .. }
            | Self::UpstreamRef { runtime_ms, .. } => *runtime_ms,
        }
    }

    pub const fn max_output_bytes(&self) -> Option<u32> {
        match self {
            Self::Command {
                max_output_bytes, ..
            }
            | Self::Script {
                max_output_bytes, ..
            }
            | Self::Http {
                max_output_bytes, ..
            }
            | Self::Ssh {
                max_output_bytes, ..
            } => Some(*max_output_bytes),
            Self::UpstreamRef { .. } => None,
        }
    }
}

/// The authoritative discovery metadata for one exact upstream tool.
#[derive(Clone, Debug, PartialEq)]
pub struct DiscoveredUpstreamTool {
    pub upstream_id: UpstreamId,
    pub tool_name: String,
    pub description: Option<String>,
    pub input_schema: Value,
    pub annotations: Option<ToolAnnotations>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ToolRevisionDefinition {
    pub definition: ToolDefinition,
    pub input_schema_sha256: String,
}

/// An account selected by the launcher after authorization and opened by its vault.
#[derive(Clone, Copy, Debug)]
pub struct ManagedAccount<'a> {
    pub account_id: AccountId,
    pub upstream_id: Option<UpstreamId>,
    pub payload: &'a AccountSecretPayload,
}

fn validate_definition_size(definition: &impl serde::Serialize) -> Result<(), ValidationError> {
    bounded_json_len(MAX_TOOL_DEFINITION_BYTES, |writer| {
        serde_json::to_writer(writer, definition)
    })
    .map_err(|error| match error {
        BoundedJsonError::TooLarge => ValidationError::DefinitionLimit,
        BoundedJsonError::Serialization => ValidationError::InvalidJson,
    })?;
    Ok(())
}

impl ToolDefinition {
    pub const fn kind(&self) -> ToolKind {
        self.spec.kind()
    }

    /// Validate an authored definition. Upstream schema snapshots are created by freeze_revision.
    pub fn validate(
        &self,
        max_runtime_ms: u64,
        upstream_hard_timeout_ms: u64,
        policy: &EgressPolicy,
    ) -> Result<(), ValidationError> {
        self.validate_with_summary(max_runtime_ms, upstream_hard_timeout_ms, policy)
            .map(drop)
    }

    /// Validate an authored definition and return the validated
    /// [`InputSchemaSummary`] for managed tools without re-analyzing the schema.
    pub fn validate_with_summary(
        &self,
        max_runtime_ms: u64,
        upstream_hard_timeout_ms: u64,
        policy: &EgressPolicy,
    ) -> Result<Option<InputSchemaSummary>, ValidationError> {
        let summary = self.validate_structure_with_summary()?;
        let limit = if self.kind() == ToolKind::UpstreamRef {
            max_runtime_ms.min(upstream_hard_timeout_ms)
        } else {
            max_runtime_ms
        };
        if self.spec.runtime_ms() > limit {
            return Err(ValidationError::RuntimeLimit);
        }
        if let ToolSpec::Http {
            base_url,
            account_id,
            ..
        } = &self.spec
        {
            validate_http_base_url(base_url, policy, account_id.is_some())?;
        }
        Ok(summary)
    }

    /// Check an authored definition's policy-independent requirements. The Hub
    /// checks its runtime limits and egress policy when accepting the definition.
    pub fn validate_structure(&self) -> Result<(), ValidationError> {
        self.validate_structure_with_summary().map(drop)
    }

    fn validate_structure_with_summary(
        &self,
    ) -> Result<Option<InputSchemaSummary>, ValidationError> {
        let ToolSpec::UpstreamRef {
            upstream_tool_name,
            account_mode,
            shared_account_id,
            runtime_ms,
            ..
        } = &self.spec
        else {
            return self
                .validate_source_with_summary(self.spec.account_id().is_some())
                .map(Some)
                .map_err(|issue| issue.error);
        };
        validate_definition_size(self)?;
        validate_runtime_structure(*runtime_ms, 0)?;
        if self.input_schema.is_some() {
            return Err(ValidationError::InvalidField(
                "authored upstream input schema",
            ));
        }
        if upstream_tool_name.trim().is_empty()
            || upstream_tool_name
                .bytes()
                .any(|byte| byte.is_ascii_control())
        {
            return Err(ValidationError::InvalidField("upstream tool name"));
        }
        if (*account_mode == UpstreamAccountMode::SharedAccount) != shared_account_id.is_some() {
            return Err(ValidationError::InvalidAccount);
        }
        Ok(None)
    }

    /// Snapshot the schema used by this revision and hash the exact stored value.
    pub fn freeze_revision(
        &self,
        discovered: Option<&DiscoveredUpstreamTool>,
        max_runtime_ms: u64,
        upstream_hard_timeout_ms: u64,
        policy: &EgressPolicy,
    ) -> Result<ToolRevisionDefinition, ValidationError> {
        self.validate(max_runtime_ms, upstream_hard_timeout_ms, policy)?;
        let mut definition = self.clone();
        if let ToolSpec::UpstreamRef {
            upstream_id,
            upstream_tool_name,
            ..
        } = &self.spec
        {
            let discovered = discovered
                .filter(|tool| {
                    tool.upstream_id == *upstream_id && tool.tool_name == *upstream_tool_name
                })
                .ok_or(ValidationError::MissingUpstreamTool)?;
            if !discovered.input_schema.is_object() {
                return Err(ValidationError::InvalidField("discovered input schema"));
            }
            validate_input_schema_structure(&discovered.input_schema)?;
            // Measure the authored object plus precisely the fields discovery supplies
            // before allocating owned copies of any upstream-controlled material.
            #[derive(serde::Serialize)]
            struct Snapshot<'a> {
                #[serde(flatten)]
                authored: &'a ToolDefinition,
                input_schema: &'a Value,
                #[serde(skip_serializing_if = "Option::is_none")]
                description: Option<&'a str>,
                #[serde(skip_serializing_if = "Option::is_none")]
                annotations: Option<&'a ToolAnnotations>,
            }
            let snapshot = Snapshot {
                authored: self,
                input_schema: &discovered.input_schema,
                description: discovered
                    .description
                    .as_deref()
                    .filter(|_| self.description.is_none()),
                annotations: discovered
                    .annotations
                    .as_ref()
                    .filter(|_| self.annotations.is_none()),
            };
            validate_definition_size(&snapshot)?;
            definition.input_schema = Some(snapshot.input_schema.clone());
            if let Some(description) = snapshot.description {
                definition.description = Some(description.to_owned());
            }
            if let Some(annotations) = snapshot.annotations {
                definition.annotations = Some(annotations.clone());
            }
        }
        let schema = definition
            .input_schema
            .as_ref()
            .ok_or(ValidationError::InvalidField("input schema"))?;
        let input_schema_sha256 =
            compute_input_schema_sha256(schema).map_err(|_| ValidationError::InvalidJson)?;
        Ok(ToolRevisionDefinition {
            definition,
            input_schema_sha256,
        })
    }
}
