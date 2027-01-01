//! Only a selected method enters an immutable revision. The catalog and its
//! observation time are independent of the method's contract.

use std::borrow::Cow;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use super::{
    MAX_TOOL_DEFINITION_BYTES, ToolAnnotations, ToolDefinition, ToolSpec, validate_definition_size,
};
use crate::{
    CanonicalHasher, EgressPolicy, MAX_JSON_DEPTH, TargetSelector, ToolKind, ToolValidationError,
    UpstreamId, ValidationError, canonical_json_bytes, compute_input_schema_sha256,
    digest::SortedJson, mcp_headers, summarize_input_schema, validate_upstream_tool_name,
    validation_error::at, wire::strict_struct,
};

fn object<'de, D: Deserializer<'de>>(d: D) -> Result<Value, D::Error> {
    let value = crate::deserialize_strict_json(d)?;
    if !value.is_object() {
        return Err(serde::de::Error::custom("expected a JSON object"));
    }
    Ok(value)
}

fn optional_object<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    object(d).map(Some)
}

#[derive(Serialize)]
struct CanonicalContract<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    annotations: Option<SortedJson<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<&'a str>,
    input_schema: SortedJson<'a>,
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    output_schema: Option<SortedJson<'a>>,
}

strict_struct! {
    /// The exact upstream contract, before local description and annotation overrides.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct DiscoveredUpstreamTool {
        pub name: String => (min_length = 1, max_length = 128, pattern = "^(?!\\.{1,2}$)[a-zA-Z0-9._-]+$"),
        #[serde(default, deserialize_with = "crate::wire::deserialize_present", skip_serializing_if = "Option::is_none")]
        pub description: Option<String> => (nullable = false),
        #[serde(deserialize_with = "object")]
        pub input_schema: Value => (value_type = Object),
        #[serde(default, deserialize_with = "optional_object", skip_serializing_if = "Option::is_none")]
        pub output_schema: Option<Value> => (value_type = Option<Object>, nullable = false),
        #[serde(default, deserialize_with = "optional_object", skip_serializing_if = "Option::is_none")]
        pub annotations: Option<Value> => (value_type = Option<Object>, nullable = false),
    }
}

impl DiscoveredUpstreamTool {
    /// Check the discovery envelope without interpreting every provider's
    /// schemas as a runnable definition. Only selected methods are compiled.
    pub fn validate_shape(&self) -> Result<(), ValidationError> {
        validate_upstream_tool_name(&self.name)?;
        for (value, field) in [
            (Some(&self.input_schema), "discovered input schema"),
            (self.output_schema.as_ref(), "discovered output schema"),
            (self.annotations.as_ref(), "discovered annotations"),
        ] {
            if let Some(value) = value
                && (!value.is_object() || !crate::strict_json::within_depth(value, MAX_JSON_DEPTH))
            {
                return Err(ValidationError::InvalidField(field));
            }
        }
        mcp_headers::validate(&self.input_schema)?;
        self.hints().map(drop)
    }

    fn canonical_contract(&self) -> CanonicalContract<'_> {
        let Self {
            name,
            description,
            input_schema,
            output_schema,
            annotations,
        } = self;
        CanonicalContract {
            annotations: annotations.as_ref().map(SortedJson),
            description: description.as_deref(),
            input_schema: SortedJson(input_schema),
            name,
            output_schema: output_schema.as_ref().map(SortedJson),
        }
    }

    /// Encode the canonical JSON contract directly as UTF-8 without cloning schema ASTs.
    pub fn canonical_json_string(&self) -> Result<String, ValidationError> {
        serde_json::to_string(&self.canonical_contract()).map_err(|_| ValidationError::InvalidJson)
    }

    pub fn contract_digest(&self) -> Result<String, ValidationError> {
        let canonical = self.canonical_contract();
        let mut hasher = CanonicalHasher::new();
        hasher
            .update_serialized(&canonical)
            .map_err(|_| ValidationError::InvalidJson)?;
        Ok(hasher.finish())
    }

    /// Keep extension members in the contract. Only known MCP annotations
    /// have a typed counterpart in the effective tool.
    fn hints(&self) -> Result<Option<ToolAnnotations>, ValidationError> {
        let Some(raw) = &self.annotations else {
            return Ok(None);
        };
        let invalid = ValidationError::InvalidField("discovered annotations");
        let flag = |name| {
            raw.get(name)
                .map(|v| v.as_bool().ok_or(invalid))
                .transpose()
        };
        Ok(Some(ToolAnnotations {
            title: raw
                .get("title")
                .map(|v| v.as_str().map(str::to_owned).ok_or(invalid))
                .transpose()?,
            read_only_hint: flag("readOnlyHint")?,
            destructive_hint: flag("destructiveHint")?,
            idempotent_hint: flag("idempotentHint")?,
            open_world_hint: flag("openWorldHint")?,
        }))
    }
}

/// A managed revision is its fixed ToolDefinition. For an upstream reference,
/// store each schema once and preserve raw metadata even under an override.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FrozenUpstream<'a> {
    spec: Cow<'a, ToolSpec>,
    upstream: Cow<'a, DiscoveredUpstreamTool>,
    contract_digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<Cow<'a, str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    annotations: Option<Cow<'a, ToolAnnotations>>,
}

impl<'a> FrozenUpstream<'a> {
    fn from_parts(
        definition: &'a ToolDefinition,
        upstream: &'a DiscoveredUpstreamTool,
        contract_digest: String,
    ) -> Result<Self, ValidationError> {
        let hints = upstream.hints()?;
        Ok(Self {
            spec: Cow::Borrowed(&definition.spec),
            upstream: Cow::Borrowed(upstream),
            contract_digest,
            description: definition
                .description
                .as_deref()
                .filter(|text| Some(*text) != upstream.description.as_deref())
                .map(Cow::Borrowed),
            annotations: definition
                .annotations
                .as_ref()
                .filter(|annotations| Some(*annotations) != hints.as_ref())
                .map(Cow::Borrowed),
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ToolRevisionDefinition {
    definition: ToolDefinition,
    input_schema_sha256: String,
    upstream: Option<(DiscoveredUpstreamTool, String)>,
}

impl ToolDefinition {
    /// Resolve the selected method against a snapshot from exactly this
    /// upstream. The Hub compiles both schemas offline before accepting it.
    pub fn freeze_revision(
        &self,
        discovered: Option<(UpstreamId, &DiscoveredUpstreamTool)>,
        max_runtime_ms: u64,
        upstream_hard_timeout_ms: u64,
        policy: &EgressPolicy,
    ) -> Result<ToolRevisionDefinition, ToolValidationError> {
        if matches!(self.spec, ToolSpec::UpstreamRef { .. }) {
            self.validate_upstream_authored(max_runtime_ms, upstream_hard_timeout_ms)?;
        } else {
            self.validate_source_with_summary(self.spec.account_id().is_some())?;
            let Some(TargetSelector::Fixed { node_ids }) = self.spec.target_selector() else {
                return Err(ToolValidationError::new(
                    "/spec/target_selector",
                    ValidationError::InvalidField("fixed target nodes"),
                ));
            };
            if !node_ids.windows(2).all(|pair| pair[0] < pair[1]) {
                return Err(ToolValidationError::new(
                    "/spec/target_selector/node_ids",
                    ValidationError::InvalidField("target node order"),
                ));
            }
            self.validate_live_policy(max_runtime_ms, upstream_hard_timeout_ms, policy)
                .map_err(|error| {
                    let path = if error == ValidationError::RuntimeLimit {
                        "/spec/runtime_ms"
                    } else {
                        "/spec/base_url"
                    };
                    ToolValidationError::new(path, error)
                })?;
        }
        let upstream = match (&self.spec, discovered) {
            (
                ToolSpec::UpstreamRef {
                    upstream_id,
                    upstream_tool_name,
                    ..
                },
                Some((id, tool)),
            ) if *upstream_id == id && *upstream_tool_name == tool.name => {
                tool.validate_shape().map_err(at("/upstream"))?;
                let contract_digest = tool.contract_digest().map_err(at("/upstream"))?;
                let snapshot = FrozenUpstream::from_parts(self, tool, contract_digest.clone())
                    .map_err(at(""))?;
                validate_definition_size(&snapshot).map_err(at(""))?;
                // Only report which provider schema failed. Its property
                // names are external input, outside the authored definition.
                summarize_input_schema(&tool.input_schema)
                    .map_err(|issue| ToolValidationError::new("/input_schema", issue.error))?;
                if let Some(output) = &tool.output_schema {
                    summarize_input_schema(output).map_err(|_| {
                        ToolValidationError::new(
                            "/output_schema",
                            ValidationError::InvalidField("output schema"),
                        )
                    })?;
                }
                Some((tool.clone(), contract_digest))
            }
            (ToolSpec::UpstreamRef { .. }, _) | (_, Some(_)) => {
                return Err(ToolValidationError::new(
                    "/spec",
                    ValidationError::MissingUpstreamTool,
                ));
            }
            (_, None) => None,
        };
        ToolRevisionDefinition::new(self.clone(), upstream).map_err(at(""))
    }
}

impl ToolRevisionDefinition {
    fn new(
        mut definition: ToolDefinition,
        mut upstream: Option<(DiscoveredUpstreamTool, String)>,
    ) -> Result<Self, ValidationError> {
        if let Some((tool, _)) = &mut upstream {
            crate::strict_json::normalize_zero_numbers(&mut tool.input_schema);
            if let Some(output) = &mut tool.output_schema {
                crate::strict_json::normalize_zero_numbers(output);
            }
            if let Some(annotations) = &mut tool.annotations {
                crate::strict_json::normalize_zero_numbers(annotations);
            }
            definition.input_schema = Some(tool.input_schema.clone());
            if definition.description.is_none() {
                definition.description.clone_from(&tool.description);
            }
            if definition.annotations.is_none() {
                definition.annotations = tool.hints()?;
            }
        } else if let Some(schema) = &mut definition.input_schema {
            crate::strict_json::normalize_zero_numbers(schema);
        }
        if let ToolSpec::Http {
            body: Some(crate::HttpBodyBinding::LiteralJson { value }),
            ..
        } = &mut definition.spec
        {
            crate::strict_json::normalize_zero_numbers(value);
        }
        let schema = definition
            .input_schema
            .as_ref()
            .ok_or(ValidationError::InvalidField("input schema"))?;
        let input_schema_sha256 =
            compute_input_schema_sha256(schema).map_err(|_| ValidationError::InvalidJson)?;
        Ok(Self {
            definition,
            input_schema_sha256,
            upstream,
        })
    }

    pub fn definition(&self) -> &ToolDefinition {
        &self.definition
    }

    pub fn input_schema_sha256(&self) -> &str {
        &self.input_schema_sha256
    }

    pub fn upstream(&self) -> Option<&DiscoveredUpstreamTool> {
        self.upstream.as_ref().map(|(tool, _)| tool)
    }

    /// Verified upstream contract digest for `UpstreamRef` revisions, or `None`
    /// for managed tools.
    pub fn contract_digest(&self) -> Option<&str> {
        self.upstream.as_ref().map(|(_, digest)| digest.as_str())
    }

    fn canonical_value(&self) -> Result<serde_json::Value, ValidationError> {
        let value = match &self.upstream {
            Some((tool, digest)) => serde_json::to_value(FrozenUpstream::from_parts(
                &self.definition,
                tool,
                digest.clone(),
            )?),
            None => serde_json::to_value(&self.definition),
        };
        value.map_err(|_| ValidationError::InvalidJson)
    }

    /// The bytes hashed at stage are exactly the bytes kept in SQLite.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ValidationError> {
        let value = self.canonical_value()?;
        let bytes = canonical_json_bytes(&value).map_err(|_| ValidationError::InvalidJson)?;
        if bytes.len() > MAX_TOOL_DEFINITION_BYTES {
            return Err(ValidationError::DefinitionLimit);
        }
        if crate::first_lossy_json_number_offset(&bytes).is_some() {
            return Err(ValidationError::InvalidJson);
        }
        Ok(bytes)
    }

    /// Lowercase SHA-256 of the canonical stored definition bytes.
    pub fn definition_digest(&self) -> Result<String, ValidationError> {
        Ok(crate::sha256_hex(&self.canonical_bytes()?))
    }

    /// Read one immutable definition independent of the current upstream
    /// catalog. The caller still checks its row's hashes, IDs and live policy.
    pub fn decode(bytes: &[u8], kind: ToolKind) -> Result<Self, ValidationError> {
        if bytes.len() > MAX_TOOL_DEFINITION_BYTES {
            return Err(ValidationError::DefinitionLimit);
        }
        let invalid = ValidationError::InvalidJson;
        if crate::first_lossy_json_number_offset(bytes).is_some() {
            return Err(invalid);
        }
        let revision = if kind == ToolKind::UpstreamRef {
            let stored: FrozenUpstream<'_> = serde_json::from_slice(bytes).map_err(|_| invalid)?;
            if !matches!(stored.spec.as_ref(), ToolSpec::UpstreamRef { upstream_tool_name, .. }
                if *upstream_tool_name == stored.upstream.name)
            {
                return Err(ValidationError::MissingUpstreamTool);
            }
            stored.upstream.validate_shape()?;
            if stored
                .upstream
                .input_schema
                .get("type")
                .and_then(Value::as_str)
                != Some("object")
                || stored
                    .upstream
                    .output_schema
                    .as_ref()
                    .is_some_and(|s| s.get("type").and_then(Value::as_str) != Some("object"))
            {
                return Err(ValidationError::InvalidField("upstream schema"));
            }
            let computed = stored.upstream.contract_digest()?;
            if stored.contract_digest != computed {
                return Err(invalid);
            }
            let authored = ToolDefinition {
                spec: stored.spec.into_owned(),
                description: stored.description.map(Cow::into_owned),
                annotations: stored.annotations.map(Cow::into_owned),
                input_schema: None,
            };
            authored.validate_structure()?;
            Self::new(authored, Some((stored.upstream.into_owned(), computed)))?
        } else {
            let definition: ToolDefinition = serde_json::from_slice(bytes).map_err(|_| invalid)?;
            definition.validate_managed_structure()?;
            let Some(crate::TargetSelector::Fixed { node_ids }) = definition.spec.target_selector()
            else {
                return Err(ValidationError::InvalidField("fixed target nodes"));
            };
            if !node_ids.windows(2).all(|pair| pair[0] < pair[1]) {
                return Err(ValidationError::InvalidField("target node order"));
            }
            Self::new(definition, None)?
        };
        // Re-encoding checks the embedded contract digest and excludes
        // alternative representations of the same immutable definition.
        let value = revision.canonical_value()?;
        if revision.definition.kind() != kind
            || !crate::digest::canonical_json_matches(&value, bytes).map_err(|_| invalid)?
        {
            return Err(invalid);
        }
        Ok(revision)
    }
}
