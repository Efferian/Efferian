use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use efferian_client::{ParentField, ProfilePut, PutUpstream};
use efferian_platform::PrivateFs;
use efferian_protocol::{
    AccountId, AccountKind, AccountSecretPayload, AccountVisibility, Capability, DiscoveryMode,
    ExecutionMode, HttpAuthSecret, NodeId, PrincipalId, PrincipalKind, ProfileToolBinding,
    SecretString, TargetSelector, ToolAnnotations, ToolDefinition, ToolId, ToolSpec, UpstreamId,
    deserialize_object, validate_resource_name, validate_slug,
};
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};
use serde_saphyr::DuplicateKeyPolicy;
use zeroize::Zeroizing;

use crate::support::MAX_INPUT_BYTES;
use crate::{CliError, Result};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Manifest {
    #[serde(default)]
    pub principals: Vec<PrincipalInput>,
    #[serde(default)]
    pub upstreams: Vec<UpstreamInput>,
    #[serde(default)]
    pub accounts: Vec<AccountInput>,
    #[serde(default)]
    pub account_bindings: Vec<BindingInput>,
    #[serde(default)]
    pub tools: Vec<ToolInput>,
    #[serde(default)]
    pub profiles: Vec<ProfileInput>,
    #[serde(default)]
    pub grants: Vec<GrantInput>,
}

impl Manifest {
    pub(super) fn parse(bytes: &[u8]) -> Result<Self> {
        #[derive(Deserialize)]
        struct Object(#[serde(deserialize_with = "deserialize_object")] Manifest);

        let options = serde_saphyr::options! {
            with_snippet: false,
            strict_booleans: true,
            duplicate_keys: DuplicateKeyPolicy::Error,
        };
        serde_saphyr::from_slice_with_options::<Object>(bytes, options)
            .map(|doc| doc.0)
            .map_err(|error| {
                // Some serde errors quote invalid keys or values even without a snippet.
                let message = error.location().map_or_else(
                    || "invalid apply manifest".to_owned(),
                    |location| {
                        format!(
                            "invalid apply manifest at line {}, column {}",
                            location.line(),
                            location.column()
                        )
                    },
                );
                CliError::message(message)
            })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PrincipalInput {
    pub name: String,
    #[serde(default, deserialize_with = "specified")]
    pub kind: Option<PrincipalKind>,
    #[serde(default)]
    pub owner: ParentName,
    #[serde(default)]
    pub managed_by: ParentName,
    #[serde(default, deserialize_with = "specified")]
    pub inherit_owner_bindings: Option<bool>,
    #[serde(default, deserialize_with = "specified")]
    pub is_orchestrator: Option<bool>,
    #[serde(default, deserialize_with = "specified")]
    pub allowed_node_tags: Option<Vec<String>>,
    #[serde(default, deserialize_with = "specified")]
    pub observe_executions: Option<bool>,
}

fn specified<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

#[derive(Default)]
pub(super) enum ParentName {
    #[default]
    Absent,
    Null,
    Value(String),
}

impl<'de> Deserialize<'de> for ParentName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        Option::<String>::deserialize(deserializer).map(|name| name.map_or(Self::Null, Self::Value))
    }
}

impl ParentName {
    pub(super) fn name(&self) -> Option<&str> {
        match self {
            Self::Absent | Self::Null => None,
            Self::Value(name) => Some(name),
        }
    }

    pub(super) fn resolve(
        &self,
        lookup: impl FnOnce(&str) -> Result<PrincipalId>,
    ) -> Result<ParentField> {
        Ok(match self {
            Self::Absent => ParentField::Absent,
            Self::Null => ParentField::Null,
            Self::Value(name) => ParentField::Value(lookup(name)?),
        })
    }
}

pub(super) fn principal_order(principals: &[PrincipalInput]) -> Result<Vec<usize>> {
    let mut positions = BTreeMap::new();
    for (index, principal) in principals.iter().enumerate() {
        validate_resource_name(&principal.name)
            .map_err(|_| CliError::message("invalid principals[].name"))?;
        if positions.insert(principal.name.as_str(), index).is_some() {
            return Err(CliError::message(format!(
                "duplicate principal {}",
                principal.name
            )));
        }
    }
    let mut remaining = vec![0; principals.len()];
    let mut dependents = vec![Vec::new(); principals.len()];
    for (index, principal) in principals.iter().enumerate() {
        for name in [principal.owner.name(), principal.managed_by.name()]
            .into_iter()
            .flatten()
        {
            validate_resource_name(name)
                .map_err(|_| CliError::message("invalid principal parent name"))?;
            if let Some(&parent) = positions.get(name) {
                remaining[index] += 1;
                dependents[parent].push(index);
            }
        }
    }
    let mut ready: BTreeSet<_> = remaining
        .iter()
        .enumerate()
        .filter_map(|(index, &count)| (count == 0).then_some(index))
        .collect();
    let mut order = Vec::with_capacity(principals.len());
    while let Some(next) = ready.pop_first() {
        order.push(next);
        for &child in &dependents[next] {
            remaining[child] -= 1;
            if remaining[child] == 0 {
                ready.insert(child);
            }
        }
    }
    if order.len() != principals.len() {
        return Err(CliError::message(
            "cycle in principal owner or managed_by references",
        ));
    }
    Ok(order)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpstreamInput {
    pub slug: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub discover_account: Option<ScopedAccount>,
}

impl UpstreamInput {
    pub(super) fn request(&self) -> PutUpstream {
        PutUpstream {
            url: self.url.clone(),
            headers: (!self.headers.is_empty()).then(|| self.headers.clone()),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AccountInput {
    pub slug: String,
    pub visibility: Option<AccountVisibility>,
    pub owner: Option<String>,
    pub upstream: Option<String>,
    pub secret: AccountSecretPayload,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BindingInput {
    pub principal: BindingPrincipal,
    pub upstream: String,
    pub account: ScopedAccount,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AccountRef {
    pub slug: String,
    pub visibility: Option<AccountVisibility>,
    pub owner: Option<String>,
}

impl AccountRef {
    fn read<'de, D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct ReferenceVisitor;

        impl<'de> Visitor<'de> for ReferenceVisitor {
            type Value = AccountRef;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an account slug or scoped account reference")
            }

            fn visit_str<E: de::Error>(self, slug: &str) -> std::result::Result<AccountRef, E> {
                Ok(AccountRef {
                    slug: slug.to_owned(),
                    visibility: None,
                    owner: None,
                })
            }

            fn visit_map<M: MapAccess<'de>>(
                self,
                map: M,
            ) -> std::result::Result<AccountRef, M::Error> {
                AccountRef::deserialize(de::value::MapAccessDeserializer::new(map))
            }
        }
        deserializer.deserialize_any(ReferenceVisitor)
    }
}

#[derive(Deserialize)]
#[serde(transparent)]
pub(super) struct ScopedAccount(#[serde(deserialize_with = "AccountRef::read")] pub AccountRef);

pub(super) enum BindingPrincipal {
    Caller,
    Name(String),
}

impl BindingPrincipal {
    pub fn name<'a>(&'a self, caller: &'a str) -> &'a str {
        match self {
            Self::Caller => caller,
            Self::Name(name) => name,
        }
    }
}

impl<'de> Deserialize<'de> for BindingPrincipal {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct ReferenceVisitor;

        impl<'de> Visitor<'de> for ReferenceVisitor {
            type Value = BindingPrincipal;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a principal name, me, or a mapping with name")
            }

            fn visit_str<E: de::Error>(
                self,
                name: &str,
            ) -> std::result::Result<BindingPrincipal, E> {
                Ok(if name == "me" {
                    BindingPrincipal::Caller
                } else {
                    BindingPrincipal::Name(name.to_owned())
                })
            }

            fn visit_map<M: MapAccess<'de>>(
                self,
                map: M,
            ) -> std::result::Result<BindingPrincipal, M::Error> {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Named {
                    name: String,
                }
                let named = Named::deserialize(de::value::MapAccessDeserializer::new(map))?;
                Ok(BindingPrincipal::Name(named.name))
            }
        }

        deserializer.deserialize_any(ReferenceVisitor)
    }
}

pub(super) fn resolve_secret(
    input: AccountSecretPayload,
    source_dir: Option<&Path>,
) -> Result<AccountSecretPayload> {
    let result = match input {
        AccountSecretPayload::HttpAuth { auth } => AccountSecretPayload::HttpAuth {
            auth: match auth {
                HttpAuthSecret::Bearer { token } => HttpAuthSecret::Bearer {
                    token: read_secret(&token, source_dir)?,
                },
                HttpAuthSecret::Header { name, value } => HttpAuthSecret::Header {
                    name,
                    value: read_secret(&value, source_dir)?,
                },
                HttpAuthSecret::Basic { username, password } => HttpAuthSecret::Basic {
                    username,
                    password: read_secret(&password, source_dir)?,
                },
            },
        },
        AccountSecretPayload::SshKey { private_key_pem } => AccountSecretPayload::SshKey {
            private_key_pem: read_secret(&private_key_pem, source_dir)?,
        },
        AccountSecretPayload::SecretKv { mut entries } => {
            if !(1..=efferian_protocol::MAX_SECRET_KV_ENTRIES).contains(&entries.len()) {
                return Err(CliError::message("invalid secret entries count"));
            }
            // Key and value bytes alone are a lower bound on the final JSON body.
            let mut remaining = super::MAX_APPLY_PUT_BYTES;
            for (key, reference) in &mut entries {
                let value = read_secret(reference, source_dir)?;
                remaining = remaining
                    .checked_sub(key.len() + value.len())
                    .ok_or_else(|| CliError::message("serialized request exceeds 256 KiB"))?;
                *reference = value;
            }
            AccountSecretPayload::SecretKv { entries }
        }
    };
    result
        .validate()
        .map_err(|error| CliError::message(error.to_string()))?;
    Ok(result)
}

fn read_secret(reference: &SecretString, source_dir: Option<&Path>) -> Result<SecretString> {
    let reference = reference.expose_secret();
    let value = if let Some(name) = reference.strip_prefix("env:") {
        if name.is_empty() || name.contains(['=', '\0']) {
            return Err(CliError::message("invalid environment secret reference"));
        }
        std::env::var(name)
            .map_err(|_| CliError::message("environment secret is missing or is not UTF-8"))?
    } else if let Some(path) = reference
        .strip_prefix("file:")
        .filter(|path| !path.is_empty())
    {
        let path = Path::new(path);
        let path = if path.is_absolute() {
            path.to_owned()
        } else {
            source_dir
                .ok_or_else(|| {
                    CliError::message("file secret paths must be absolute for stdin manifests")
                })?
                .join(path)
        };
        let bytes = Zeroizing::new(
            PrivateFs::read_private_file(&path, MAX_INPUT_BYTES).map_err(|_| {
                CliError::message("could not read secret file with private permissions")
            })?,
        );
        std::str::from_utf8(&bytes)
            .map_err(|_| CliError::message("secret file must be UTF-8"))?
            .to_owned()
    } else {
        return Err(CliError::message(
            "expected an env:NAME or file:PATH secret reference",
        ));
    };
    let secret = SecretString::new(value);
    if secret.len() > MAX_INPUT_BYTES as usize {
        return Err(CliError::message("secret exceeds 256 KiB"));
    }
    Ok(secret)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ToolInput {
    pub slug: String,
    description: Option<String>,
    #[serde(default, deserialize_with = "specified")]
    input_schema: Option<Value>,
    annotations: Option<ToolAnnotations>,
    spec: Map<String, Value>,
}

pub(super) struct ToolDraft {
    pub slug: String,
    pub definition: ToolDefinition,
    pub upstream: Option<String>,
    pub account: Option<String>,
}

impl ToolInput {
    pub(super) fn prepare(mut self) -> Result<ToolDraft> {
        validate_slug(&self.slug).map_err(|_| CliError::message("invalid tools[].slug"))?;
        let invalid = || CliError::message(format!("invalid specification for tool {}", self.slug));
        // Take named references out before decoding through the same strict
        // ToolSpec wire parser used by the Hub. Never accept raw IDs in YAML.
        if ["account_id", "shared_account_id", "upstream_id"]
            .iter()
            .any(|name| self.spec.contains_key(*name))
        {
            return Err(invalid());
        }
        let upstream_ref = self.spec.get("kind").and_then(Value::as_str) == Some("upstream_ref");
        let (upstream, account) = if upstream_ref {
            let upstream = take_slug(&mut self.spec, "upstream")
                .map_err(|()| invalid())?
                .ok_or_else(invalid)?;
            let account = take_slug(&mut self.spec, "shared_account").map_err(|()| invalid())?;
            self.spec.insert(
                "upstream_id".to_owned(),
                Value::String(UpstreamId::new().to_string()),
            );
            (Some(upstream), account)
        } else {
            (
                None,
                take_slug(&mut self.spec, "account").map_err(|()| invalid())?,
            )
        };
        if account.is_some() {
            let field = if upstream_ref {
                "shared_account_id"
            } else {
                "account_id"
            };
            self.spec.insert(
                field.to_owned(),
                Value::String(AccountId::new().to_string()),
            );
        }
        // The temporary IDs express credential presence for structural
        // validation. A ToolDraft resolves every ID before sending a request.
        let definition = ToolDefinition {
            description: self.description,
            input_schema: self.input_schema,
            annotations: self.annotations,
            spec: serde_json::from_value(Value::Object(self.spec)).map_err(|_| invalid())?,
        };
        definition
            .validate_structure()
            .map_err(|error| CliError::message(format!("invalid tool {} ({error})", self.slug)))?;
        Ok(ToolDraft {
            slug: self.slug,
            definition,
            upstream,
            account,
        })
    }
}

fn take_slug(spec: &mut Map<String, Value>, name: &str) -> std::result::Result<Option<String>, ()> {
    spec.remove(name)
        .map(|value| match value {
            Value::String(slug) if validate_slug(&slug).is_ok() => Ok(slug),
            _ => Err(()),
        })
        .transpose()
}

impl ToolDraft {
    pub(super) fn account_kind(&self) -> AccountKind {
        match self.definition.spec {
            ToolSpec::Command { .. } | ToolSpec::Script { .. } => AccountKind::SecretKv,
            ToolSpec::Http { .. } | ToolSpec::UpstreamRef { .. } => AccountKind::HttpAuth,
            ToolSpec::Ssh { .. } => AccountKind::SshKey,
        }
    }

    pub(super) fn resolve(
        &self,
        upstream: impl FnOnce(&str) -> Result<UpstreamId>,
        account: impl FnOnce(&str) -> Result<AccountId>,
    ) -> Result<ToolDefinition> {
        let mut definition = self.definition.clone();
        let account = self.account.as_deref().map(account).transpose()?;
        match &mut definition.spec {
            ToolSpec::UpstreamRef {
                upstream_id,
                shared_account_id,
                ..
            } => {
                let slug = self
                    .upstream
                    .as_deref()
                    .ok_or_else(|| CliError::message("missing upstream for an upstream tool"))?;
                *upstream_id = upstream(slug)?;
                *shared_account_id = account;
            }
            ToolSpec::Command { account_id, .. }
            | ToolSpec::Script { account_id, .. }
            | ToolSpec::Http { account_id, .. }
            | ToolSpec::Ssh { account_id, .. } => *account_id = account,
        }
        Ok(definition)
    }

    pub(super) fn selector(&self) -> Option<&TargetSelector> {
        self.definition.spec.target_selector()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProfileInput {
    pub slug: String,
    pub discovery_mode: DiscoveryMode,
    pub bindings: Vec<ProfileBinding>,
}

impl ProfileInput {
    pub(super) fn request(
        &self,
        mut resolve_tool: impl FnMut(&str) -> Result<(ToolId, u64)>,
    ) -> Result<ProfilePut> {
        let bindings = self
            .bindings
            .iter()
            .map(|binding| {
                let (tool_id, current_version) = resolve_tool(&binding.tool)?;
                Ok(binding.resolve(tool_id, current_version))
            })
            .collect::<Result<_>>()?;
        Ok(ProfilePut {
            discovery_mode: self.discovery_mode,
            bindings,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProfileBinding {
    pub public_name: String,
    pub tool: String,
    pub tool_version: Option<u64>,
    pub description_override: Option<String>,
    pub fixed_node_id: Option<NodeId>,
    #[serde(default)]
    pub curated_featured: bool,
    #[serde(default)]
    pub execution_mode: ExecutionMode,
    pub inline_wait_ms: Option<u32>,
}

impl ProfileBinding {
    fn resolve(&self, tool_id: ToolId, current_version: u64) -> ProfileToolBinding {
        ProfileToolBinding {
            public_name: self.public_name.clone(),
            description_override: self.description_override.clone(),
            tool_id,
            tool_version: self.tool_version.unwrap_or(current_version),
            fixed_node_id: self.fixed_node_id,
            curated_featured: self.curated_featured,
            execution_mode: self.execution_mode,
            inline_wait_ms: self.inline_wait_ms,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GrantInput {
    pub principal: String,
    pub capability: Capability,
    pub scope: GrantScopeInput,
}

#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(tag = "scope_kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum GrantScopeInput {
    Global {},
    Profile { profile: String },
}
