use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use efferian_client::{
    AccountMetadata, AccountPut, AccountScope, HubClient, OwnIdentity, Principal, ToolDetail,
    UpstreamSummary,
};
use efferian_protocol::{
    AccountKind, AccountSecretPayload, AccountVisibility, Capability, EnvBinding, NodeId,
    PrincipalId, PrincipalKind, ProfileId, TargetSelector, ToolId, ToolSpec, UpstreamId,
    validate_egress_url_syntax, validate_http_header_value,
    validate_http_headers_no_auth_collision, validate_node_tag, validate_profile_bindings,
    validate_resource_name, validate_slug, validate_upstream_mcp_auth_header_name,
    validate_upstream_mcp_header_name,
};

use crate::{CliError, Result};

use super::manifest::{
    AccountRef, BindingPrincipal, GrantInput, GrantScopeInput, Manifest, ParentName,
    PrincipalInput, ProfileInput, ToolDraft, UpstreamInput, principal_order, resolve_secret,
};

use super::{check_put_body, put_body_fits};

pub(super) struct Prepared {
    pub principals: Vec<PrincipalInput>,
    pub principal_order: Vec<usize>,
    pub upstreams: Vec<UpstreamInput>,
    pub accounts: Vec<PreparedAccount>,
    pub bindings: Vec<PreparedBinding>,
    pub discovery: Vec<Discovery>,
    pub tools: Vec<ToolDraft>,
    pub profiles: Vec<ProfileInput>,
    pub grants: Vec<GrantInput>,
}

pub(super) struct PreparedAccount {
    pub key: AccountKey,
    pub upstream: Option<String>,
    pub secret: AccountSecretPayload,
}

pub(super) struct PreparedBinding {
    pub principal: String,
    pub use_caller_alias: bool,
    pub upstream: String,
    pub account: AccountKey,
}

pub(super) struct Discovery {
    pub upstream: String,
    pub account: Option<AccountKey>,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct AccountKey {
    pub slug: String,
    pub owner: Option<String>,
}

impl AccountKey {
    fn new(
        slug: String,
        visibility: Option<AccountVisibility>,
        owner: Option<String>,
        identity: &OwnIdentity,
    ) -> Result<Self> {
        require_slug(&slug)?;
        if visibility == Some(AccountVisibility::Shared) {
            if owner.is_some() {
                return Err(CliError::message("shared accounts cannot specify an owner"));
            }
            if identity.principal.kind != PrincipalKind::Admin {
                return Err(CliError::message(
                    "only administrators may select shared accounts",
                ));
            }
            return Ok(Self::shared(&slug));
        }
        let owner = owner.unwrap_or_else(|| identity.principal.name.clone());
        require_name(&owner)?;
        if identity.principal.kind != PrincipalKind::Admin && owner != identity.principal.name {
            return Err(CliError::message(
                "only administrators may select another account owner",
            ));
        }
        Ok(Self {
            slug,
            owner: Some(owner),
        })
    }

    fn from_ref(reference: &AccountRef, identity: &OwnIdentity) -> Result<Self> {
        Self::new(
            reference.slug.clone(),
            reference.visibility,
            reference.owner.clone(),
            identity,
        )
    }

    pub fn shared(slug: &str) -> Self {
        Self {
            slug: slug.to_owned(),
            owner: None,
        }
    }

    pub fn scope(&self, caller: &str, catalog: &Catalog) -> Result<AccountScope> {
        let (visibility, owner) = match self.owner.as_deref() {
            Some(owner) => (
                AccountVisibility::Private,
                (owner != caller)
                    .then(|| catalog.principal(owner))
                    .transpose()?,
            ),
            None => (AccountVisibility::Shared, None),
        };
        Ok(AccountScope {
            visibility: Some(visibility),
            owner,
        })
    }
}

impl Prepared {
    pub(super) fn new(
        manifest: Manifest,
        identity: &OwnIdentity,
        source_dir: Option<&Path>,
    ) -> Result<Self> {
        let caller = &identity.principal;
        if !matches!(caller.kind, PrincipalKind::Admin | PrincipalKind::Member)
            && !(manifest.accounts.is_empty() && manifest.account_bindings.is_empty())
        {
            return Err(CliError::message(
                "account and account binding sections require an administrator or member",
            ));
        }
        if caller.kind != PrincipalKind::Admin
            && !(manifest.upstreams.is_empty()
                && manifest.tools.is_empty()
                && manifest.profiles.is_empty()
                && manifest.grants.is_empty())
        {
            return Err(CliError::message(
                "catalog and grant sections require an administrator",
            ));
        }

        let principal_order = principal_order(&manifest.principals)?;
        for principal in &manifest.principals {
            check_principal(principal, identity)?;
        }

        unique_slugs(
            manifest.upstreams.iter().map(|item| item.slug.as_str()),
            "upstream",
        )?;
        for item in &manifest.upstreams {
            validate_egress_url_syntax(&item.url)
                .map_err(|error| identified("upstream", &item.slug, error))?;
            check_headers(item).map_err(|error| identified("upstream", &item.slug, error))?;
            check_put_body("upstream", &item.slug, &item.request())?;
        }

        let mut accounts = Vec::new();
        for item in manifest.accounts {
            let key = AccountKey::new(item.slug, item.visibility, item.owner, identity)?;
            let secret = resolve_secret(item.secret, source_dir)
                .map_err(|error| identified("account", &key.slug, error))?;
            if let Some(upstream) = &item.upstream {
                require_slug(upstream)?;
                let AccountSecretPayload::HttpAuth { auth } = &secret else {
                    return Err(CliError::message(
                        "only HTTP accounts may specify an upstream",
                    ));
                };
                validate_upstream_mcp_auth_header_name(auth.header_name())
                    .map_err(|error| identified("account", &key.slug, error))?;
            }
            // The actual upstream ID can be assigned during apply. Any branded
            // ID has the same JSON size as this temporary value.
            let request = AccountPut {
                upstream_id: item.upstream.as_ref().map(|_| UpstreamId::new()),
                secret,
            };
            check_put_body("account", &key.slug, &request)?;
            accounts.push(PreparedAccount {
                key,
                upstream: item.upstream,
                secret: request.secret,
            });
        }
        let mut account_keys = BTreeSet::new();
        for item in &accounts {
            if !account_keys.insert(&item.key) {
                return Err(identified(
                    "account",
                    &item.key.slug,
                    "duplicate account scope",
                ));
            }
        }

        let mut bindings = Vec::new();
        for item in manifest.account_bindings {
            let principal = item.principal.name(&caller.name).to_owned();
            let use_caller_alias = principal == caller.name
                && !matches!(&item.principal, BindingPrincipal::Name(name) if name == "me");
            require_name(&principal)?;
            require_slug(&item.upstream)?;
            let account = AccountKey::from_ref(&item.account.0, identity)?;
            bindings.push(PreparedBinding {
                principal,
                use_caller_alias,
                upstream: item.upstream,
                account,
            });
        }
        let mut binding_keys = BTreeSet::new();
        for item in &bindings {
            if !binding_keys.insert((&item.principal, &item.upstream)) {
                return Err(identified(
                    "account binding",
                    &item.upstream,
                    "duplicate binding",
                ));
            }
        }

        let tools = manifest
            .tools
            .into_iter()
            .map(|tool| tool.prepare())
            .collect::<Result<Vec<_>>>()?;
        unique_slugs(tools.iter().map(|item| item.slug.as_str()), "tool")?;

        unique_slugs(
            manifest.profiles.iter().map(|item| item.slug.as_str()),
            "profile",
        )?;
        for profile in &manifest.profiles {
            for binding in &profile.bindings {
                require_slug(&binding.tool)?;
            }
            let tool_id = ToolId::new();
            let request = profile.request(|_| Ok((tool_id, 1)))?;
            validate_profile_bindings(&request.bindings)
                .map_err(|error| identified("profile", &profile.slug, error))?;
            check_put_body("profile", &profile.slug, &request)?;
        }

        let mut grant_keys = BTreeSet::new();
        for grant in &manifest.grants {
            require_name(&grant.principal)?;
            if let GrantScopeInput::Profile { profile } = &grant.scope {
                require_slug(profile)?;
                if grant.capability == Capability::Admin {
                    return Err(CliError::message(
                        "administrator grants must have global scope",
                    ));
                }
            }
            if !grant_keys.insert((&grant.principal, grant.capability, &grant.scope)) {
                return Err(identified("grant", &grant.principal, "duplicate grant"));
            }
        }

        let mut discovery = Vec::new();
        let mut known = BTreeSet::new();
        for item in &manifest.upstreams {
            let account = item
                .discover_account
                .as_ref()
                .map(|reference| AccountKey::from_ref(&reference.0, identity))
                .transpose()?;
            known.insert(item.slug.as_str());
            discovery.push(Discovery {
                upstream: item.slug.clone(),
                account,
            });
        }
        for slug in tools.iter().filter_map(|tool| tool.upstream.as_deref()) {
            if known.insert(slug) {
                discovery.push(Discovery {
                    upstream: slug.to_owned(),
                    account: None,
                });
            }
        }

        Ok(Self {
            principals: manifest.principals,
            principal_order,
            upstreams: manifest.upstreams,
            accounts,
            bindings,
            discovery,
            tools,
            profiles: manifest.profiles,
            grants: manifest.grants,
        })
    }

    pub(super) async fn preflight(
        &self,
        client: &HubClient,
        identity: &OwnIdentity,
    ) -> Result<Catalog> {
        let caller = &identity.principal;
        let mut resolver = Resolver {
            client,
            caller: &caller.name,
            admin: caller.kind == PrincipalKind::Admin,
            principal_roles: self
                .principals
                .iter()
                .map(|item| {
                    (
                        item.name.as_str(),
                        PrincipalRole {
                            kind: item.kind.unwrap_or(PrincipalKind::Agent),
                            is_orchestrator: item.is_orchestrator.unwrap_or(false),
                        },
                    )
                })
                .collect(),
            upstream_names: self
                .upstreams
                .iter()
                .map(|item| item.slug.as_str())
                .collect(),
            accounts: self.accounts.iter().map(|item| (&item.key, item)).collect(),
            new_tools: BTreeSet::new(),
            catalog: Catalog::default(),
        };
        resolver.catalog.store_principal(&caller.name, caller);
        for owned in &identity.owned_agents {
            resolver.catalog.principals.insert(
                owned.name.clone(),
                PrincipalRecord {
                    id: owned.principal_id,
                    role: PrincipalRole {
                        kind: PrincipalKind::Agent,
                        is_orchestrator: false,
                    },
                },
            );
        }
        if !resolver.admin {
            for item in &identity.caller_bound_upstreams {
                resolver.catalog.upstreams.insert(
                    item.slug.clone(),
                    Upstream {
                        id: item.upstream_id,
                        discovered: false,
                        headers: BTreeMap::new(),
                    },
                );
            }
        }

        for item in &self.principals {
            resolver.validate_principal_parents(item).await?;
        }

        for item in &self.accounts {
            if let Some(owner) = item.key.owner.as_deref() {
                resolver.require_principal(owner, false).await?;
            }
            if let Some(upstream) = item.upstream.as_deref() {
                resolver.require_upstream(upstream, false).await?;
            }
        }

        for item in &self.bindings {
            resolver.require_principal(&item.principal, false).await?;
            resolver.require_upstream(&item.upstream, false).await?;
            resolver
                .require_account(&item.account, AccountKind::HttpAuth, Some(&item.upstream))
                .await?;
        }

        let local_upstreams: BTreeMap<_, _> = self
            .upstreams
            .iter()
            .map(|item| (item.slug.as_str(), item))
            .collect();
        let caller_bindings: BTreeMap<_, _> = self
            .bindings
            .iter()
            .filter(|item| item.principal == caller.name)
            .map(|item| (item.upstream.as_str(), &item.account))
            .collect();
        for item in &self.discovery {
            resolver.require_upstream(&item.upstream, false).await?;
            let payload = if let Some(account) = &item.account {
                resolver
                    .require_account(account, AccountKind::HttpAuth, Some(&item.upstream))
                    .await?
            } else {
                // Only the manifest can tell us the secret header name. Keep
                // discovery's bound selector and leave external secrets to Hub.
                caller_bindings
                    .get(item.upstream.as_str())
                    .and_then(|key| resolver.accounts.get(*key))
                    .map(|account| &account.secret)
            };
            if let Some(AccountSecretPayload::HttpAuth { auth }) = payload {
                let headers =
                    upstream_headers(&item.upstream, &local_upstreams, &resolver.catalog)?;
                validate_http_headers_no_auth_collision(headers, Some(auth.header_name()))
                    .map_err(|error| identified("upstream", &item.upstream, error))?;
            }
        }

        let mut nodes = BTreeMap::new();
        let local_tools: BTreeMap<_, _> = self
            .tools
            .iter()
            .map(|tool| (tool.slug.as_str(), tool))
            .collect();
        for tool in &self.tools {
            if let Some(account) = &tool.account {
                let key = AccountKey::shared(account);
                let secret = resolver
                    .require_account(&key, tool.account_kind(), tool.upstream.as_deref())
                    .await?;
                if let Some(secret) = secret {
                    check_tool_account(tool, secret)?;
                    if let (Some(upstream), AccountSecretPayload::HttpAuth { auth }) =
                        (&tool.upstream, secret)
                    {
                        let headers =
                            upstream_headers(upstream, &local_upstreams, &resolver.catalog)?;
                        validate_http_headers_no_auth_collision(headers, Some(auth.header_name()))
                            .map_err(|error| identified("tool", &tool.slug, error))?;
                    }
                }
            }
            if let Some(TargetSelector::Fixed { node_ids }) = tool.selector() {
                for &id in node_ids {
                    require_node(client, &mut nodes, id).await?;
                }
            }
        }

        let placeholder_id = ToolId::new();
        for profile in &self.profiles {
            // Branded IDs have a fixed JSON width. The longest possible
            // unpinned versions let ordinary profiles avoid extra GETs.
            let resolve_local_versions =
                !put_body_fits(&profile.request(|_| Ok((placeholder_id, u64::MAX)))?);
            for binding in &profile.bindings {
                let local_tool = local_tools.get(binding.tool.as_str()).copied();
                if resolve_local_versions || local_tool.is_none() || binding.tool_version.is_some()
                {
                    resolver
                        .require_tool(&binding.tool, local_tool.is_some())
                        .await?;
                }
                let tool = resolver.catalog.tools.get(&binding.tool);
                if let Some(version) = binding.tool_version {
                    let maximum = tool.map_or(1, |tool| {
                        tool.current_version
                            .saturating_add(u64::from(local_tool.is_some()))
                    });
                    if version > maximum {
                        return Err(identified(
                            "tool",
                            &binding.tool,
                            format_args!(
                                "revision {version} exceeds the possible current version {maximum}"
                            ),
                        ));
                    }
                }
                let Some(id) = binding.fixed_node_id else {
                    continue;
                };
                let tags = require_node(client, &mut nodes, id).await?;
                let selector = match (local_tool, tool, binding.tool_version) {
                    (_, Some(tool), Some(version)) if version == tool.current_version => {
                        tool.selector.as_ref()
                    }
                    // Older revisions may have a different selector. The API
                    // exposes the current definition, so leave these to the Hub.
                    (_, Some(tool), Some(version)) if version < tool.current_version => continue,
                    (Some(local), _, _) => local.selector(),
                    (None, Some(tool), _) => tool.selector.as_ref(),
                    _ => continue,
                };
                let matches = match selector {
                    Some(TargetSelector::Fixed { node_ids }) => node_ids.contains(&id),
                    Some(TargetSelector::Tag { tag }) => tags.contains(tag),
                    None => false,
                };
                if !matches {
                    return Err(identified(
                        "profile",
                        &profile.slug,
                        format_args!("fixed node {id} does not match tool {}", binding.tool),
                    ));
                }
            }
            if resolve_local_versions {
                let request = profile.request(|slug| {
                    // A declared tool that returned 404 starts at version 1.
                    Ok(resolver
                        .catalog
                        .tools
                        .get(slug)
                        .map_or((placeholder_id, 1), |tool| (tool.id, tool.current_version)))
                })?;
                check_put_body("profile", &profile.slug, &request)?;
            }
        }

        let local_profiles: BTreeSet<_> = self
            .profiles
            .iter()
            .map(|item| item.slug.as_str())
            .collect();
        for grant in &self.grants {
            let role = resolver.principal_role(&grant.principal).await?;
            if grant.capability == Capability::Admin && role.kind != PrincipalKind::Admin {
                return Err(identified(
                    "grant",
                    &grant.principal,
                    "administrator grants require an administrator principal",
                ));
            }
            if let GrantScopeInput::Profile { profile } = &grant.scope
                && !local_profiles.contains(profile.as_str())
                && !resolver.catalog.profiles.contains_key(profile)
            {
                let item = client
                    .get_profile(profile)
                    .await
                    .map_err(|error| identified("profile", profile, error))?;
                resolver
                    .catalog
                    .profiles
                    .insert(profile.clone(), item.summary.profile_id);
            }
        }
        Ok(resolver.catalog)
    }
}

pub(super) struct CatalogTool {
    pub id: ToolId,
    pub current_version: u64,
    selector: Option<TargetSelector>,
}

impl From<ToolDetail> for CatalogTool {
    fn from(tool: ToolDetail) -> Self {
        Self {
            id: tool.summary.tool_id,
            current_version: tool.summary.current_version,
            selector: tool.definition.spec.target_selector().cloned(),
        }
    }
}

pub(super) struct Upstream {
    pub id: UpstreamId,
    pub discovered: bool,
    headers: BTreeMap<String, String>,
}

impl From<UpstreamSummary> for Upstream {
    fn from(summary: UpstreamSummary) -> Self {
        Self {
            id: summary.upstream_id,
            discovered: summary.discovered_at_ms.is_some(),
            headers: summary.headers,
        }
    }
}

#[derive(Clone, Copy)]
struct PrincipalRole {
    kind: PrincipalKind,
    is_orchestrator: bool,
}

struct PrincipalRecord {
    id: PrincipalId,
    role: PrincipalRole,
}

#[derive(Default)]
pub(super) struct Catalog {
    principals: BTreeMap<String, PrincipalRecord>,
    pub upstreams: BTreeMap<String, Upstream>,
    pub accounts: BTreeMap<AccountKey, AccountMetadata>,
    pub tools: BTreeMap<String, CatalogTool>,
    pub profiles: BTreeMap<String, ProfileId>,
}

impl Catalog {
    pub(super) fn store_principal(&mut self, name: &str, principal: &Principal) {
        self.principals.insert(
            name.to_owned(),
            PrincipalRecord {
                id: principal.principal_id,
                role: PrincipalRole {
                    kind: principal.kind,
                    is_orchestrator: principal.is_orchestrator,
                },
            },
        );
    }

    pub fn principal(&self, name: &str) -> Result<PrincipalId> {
        self.principals
            .get(name)
            .map(|principal| principal.id)
            .ok_or_else(|| identified("principal", name, "unresolved name"))
    }

    pub fn upstream(&self, slug: &str) -> Result<&Upstream> {
        self.upstreams
            .get(slug)
            .ok_or_else(|| identified("upstream", slug, "unresolved slug"))
    }

    pub fn account(&self, key: &AccountKey) -> Result<&AccountMetadata> {
        self.accounts
            .get(key)
            .ok_or_else(|| identified("account", &key.slug, "unresolved account"))
    }

    pub fn tool(&self, slug: &str) -> Result<&CatalogTool> {
        self.tools
            .get(slug)
            .ok_or_else(|| identified("tool", slug, "unresolved slug"))
    }

    pub fn profile(&self, slug: &str) -> Result<ProfileId> {
        self.profiles
            .get(slug)
            .copied()
            .ok_or_else(|| identified("profile", slug, "unresolved slug"))
    }
}

struct Resolver<'a> {
    client: &'a HubClient,
    caller: &'a str,
    admin: bool,
    principal_roles: BTreeMap<&'a str, PrincipalRole>,
    upstream_names: BTreeSet<&'a str>,
    accounts: BTreeMap<&'a AccountKey, &'a PreparedAccount>,
    new_tools: BTreeSet<String>,
    catalog: Catalog,
}

impl<'a> Resolver<'a> {
    async fn require_principal(&mut self, name: &str, existing: bool) -> Result<()> {
        if self.catalog.principals.contains_key(name)
            || (!existing && self.principal_roles.contains_key(name))
        {
            return Ok(());
        }
        let item = self
            .client
            .get_principal(name)
            .await
            .map_err(|error| identified("principal", name, error))?;
        self.catalog.store_principal(name, &item);
        Ok(())
    }

    async fn principal_role(&mut self, name: &str) -> Result<PrincipalRole> {
        if let Some(&role) = self.principal_roles.get(name) {
            return Ok(role);
        }
        self.require_principal(name, true).await?;
        self.catalog
            .principals
            .get(name)
            .map(|principal| principal.role)
            .ok_or_else(|| identified("principal", name, "unresolved name"))
    }

    async fn validate_principal_parents(&mut self, input: &PrincipalInput) -> Result<()> {
        let owner = input.owner.name();
        if let Some(owner) = owner {
            let role = self.principal_role(owner).await?;
            if !matches!(role.kind, PrincipalKind::Admin | PrincipalKind::Member) {
                return Err(identified(
                    "principal",
                    &input.name,
                    "owner must be an administrator or member",
                ));
            }
        }
        if let Some(manager) = input.managed_by.name() {
            let role = self.principal_role(manager).await?;
            if role.kind == PrincipalKind::Agent {
                return Err(identified(
                    "principal",
                    &input.name,
                    "an agent cannot manage another principal",
                ));
            }
            if owner.is_none() && role.kind == PrincipalKind::Service && !role.is_orchestrator {
                return Err(identified(
                    "principal",
                    &input.name,
                    "an ownerless agent requires an orchestrating service manager",
                ));
            }
        }
        Ok(())
    }

    async fn require_upstream(&mut self, slug: &str, existing: bool) -> Result<()> {
        if self.catalog.upstreams.contains_key(slug)
            || (!existing && self.upstream_names.contains(slug))
        {
            return Ok(());
        }
        if !self.admin {
            return Err(identified(
                "upstream",
                slug,
                "not visible in the caller's published profiles",
            ));
        }
        let item = self
            .client
            .get_upstream(slug)
            .await
            .map_err(|error| identified("upstream", slug, error))?;
        self.catalog
            .upstreams
            .insert(slug.to_owned(), item.summary.into());
        Ok(())
    }

    async fn require_tool(&mut self, slug: &str, declared: bool) -> Result<()> {
        if self.catalog.tools.contains_key(slug) || self.new_tools.contains(slug) {
            return Ok(());
        }
        match self.client.get_tool(slug).await {
            Ok(tool) => {
                self.catalog.tools.insert(slug.to_owned(), tool.into());
            }
            Err(error)
                if declared
                    && error.problem().is_some()
                    && error.status().is_some_and(|status| status.as_u16() == 404) =>
            {
                self.new_tools.insert(slug.to_owned());
            }
            Err(error) => return Err(identified("tool", slug, error)),
        }
        Ok(())
    }

    async fn require_account(
        &mut self,
        key: &AccountKey,
        kind: AccountKind,
        upstream: Option<&str>,
    ) -> Result<Option<&'a AccountSecretPayload>> {
        let mismatch = || identified("account", &key.slug, "incompatible kind or upstream");
        if let Some(account) = self.accounts.get(key) {
            if account.secret.kind() != kind || account.upstream.as_deref() != upstream {
                return Err(mismatch());
            }
            return Ok(Some(&account.secret));
        }

        // If an external account refers to a principal or upstream also
        // declared in the manifest, its existing ID is still needed here.
        let upstream_id = if let Some(slug) = upstream {
            self.require_upstream(slug, true).await?;
            Some(self.catalog.upstream(slug)?.id)
        } else {
            None
        };
        if !self.catalog.accounts.contains_key(key) {
            let expected_owner = if let Some(owner) = key.owner.as_deref() {
                self.require_principal(owner, true).await?;
                Some(self.catalog.principal(owner)?)
            } else {
                None
            };
            let scope = key.scope(self.caller, &self.catalog)?;
            let account = self
                .client
                .get_account(&key.slug, &scope)
                .await
                .map_err(|error| identified("account", &key.slug, error))?;
            if account.visibility != scope.visibility.unwrap_or(AccountVisibility::Private)
                || expected_owner.is_some_and(|owner| owner != account.owner_principal_id)
            {
                return Err(identified(
                    "account",
                    &key.slug,
                    "does not match the requested scope",
                ));
            }
            self.catalog.accounts.insert(key.clone(), account);
        }
        let account = self.catalog.account(key)?;
        if account.kind != kind || account.upstream_id != upstream_id {
            return Err(mismatch());
        }
        Ok(None)
    }
}

async fn require_node<'a>(
    client: &HubClient,
    nodes: &'a mut BTreeMap<NodeId, Vec<String>>,
    id: NodeId,
) -> Result<&'a [String]> {
    use std::collections::btree_map::Entry;
    match nodes.entry(id) {
        Entry::Occupied(entry) => Ok(entry.into_mut()),
        Entry::Vacant(entry) => {
            let node = client
                .get_node(id)
                .await
                .map_err(|error| identified("node", &id.to_string(), error))?;
            if node.revoked_at_ms.is_some() {
                return Err(identified("node", &id.to_string(), "revoked"));
            }
            Ok(entry.insert(node.tags))
        }
    }
}

fn upstream_headers<'a>(
    slug: &str,
    declared: &BTreeMap<&str, &'a UpstreamInput>,
    catalog: &'a Catalog,
) -> Result<&'a BTreeMap<String, String>> {
    match declared.get(slug) {
        Some(upstream) => Ok(&upstream.headers),
        None => Ok(&catalog.upstream(slug)?.headers),
    }
}

fn check_tool_account(tool: &ToolDraft, payload: &AccountSecretPayload) -> Result<()> {
    match (&tool.definition.spec, payload) {
        (
            ToolSpec::Command { env, .. } | ToolSpec::Script { env, .. },
            AccountSecretPayload::SecretKv { entries },
        ) => {
            if env.values().any(|binding| matches!(binding, EnvBinding::Secret { key } if !entries.contains_key(key))) {
                return Err(identified("tool", &tool.slug, "environment binding references a missing secret"));
            }
        }
        (ToolSpec::Http { headers, .. }, AccountSecretPayload::HttpAuth { auth }) => {
            validate_http_headers_no_auth_collision(headers, Some(auth.header_name()))
                .map_err(|error| identified("tool", &tool.slug, error))?;
        }
        _ => {}
    }
    Ok(())
}

fn check_principal(input: &PrincipalInput, identity: &OwnIdentity) -> Result<()> {
    let caller = &identity.principal;
    let kind = match caller.kind {
        PrincipalKind::Admin => input
            .kind
            .ok_or_else(|| identified("principal", &input.name, "kind is required"))?,
        PrincipalKind::Member | PrincipalKind::Service
            if caller.kind == PrincipalKind::Member || caller.is_orchestrator =>
        {
            if input.kind.is_some_and(|kind| kind != PrincipalKind::Agent)
                || !allows_caller_parent(
                    &input.owner,
                    &caller.name,
                    caller.kind == PrincipalKind::Member,
                )
                || !allows_caller_parent(&input.managed_by, &caller.name, true)
                || (caller.kind != PrincipalKind::Member
                    && input.inherit_owner_bindings == Some(true))
            {
                return Err(identified(
                    "principal",
                    &input.name,
                    "incompatible agent ownership",
                ));
            }
            PrincipalKind::Agent
        }
        _ => {
            return Err(identified(
                "principal",
                &input.name,
                "caller cannot manage principals",
            ));
        }
    };
    if ((input.owner.name().is_some() || input.managed_by.name().is_some())
        && kind != PrincipalKind::Agent)
        || (input.is_orchestrator == Some(true) && kind != PrincipalKind::Service)
        || (input.observe_executions == Some(true) && kind != PrincipalKind::Service)
        || (input.inherit_owner_bindings == Some(true)
            && (kind != PrincipalKind::Agent
                || (caller.kind == PrincipalKind::Admin && input.owner.name().is_none())))
        || input.allowed_node_tags.as_ref().is_some_and(|tags| {
            tags.len() > 64
                || (!tags.is_empty() && input.is_orchestrator != Some(true))
                || tags.iter().any(|tag| validate_node_tag(tag).is_err())
        })
    {
        return Err(identified(
            "principal",
            &input.name,
            "incompatible principal fields",
        ));
    }
    Ok(())
}

fn allows_caller_parent(field: &ParentName, caller: &str, present: bool) -> bool {
    match field {
        ParentName::Absent => true,
        ParentName::Null => !present,
        ParentName::Value(name) => present && name == caller,
    }
}

fn check_headers(item: &UpstreamInput) -> Result<()> {
    if item.headers.len() > 32
        || item
            .headers
            .iter()
            .map(|(name, value)| name.len() + value.len())
            .sum::<usize>()
            > 16 * 1024
    {
        return Err(CliError::message("upstream headers exceed their limit"));
    }
    for (name, value) in &item.headers {
        validate_upstream_mcp_header_name(name)
            .map_err(|error| CliError::message(error.to_string()))?;
        validate_http_header_value(value).map_err(|error| CliError::message(error.to_string()))?;
    }
    validate_http_headers_no_auth_collision(&item.headers, None)
        .map_err(|error| CliError::message(error.to_string()))
}

fn unique_slugs<'a>(slugs: impl IntoIterator<Item = &'a str>, resource: &str) -> Result<()> {
    let mut seen = BTreeSet::new();
    for slug in slugs {
        require_slug(slug)?;
        if !seen.insert(slug) {
            return Err(identified(resource, slug, "duplicate slug"));
        }
    }
    Ok(())
}

fn require_slug(slug: &str) -> Result<()> {
    validate_slug(slug).map_err(|_| CliError::message("invalid resource slug in apply manifest"))
}

fn require_name(name: &str) -> Result<()> {
    validate_resource_name(name)
        .map_err(|_| CliError::message("invalid principal name in apply manifest"))
}

pub(super) fn identified(resource: &str, name: &str, error: impl std::fmt::Display) -> CliError {
    CliError::message(format!("{resource} {name} ({error})"))
}
