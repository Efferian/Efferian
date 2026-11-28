use std::{
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use clap::{Args, Subcommand};
use efferian_client::{HubClient, MintToken, PrincipalPut, PutGrant, SubjectPageQuery};
use efferian_protocol::{
    Capability, GrantId, GrantScope, NodeId, PrincipalId, PrincipalKind, ProfileId, TokenId,
};

use crate::{
    CliError, Result, Runtime,
    support::{Pagination, duration_ms, json_input, write_token},
};

#[derive(Subcommand)]
pub(crate) enum PrincipalCommand {
    /// List visible principals.
    List {
        #[command(flatten)]
        page: Pagination,
    },
    /// Show a principal by name.
    Get { name: String },
    /// Create or update a principal.
    Put {
        name: String,
        /// Read the JSON request from a file, or use "-" for stdin.
        #[arg(short = 'f', long, value_name = "FILE", conflicts_with = "kind")]
        file: Option<PathBuf>,
        #[arg(long, value_parser = parse_principal_kind)]
        kind: Option<PrincipalKind>,
    },
    /// Disable a principal by ID.
    Disable { id: PrincipalId },
    /// Enable a principal by ID.
    Enable { id: PrincipalId },
    /// Remove a principal by ID.
    Rm { id: PrincipalId },
}

impl PrincipalCommand {
    pub(crate) async fn run(self, runtime: &Runtime) -> Result<()> {
        let client = &runtime.client;
        let output = runtime.output;
        match self {
            Self::List { page } => output.print(
                &page
                    .collect(async |query| client.list_principals(&query).await)
                    .await?,
            ),
            Self::Get { name } => output.print(&client.get_principal(&name).await?),
            Self::Put { name, file, kind } => {
                let body = match file {
                    Some(path) => json_input(&path)?,
                    None => PrincipalPut {
                        kind,
                        ..PrincipalPut::default()
                    },
                };
                output.print(&client.put_principal(&name, &body).await?)
            }
            Self::Disable { id } => {
                client.disable_principal(id).await?;
                output.done()
            }
            Self::Enable { id } => {
                client.enable_principal(id).await?;
                output.done()
            }
            Self::Rm { id } => {
                client.delete_principal(id).await?;
                output.done()
            }
        }
    }
}

#[derive(Subcommand)]
pub(crate) enum TokenCommand {
    /// List visible API token metadata.
    List(SubjectPagination),
    /// Issue an API token and write its value to stdout once.
    Create(TokenCreate),
    /// Revoke an API token by ID.
    Revoke { id: TokenId },
}

#[derive(Args)]
pub(crate) struct SubjectPagination {
    #[arg(long, visible_alias = "principal-id")]
    principal: Option<PrincipalId>,
    #[command(flatten)]
    page: Pagination,
}

#[derive(Args)]
pub(crate) struct TokenCreate {
    #[arg(required_unless_present = "file")]
    principal_id: Option<PrincipalId>,
    /// Read a complete JSON mint request from a file, or use "-" for stdin.
    #[arg(short = 'f', long, value_name = "FILE",
        conflicts_with_all = ["principal_id", "label", "max_capability", "allowed_profile", "allowed_node",
            "withhold_sensitive", "ttl", "expires_at_ms"])]
    file: Option<PathBuf>,
    #[arg(long, required_unless_present = "file")]
    label: Option<String>,
    #[arg(long, value_parser = parse_capability)]
    max_capability: Option<Capability>,
    /// Restrict the token to one or more profile IDs, or slugs for admins.
    #[arg(long)]
    allowed_profile: Vec<String>,
    #[arg(long)]
    allowed_node: Vec<NodeId>,
    #[arg(long)]
    withhold_sensitive: bool,
    /// Calculate expiry using the local clock (e.g. 30m). Allow for Hub clock skew.
    #[arg(long, value_parser = duration_ms, conflicts_with = "expires_at_ms")]
    ttl: Option<i64>,
    /// Absolute expiry as Unix milliseconds.
    #[arg(long)]
    expires_at_ms: Option<i64>,
}

impl TokenCreate {
    async fn request(self, client: &HubClient) -> Result<MintToken> {
        if let Some(file) = self.file {
            return json_input(&file);
        }
        let principal_id = self
            .principal_id
            .ok_or_else(|| CliError::message("supply a principal ID"))?;
        let label = self
            .label
            .ok_or_else(|| CliError::message("supply --label"))?;
        let expires_at_ms = match self.ttl {
            Some(ttl) => Some(expiry_after(ttl)?),
            None => self.expires_at_ms,
        };
        let mut allowed_profiles = Vec::new();
        let mut profiles = ProfileLookup::default();
        for value in &self.allowed_profile {
            allowed_profiles.push(profiles.resolve(client, value).await?);
        }
        Ok(MintToken {
            principal_id,
            label,
            max_capability: self.max_capability,
            allowed_profiles: (!allowed_profiles.is_empty()).then_some(allowed_profiles),
            allowed_nodes: (!self.allowed_node.is_empty()).then_some(self.allowed_node),
            withhold_sensitive: self.withhold_sensitive.then_some(true),
            expires_at_ms,
        })
    }
}

impl TokenCommand {
    pub(crate) async fn run(self, runtime: &Runtime) -> Result<()> {
        let client = &runtime.client;
        match self {
            Self::List(args) => {
                let principal_id = args.principal;
                let result = args
                    .page
                    .collect(async |page| {
                        client
                            .list_tokens(&SubjectPageQuery { principal_id, page })
                            .await
                    })
                    .await?;
                runtime.output.print(&result)
            }
            Self::Create(args) => {
                let result = client.mint_token(&args.request(client).await?).await?;
                write_token(result.token.expose_secret()).map_err(|error| {
                    CliError::message(format!(
                        "Token {} was issued, but writing the credential failed. Revoke it with 'efferian token revoke {}'. {error}",
                        result.token_id, result.token_id
                    ))
                })?;
                eprintln!("Token ID {}", result.token_id);
                Ok(())
            }
            Self::Revoke { id } => {
                client.revoke_token(id).await?;
                runtime.output.done()
            }
        }
    }
}

#[derive(Subcommand)]
pub(crate) enum GrantCommand {
    /// List visible grants.
    List(SubjectPagination),
    /// Grant a capability globally or on a profile.
    Put(GrantPut),
    /// Remove a grant by ID.
    Rm { id: GrantId },
}

#[derive(Args)]
pub(crate) struct GrantPut {
    #[arg(required_unless_present = "file")]
    principal_id: Option<PrincipalId>,
    #[arg(required_unless_present = "file", value_parser = parse_capability)]
    capability: Option<Capability>,
    /// Profile ID, or a slug for admins. Omit for a global grant.
    #[arg(long)]
    profile: Option<String>,
    /// Read the JSON request from a file, or use "-" for stdin.
    #[arg(short = 'f', long, value_name = "FILE", conflicts_with_all = ["principal_id", "capability", "profile"])]
    file: Option<PathBuf>,
}

impl GrantPut {
    async fn request(self, client: &HubClient) -> Result<PutGrant> {
        if let Some(file) = self.file {
            return json_input(&file);
        }
        let principal_id = self
            .principal_id
            .ok_or_else(|| CliError::message("supply a principal ID"))?;
        let capability = self
            .capability
            .ok_or_else(|| CliError::message("supply a capability"))?;
        let scope = match self.profile {
            None => GrantScope::Global,
            Some(value) => {
                GrantScope::Profile(ProfileLookup::default().resolve(client, &value).await?)
            }
        };
        Ok(PutGrant {
            principal_id,
            scope,
            capability,
        })
    }
}

impl GrantCommand {
    pub(crate) async fn run(self, runtime: &Runtime) -> Result<()> {
        let client = &runtime.client;
        match self {
            Self::List(args) => {
                let principal_id = args.principal;
                let result = args
                    .page
                    .collect(async |page| {
                        client
                            .list_grants(&SubjectPageQuery { principal_id, page })
                            .await
                    })
                    .await?;
                runtime.output.print(&result)
            }
            Self::Put(args) => {
                let result = client.put_grant(&args.request(client).await?).await?;
                runtime.output.print(&result)
            }
            Self::Rm { id } => {
                client.delete_grant(id).await?;
                runtime.output.done()
            }
        }
    }
}

#[derive(Default)]
struct ProfileLookup {
    checked_admin: bool,
}

impl ProfileLookup {
    async fn resolve(&mut self, client: &HubClient, value: &str) -> Result<ProfileId> {
        if let Ok(id) = value.parse() {
            return Ok(id);
        }
        if !self.checked_admin {
            if client.me().await?.principal.kind != PrincipalKind::Admin {
                return Err(CliError::message(
                    "use a profile ID. Only admins can resolve profile slugs",
                ));
            }
            self.checked_admin = true;
        }
        Ok(client.get_profile(value).await?.summary.profile_id)
    }
}

fn expiry_after(ttl: i64) -> Result<i64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_millis()).ok())
        .and_then(|now| now.checked_add(ttl))
        .ok_or_else(|| CliError::message("cannot express token expiry in Unix milliseconds"))
}

fn parse_capability(value: &str) -> std::result::Result<Capability, &'static str> {
    match value {
        "discover" => Ok(Capability::Discover),
        "invoke" => Ok(Capability::Invoke),
        "admin" => Ok(Capability::Admin),
        _ => Err("expected discover, invoke or admin"),
    }
}

fn parse_principal_kind(value: &str) -> std::result::Result<PrincipalKind, &'static str> {
    match value {
        "admin" => Ok(PrincipalKind::Admin),
        "member" => Ok(PrincipalKind::Member),
        "agent" => Ok(PrincipalKind::Agent),
        "service" => Ok(PrincipalKind::Service),
        _ => Err("expected admin, member, agent or service"),
    }
}
