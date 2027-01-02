use std::{
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use clap::{Args, Subcommand};
use efferian_client::{MintToken, PrincipalPut, SubjectPageQuery};
use efferian_protocol::{Capability, PrincipalId, PrincipalKind, TokenId};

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
    /// Remove a disabled managed agent by ID if no references block removal.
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
    #[arg(long)]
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
        conflicts_with_all = ["principal_id", "label", "max_capability",
            "withhold_sensitive", "ttl", "expires_at_ms"])]
    file: Option<PathBuf>,
    #[arg(long, required_unless_present = "file")]
    label: Option<String>,
    #[arg(long, value_parser = parse_capability)]
    max_capability: Option<Capability>,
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
    fn request(self) -> Result<MintToken> {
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
        Ok(MintToken {
            principal_id,
            label,
            max_capability: self.max_capability,
            limits: None,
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
                let result = client.mint_token(&args.request()?).await?;
                write_token(result.token.expose_secret()).map_err(|error| {
                    let revoke = if runtime.local {
                        format!(
                            "Revoke it with 'efferian --local token revoke {}' using the same --config-dir",
                            result.token_id
                        )
                    } else {
                        format!(
                            "Revoke it with 'efferian token revoke {}' using the same --config-dir and --context (or an unrestricted authorized operator token for the same installation if the current token is narrowed)",
                            result.token_id
                        )
                    };
                    CliError::message(format!(
                        "Token {} was issued, but writing the credential failed. {revoke}. {error}",
                        result.token_id
                    ))
                })?;
                crate::support::write_stderr_safe(&format!("Token ID {}\n", result.token_id));
                Ok(())
            }
            Self::Revoke { id } => {
                client.revoke_token(id).await?;
                runtime.output.done()
            }
        }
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
