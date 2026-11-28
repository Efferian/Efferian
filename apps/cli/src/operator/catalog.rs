use std::collections::BTreeMap;

use clap::Subcommand;
use efferian_client::{DiscoverSelection, PutUpstream};
use efferian_protocol::{AccountId, AccountVisibility, validate::validate_http_header_name};

use crate::{CliError, Result, Runtime, execute, support::Pagination};

use super::accounts::parse_visibility;

#[derive(Subcommand)]
pub(crate) enum UpstreamCommand {
    /// Create or update an upstream.
    Add {
        slug: String,
        #[arg(long)]
        url: String,
        /// Add a non-secret HTTP header as NAME=VALUE.
        #[arg(long)]
        header: Vec<String>,
    },
    /// List upstreams.
    List {
        #[command(flatten)]
        page: Pagination,
    },
    /// Show upstream configuration and discovered tools.
    Get { slug: String },
    /// Refresh the upstream's discovered tools.
    Discover {
        slug: String,
        #[arg(long, conflicts_with = "account_slug")]
        account_id: Option<AccountId>,
        #[arg(long)]
        account_slug: Option<String>,
        #[arg(long, requires = "account_slug", value_parser = parse_visibility)]
        visibility: Option<AccountVisibility>,
    },
    /// Disable an upstream.
    Disable { slug: String },
    /// Enable an upstream.
    Enable { slug: String },
    /// Remove an upstream.
    Rm { slug: String },
}

impl UpstreamCommand {
    pub(crate) async fn run(self, runtime: &Runtime) -> Result<()> {
        let client = &runtime.client;
        let output = runtime.output;
        match self {
            Self::Add { slug, url, header } => {
                let headers = parse_headers(header)?;
                output.print(
                    &client
                        .put_upstream(&slug, &PutUpstream { url, headers })
                        .await?,
                )
            }
            Self::List { page } => output.print(
                &page
                    .collect(async |query| client.list_upstreams(&query).await)
                    .await?,
            ),
            Self::Get { slug } => output.print(&client.get_upstream(&slug).await?),
            Self::Discover {
                slug,
                account_id,
                account_slug,
                visibility,
            } => {
                let selection = match (account_id, account_slug) {
                    (Some(account_id), _) => DiscoverSelection::ById { account_id },
                    (None, Some(account_slug)) => DiscoverSelection::BySlug {
                        account_slug,
                        visibility,
                    },
                    (None, None) => DiscoverSelection::Bound {},
                };
                output.print(&client.discover_upstream(&slug, &selection).await?)
            }
            Self::Disable { slug } => {
                client.disable_upstream(&slug).await?;
                output.done()
            }
            Self::Enable { slug } => {
                client.enable_upstream(&slug).await?;
                output.done()
            }
            Self::Rm { slug } => {
                client.delete_upstream(&slug).await?;
                output.done()
            }
        }
    }
}

fn parse_headers(values: Vec<String>) -> Result<Option<BTreeMap<String, String>>> {
    if values.is_empty() {
        return Ok(None);
    }
    let mut headers = BTreeMap::new();
    for header in values {
        let (name, value) = header
            .split_once('=')
            .ok_or_else(|| CliError::message("expected a header in NAME=VALUE form"))?;
        validate_http_header_name(name).map_err(|_| CliError::message("invalid header name"))?;
        if headers
            .insert(name.to_ascii_lowercase(), value.to_owned())
            .is_some()
        {
            return Err(CliError::message("duplicate header name"));
        }
    }
    Ok(Some(headers))
}

#[derive(Subcommand)]
pub(crate) enum ToolCommand {
    /// List catalog tools.
    List {
        #[command(flatten)]
        page: Pagination,
    },
    /// Show a catalog tool and its current revision.
    Get { slug: String },
    /// Test a catalog tool revision.
    Test(execute::ToolTestArgs),
    /// Disable a tool.
    Disable { slug: String },
    /// Enable a tool.
    Enable { slug: String },
    /// Remove a tool.
    Rm { slug: String },
}

impl ToolCommand {
    pub(crate) async fn run(self, runtime: &Runtime) -> Result<()> {
        let client = &runtime.client;
        let output = runtime.output;
        match self {
            Self::List { page } => output.print(
                &page
                    .collect(async |query| client.list_tools(&query).await)
                    .await?,
            ),
            Self::Get { slug } => output.print(&client.get_tool(&slug).await?),
            Self::Test(args) => execute::tool_test(runtime, args).await,
            Self::Disable { slug } => {
                client.disable_tool(&slug).await?;
                output.done()
            }
            Self::Enable { slug } => {
                client.enable_tool(&slug).await?;
                output.done()
            }
            Self::Rm { slug } => {
                client.delete_tool(&slug).await?;
                output.done()
            }
        }
    }
}

#[derive(Subcommand)]
pub(crate) enum ProfileCommand {
    /// List catalog profiles.
    List {
        #[command(flatten)]
        page: Pagination,
    },
    /// Show a profile and its draft bindings.
    Get { slug: String },
    /// Publish the profile's current draft.
    Publish { slug: String },
    /// Disable a profile.
    Disable { slug: String },
    /// Enable a profile.
    Enable { slug: String },
    /// Disable a published profile version.
    DisableVersion {
        slug: String,
        #[arg(value_parser = clap::value_parser!(u64).range(1..))]
        version: u64,
    },
    /// Remove a profile.
    Rm { slug: String },
}

impl ProfileCommand {
    pub(crate) async fn run(self, runtime: &Runtime) -> Result<()> {
        let client = &runtime.client;
        let output = runtime.output;
        match self {
            Self::List { page } => output.print(
                &page
                    .collect(async |query| client.list_profiles(&query).await)
                    .await?,
            ),
            Self::Get { slug } => output.print(&client.get_profile(&slug).await?),
            Self::Publish { slug } => output.print(&client.publish_profile(&slug).await?),
            Self::Disable { slug } => {
                client.disable_profile(&slug).await?;
                output.done()
            }
            Self::Enable { slug } => {
                client.enable_profile(&slug).await?;
                output.done()
            }
            Self::DisableVersion { slug, version } => {
                client.disable_profile_version(&slug, version).await?;
                output.done()
            }
            Self::Rm { slug } => {
                client.delete_profile(&slug).await?;
                output.done()
            }
        }
    }
}
