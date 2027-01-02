use std::{num::NonZeroU64, path::PathBuf};

use clap::Subcommand;
use efferian_protocol::{
    AccountKind, AccountTarget, UpstreamDiscoverRequest, UpstreamExpected, UpstreamId,
    UpstreamPutRequest, validate_slug,
};

use super::{accounts::SharedAccounts, check_body};
use crate::{
    CliError, Result, Runtime,
    source::{MAX_FILE_BYTES, yaml},
    support::read_regular_file,
};

pub(super) const CONTEXT_APPROVAL: &str = "Set context_approved to true only after you verify that the upstream has no hidden shared \
     context between calls, such as a browser's current page. The Hub cannot verify this. \
     If unsure, keep it false.";

#[derive(Subcommand)]
pub(crate) enum UpstreamCommand {
    /// Register a destination or change its context approval at an exact version.
    #[command(after_help = CONTEXT_APPROVAL)]
    Add {
        slug: String,
        /// Registration YAML with URL, literal headers, mode and explicit approval.
        #[arg(short = 'f', long, value_name = "FILE")]
        file: PathBuf,
        #[arg(long, requires = "config_version")]
        upstream_id: Option<UpstreamId>,
        #[arg(long, requires = "upstream_id", value_parser = crate::support::parse_positive_i64)]
        config_version: Option<NonZeroU64>,
    },
    /// Read the destination and last successful catalog without refreshing it.
    Get { slug: String },
    /// Contact the upstream and replace its catalog on success.
    Discover {
        slug: String,
        /// Send this upstream's shared HTTP credential. Omit for anonymous discovery.
        #[arg(long, value_name = "SLUG")]
        account: Option<String>,
    },
}

impl UpstreamCommand {
    pub(crate) async fn run(self, runtime: &Runtime) -> Result<()> {
        let slug = match &self {
            Self::Add { slug, .. } | Self::Get { slug } | Self::Discover { slug, .. } => slug,
        };
        validate_slug(slug).map_err(|_| CliError::message("invalid upstream slug"))?;
        let client = &runtime.client;
        match self {
            Self::Add {
                slug,
                file,
                upstream_id,
                config_version,
            } => {
                let expected = match (upstream_id, config_version) {
                    (None, None) => UpstreamExpected::Absent,
                    (Some(upstream_id), Some(config_version)) => UpstreamExpected::Existing {
                        upstream_id,
                        config_version,
                    },
                    _ => {
                        return Err(CliError::message(
                            "supply both --upstream-id and --config-version",
                        ));
                    }
                };
                let raw = match runtime.local_config_dir.as_deref() {
                    Some(config_dir) => {
                        let file = super::preparation::local::check_local_path(&file, config_dir)?;
                        super::preparation::local::read_local_input(
                            &file,
                            config_dir,
                            MAX_FILE_BYTES,
                        )?
                        .0
                    }
                    None => read_regular_file(&file, MAX_FILE_BYTES)?,
                };
                let mut input = yaml::document(&raw, "")?;
                // Only explicit command-line arguments can authorize an update.
                if input.get("expected").is_some() {
                    return Err(CliError::message(
                        "unexpected field /expected in registration",
                    ));
                }
                input["expected"] = serde_json::to_value(expected)?;
                let mut request: UpstreamPutRequest = yaml::decode(&input, "registration")?;
                request
                    .normalize()
                    .map_err(|error| CliError::message(error.public_detail()))?;
                check_body(&slug, "upstream", &request)?;
                client.verify_identity().await?;
                let response = client
                    .put_upstream(&slug, &request)
                    .await
                    .map_err(|error| {
                        CliError::message(crate::support::format_client_error(&error))
                    })?;
                runtime.output.print(&response).map_err(|error| {
                    CliError::message(format!(
                        "could not print confirmed upstream {} ({}, {}, config_version {}). {error}",
                        response.upstream.slug,
                        super::outcome_label(response.outcome),
                        response.upstream.upstream_id,
                        response.upstream.config_version
                    ))
                })
            }
            Self::Get { slug } => runtime.output.print(&client.get_upstream(&slug).await?),
            Self::Discover { slug, account } => {
                if let Some(name) = &account {
                    validate_slug(name).map_err(|_| CliError::message("invalid account slug"))?;
                }
                let upstream = client.get_upstream(&slug).await?.upstream;
                if !upstream.available {
                    return Err(CliError::message("upstream is unavailable"));
                }
                let upstream_id = upstream.upstream_id;
                let account = match account {
                    None => None,
                    Some(name) => Some(
                        SharedAccounts::default()
                            .resolve(
                                runtime,
                                &name,
                                Some(AccountKind::HttpAuth),
                                AccountTarget::Upstream { upstream_id },
                            )
                            .await?,
                    ),
                };
                let request = UpstreamDiscoverRequest {
                    upstream_id,
                    config_version: upstream.config_version,
                    account,
                };
                let detail = client.discover_upstream(&slug, &request).await?;
                if detail.upstream != upstream {
                    return Err(CliError::message(
                        "discovery returned a different registration",
                    ));
                }
                runtime.output.print(&detail).map_err(|error| {
                    let discovered = detail
                        .discovered_at_ms
                        .map_or_else(|| "none".to_owned(), |ms| ms.to_string());
                    CliError::message(format!(
                        "could not print confirmed discovery of {} ({}, discovered_at_ms {}, {} tools). {error}",
                        detail.upstream.slug,
                        detail.upstream.upstream_id,
                        discovered,
                        detail.tools.len()
                    ))
                })
            }
        }
    }
}
