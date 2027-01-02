use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    num::NonZeroU64,
    path::Path,
};

use clap::Subcommand;
use efferian_protocol::{
    AccountExpected, AccountId, AccountKind, AccountPin, AccountPutRequest, AccountSecretPayload,
    AccountTarget, MAX_API_BODY_BYTES, SharedAccount, UpstreamId, ZeroizingBytes, validate_slug,
};

use crate::{CliError, Result, Runtime, support::read_private_bounded};

#[derive(Subcommand)]
pub(crate) enum AccountCommand {
    /// Read shared account metadata. The secret is never returned.
    Get {
        slug: String,
        #[arg(long, required = true)]
        shared: bool,
    },
    /// Create a shared account or rotate its secret at an exact version.
    Put {
        slug: String,
        #[arg(long, required = true)]
        shared: bool,
        /// Restrict this HTTP credential to one upstream. Omit for managed tools.
        #[arg(long)]
        upstream_id: Option<UpstreamId>,
        /// Read the complete account secret JSON from a named variable or file.
        #[arg(long, value_name = "env:NAME|file:PATH")]
        secret_from: String,
        #[arg(long, requires = "secret_version")]
        account_id: Option<AccountId>,
        #[arg(long, requires = "account_id", value_parser = crate::support::parse_positive_i64)]
        secret_version: Option<NonZeroU64>,
    },
}

impl AccountCommand {
    pub(crate) async fn run(self, runtime: &Runtime) -> Result<()> {
        let slug = match &self {
            Self::Get { slug, .. } | Self::Put { slug, .. } => slug,
        };
        validate_slug(slug).map_err(|_| CliError::message("invalid account slug"))?;
        match self {
            Self::Get { slug, .. } => runtime
                .output
                .print(&runtime.client.get_shared_account(&slug).await?),
            Self::Put {
                slug,
                secret_from,
                upstream_id,
                account_id,
                secret_version,
                ..
            } => {
                let expected = match (account_id, secret_version) {
                    (None, None) => AccountExpected::Absent,
                    (Some(account_id), Some(secret_version)) => AccountExpected::Existing {
                        account_id,
                        secret_version,
                    },
                    _ => {
                        return Err(CliError::message(
                            "supply both --account-id and --secret-version",
                        ));
                    }
                };
                let secret = read_secret(&secret_from, runtime.local_config_dir.as_deref())?;
                let target = match upstream_id {
                    Some(upstream_id) if secret.kind() == AccountKind::HttpAuth => {
                        AccountTarget::Upstream { upstream_id }
                    }
                    Some(_) => {
                        return Err(CliError::message(
                            "an upstream account requires an http_auth secret",
                        ));
                    }
                    None => AccountTarget::Managed,
                };
                let request = AccountPutRequest {
                    expected,
                    target,
                    secret,
                };
                super::check_body(&slug, "account", &request)?;
                // Never echo server-supplied 400 detail/path on a request that
                // transmits secret material.
                let response = runtime.client.put_shared_account(&slug, &request).await?;
                runtime.output.print(&response).map_err(|error| {
                    CliError::message(format!(
                        "could not print confirmed shared account {} ({}, {}, secret_version {}). {error}",
                        response.account.slug,
                        super::outcome_label(response.outcome),
                        response.account.account_id,
                        response.account.secret_version
                    ))
                })
            }
        }
    }
}

fn read_secret(source: &str, local_config_dir: Option<&Path>) -> Result<AccountSecretPayload> {
    let bytes = match source.split_once(':') {
        Some(("env", name)) if !name.is_empty() && !name.contains('=') => {
            let raw = ZeroizingBytes::from(
                env::var_os(name)
                    .ok_or_else(|| {
                        CliError::message("missing or non-UTF-8 secret environment variable")
                    })?
                    .into_encoded_bytes(),
            );
            if std::str::from_utf8(&raw).is_err() {
                return Err(CliError::message(
                    "missing or non-UTF-8 secret environment variable",
                ));
            }
            raw
        }
        Some(("file", path)) if !path.is_empty() => {
            let path = Path::new(path);
            if let Some(config_dir) = local_config_dir {
                super::preparation::local::read_local_private_input(
                    path,
                    config_dir,
                    MAX_API_BODY_BYTES as u64,
                )?
            } else {
                read_private_bounded(path, MAX_API_BODY_BYTES as u64)?
            }
        }
        _ => {
            return Err(CliError::message(
                "expected --secret-from env:NAME or file:PATH",
            ));
        }
    };
    if bytes.len() > MAX_API_BODY_BYTES {
        return Err(CliError::message("account secret exceeds the input limit"));
    }
    let payload: AccountSecretPayload = serde_json::from_slice(&bytes)
        .map_err(|_| CliError::message("invalid account secret JSON"))?;
    payload
        .validate()
        .map_err(|_| CliError::message("invalid account secret"))?;
    Ok(payload)
}

// Within a single command, every reference to a slug must use the same
// credential version. The Hub independently checks this pin on every request.
#[derive(Default)]
pub(super) struct SharedAccounts {
    by_slug: BTreeMap<String, SharedAccount>,
    ids: BTreeSet<AccountId>,
}

impl SharedAccounts {
    pub async fn resolve(
        &mut self,
        runtime: &Runtime,
        slug: &str,
        expected_kind: Option<AccountKind>,
        target: AccountTarget,
    ) -> Result<AccountPin> {
        let account = if let Some(account) = self.by_slug.get(slug) {
            account
        } else {
            let account = runtime
                .client
                .get_shared_account(slug)
                .await
                .map_err(|error| {
                    CliError::scoped_redacted(format!("shared account {slug}: "), error.into())
                })?;
            if !account.available {
                return Err(CliError::message(format!(
                    "shared account {slug} is unavailable"
                )));
            }
            if !self.ids.insert(account.account_id) {
                return Err(CliError::message(format!(
                    "shared account {slug} returned duplicate account_id {}",
                    account.account_id
                )));
            }
            self.by_slug.entry(slug.to_owned()).or_insert(account)
        };
        if account.target != target {
            return Err(CliError::message(format!(
                "shared account {slug} has a different target"
            )));
        }
        if expected_kind != Some(account.kind) {
            return Err(CliError::message(format!(
                "shared account {slug} has the wrong kind"
            )));
        }
        Ok(account.pin())
    }
}
