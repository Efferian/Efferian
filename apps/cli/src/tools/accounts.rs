use std::{collections::BTreeMap, env, num::NonZeroU64, path::Path};

use clap::Subcommand;
use efferian_protocol::{
    AccountExpected, AccountId, AccountKind, AccountPin, AccountPutRequest, AccountSecretPayload,
    MAX_API_BODY_BYTES, ZeroizingBytes, validate_slug,
};

use crate::{CliError, Result, Runtime, support::read_regular_file};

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
        /// Read the complete account secret JSON from a named variable or file.
        #[arg(long, value_name = "env:NAME|file:PATH")]
        secret_from: String,
        #[arg(long, requires = "secret_version")]
        account_id: Option<AccountId>,
        #[arg(long, requires = "account_id")]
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
                account_id,
                secret_version,
                ..
            } => {
                let expected = match (account_id, secret_version) {
                    (None, None) => AccountExpected::Absent {},
                    (Some(account_id), Some(secret_version)) => {
                        if i64::try_from(secret_version.get()).is_err() {
                            return Err(CliError::message("invalid --secret-version"));
                        }
                        AccountExpected::Existing {
                            account_id,
                            secret_version,
                        }
                    }
                    _ => {
                        return Err(CliError::message(
                            "supply both --account-id and --secret-version",
                        ));
                    }
                };
                let request = AccountPutRequest {
                    expected,
                    secret: read_secret(&secret_from)?,
                };
                super::check_body(&slug, "account", &request)?;
                runtime.client.verify_identity().await?;
                let response = runtime
                    .client
                    .put_shared_account(&slug, &request)
                    .await
                    .map_err(|error| {
                        CliError::message(crate::support::format_client_error(&error))
                    })?;
                runtime.output.print(&response)
            }
        }
    }
}

fn read_secret(source: &str) -> Result<AccountSecretPayload> {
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
            read_regular_file(Path::new(path), MAX_API_BODY_BYTES as u64)?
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
pub(super) struct SharedAccounts(BTreeMap<String, AccountPin>);

impl SharedAccounts {
    pub async fn resolve(
        &mut self,
        runtime: &Runtime,
        slug: &str,
        expected_kind: Option<AccountKind>,
    ) -> Result<AccountPin> {
        let pin = if let Some(pin) = self.0.get(slug) {
            *pin
        } else {
            let account = runtime.client.get_shared_account(slug).await?;
            if !account.available {
                return Err(CliError::message(format!(
                    "shared account {slug} is unavailable"
                )));
            }
            if self
                .0
                .iter()
                .any(|(other, pin)| pin.account_id == account.account_id && other != slug)
            {
                return Err(CliError::message(format!(
                    "shared account {slug} returned duplicate account_id {}",
                    account.account_id
                )));
            }
            self.0.insert(slug.to_owned(), account.pin());
            account.pin()
        };
        if expected_kind != Some(pin.kind) {
            return Err(CliError::message(format!(
                "shared account {slug} has the wrong kind"
            )));
        }
        Ok(pin)
    }
}
