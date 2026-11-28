use std::path::PathBuf;

use clap::{Args, Subcommand};
use efferian_client::{
    AccountBindingPut, AccountBindingQuery, AccountListQuery, AccountPut, AccountScope, HubClient,
    OwnIdentity, PrincipalRef,
};
use efferian_protocol::{
    AccountId, AccountSecretPayload, AccountVisibility, HttpAuthSecret, PrincipalId, PrincipalKind,
    UpstreamId,
};

use crate::{
    CliError, Result, Runtime,
    support::{
        MAX_INPUT_BYTES, Pagination, decode_json_input, mutation_outcome_unknown,
        read_bearer_with_limit, read_private_input,
    },
};

#[derive(Subcommand)]
pub(crate) enum AccountCommand {
    /// Create an account from a credential supplied on stdin or in a private file.
    Add {
        #[command(flatten)]
        account: AccountKey,
        /// Associated upstream slug or ID, if the credential is upstream-specific.
        #[arg(long)]
        upstream: Option<String>,
        #[command(flatten)]
        secret: SecretInput,
    },
    /// List accounts in the requested namespace.
    List {
        #[command(flatten)]
        selector: AccountSelector,
        #[command(flatten)]
        page: Pagination,
    },
    /// Show account metadata.
    Get(AccountKey),
    /// Replace an account's existing credential.
    Rotate {
        #[command(flatten)]
        account: AccountKey,
        #[command(flatten)]
        secret: SecretInput,
    },
    /// Bind an account to an upstream for a principal.
    Bind(BindArgs),
    /// Remove a principal's binding for an upstream.
    Unbind {
        upstream: String,
        #[arg(long, default_value = "me")]
        principal: PrincipalRef,
    },
    /// List visible account bindings.
    Bindings {
        #[arg(long, value_name = "ID_OR_ME")]
        principal: Option<PrincipalRef>,
        #[arg(long, value_name = "SLUG_OR_ID")]
        upstream: Option<String>,
        #[command(flatten)]
        page: Pagination,
    },
    /// Remove an unreferenced account.
    Rm(AccountKey),
}

#[derive(Args)]
pub(crate) struct AccountKey {
    slug: String,
    #[command(flatten)]
    selector: AccountSelector,
}

#[derive(Args)]
pub(crate) struct AccountSelector {
    /// Account namespace (private or shared).
    #[arg(long, value_parser = parse_visibility)]
    visibility: Option<AccountVisibility>,
    /// Owner of a private account.
    #[arg(long)]
    owner: Option<PrincipalId>,
}

impl AccountSelector {
    async fn scope(&self, client: &HubClient) -> Result<AccountScope> {
        Ok(AccountScope {
            visibility: self.visibility,
            owner: normalize_owner(client, self.owner).await?,
        })
    }
}

#[derive(Args)]
#[group(required = true, multiple = false)]
pub(crate) struct SecretInput {
    /// Read a JSON account-secret payload from stdin.
    #[arg(long)]
    secret_stdin: bool,
    /// Read a JSON account-secret payload from a private file.
    #[arg(long, value_name = "PATH")]
    secret_file: Option<PathBuf>,
    /// Read the bearer value from stdin instead of a JSON payload.
    #[arg(long)]
    bearer_stdin: bool,
}

impl SecretInput {
    fn read(self) -> Result<AccountSecretPayload> {
        let secret = if self.bearer_stdin {
            read_bearer_payload()?
        } else {
            let path = match (self.secret_stdin, self.secret_file.as_deref()) {
                (true, None) => None,
                (false, Some(path)) => Some(path),
                _ => return Err(CliError::message("select one credential input")),
            };
            let bytes = read_private_input(path, MAX_INPUT_BYTES)?;
            decode_json_input(&bytes)?
        };
        secret
            .validate()
            .map_err(|_| CliError::message("invalid account credential"))?;
        Ok(secret)
    }
}

#[derive(Args)]
pub(crate) struct BindArgs {
    upstream: String,
    #[arg(long, default_value = "me")]
    principal: PrincipalRef,
    #[command(flatten)]
    account: BindingTarget,
    #[arg(long, requires = "account_slug", value_parser = parse_visibility)]
    visibility: Option<AccountVisibility>,
    #[arg(long, requires = "account_slug")]
    owner: Option<PrincipalId>,
}

#[derive(Args)]
#[group(required = true, multiple = false)]
struct BindingTarget {
    #[arg(long)]
    account_id: Option<AccountId>,
    #[arg(long)]
    account_slug: Option<String>,
    /// Create or rotate your private account and bind it using a bearer read from stdin.
    #[arg(long)]
    bearer_stdin: bool,
}

impl AccountCommand {
    pub(crate) async fn run(self, runtime: &Runtime) -> Result<()> {
        let client = &runtime.client;
        let output = runtime.output;
        match self {
            Self::Add {
                account,
                upstream,
                secret,
            } => {
                let secret = secret.read()?;
                let scope = account.selector.scope(client).await?;
                let upstream_id = resolve_optional_upstream(client, upstream.as_deref()).await?;
                let result = client
                    .put_account(
                        &account.slug,
                        &scope,
                        &AccountPut {
                            upstream_id,
                            secret,
                        },
                    )
                    .await?;
                output.print(&result)
            }
            Self::List { selector, page } => {
                let scope = selector.scope(client).await?;
                let result = page
                    .collect(async |page| {
                        client
                            .list_accounts(&AccountListQuery { scope, page })
                            .await
                    })
                    .await?;
                output.print(&result)
            }
            Self::Get(account) => {
                let scope = account.selector.scope(client).await?;
                output.print(&client.get_account(&account.slug, &scope).await?)
            }
            Self::Rotate { account, secret } => {
                let secret = secret.read()?;
                let mut scope = account.selector.scope(client).await?;
                let previous = client.get_account(&account.slug, &scope).await?;
                if previous.kind != secret.kind() {
                    return Err(CliError::message(
                        "credential kind differs from the existing account",
                    ));
                }
                scope.visibility = Some(previous.visibility);
                let body = AccountPut {
                    upstream_id: previous.upstream_id,
                    secret,
                };
                output.print(&client.put_account(&account.slug, &scope, &body).await?)
            }
            Self::Bind(args) => bind(runtime, args).await,
            Self::Unbind {
                upstream,
                principal,
            } => {
                client.delete_account_binding(principal, &upstream).await?;
                output.done()
            }
            Self::Bindings {
                principal,
                upstream,
                page,
            } => {
                let principal_id = match principal {
                    None => None,
                    Some(PrincipalRef::Me) => Some(client.me().await?.principal.principal_id),
                    Some(PrincipalRef::Id(id)) => Some(id),
                };
                let upstream_id = resolve_optional_upstream(client, upstream.as_deref()).await?;
                let result = page
                    .collect(async |page| {
                        client
                            .list_account_bindings(&AccountBindingQuery {
                                principal_id,
                                upstream_id,
                                page,
                            })
                            .await
                    })
                    .await?;
                output.print(&result)
            }
            Self::Rm(account) => {
                let scope = account.selector.scope(client).await?;
                client.delete_account(&account.slug, &scope).await?;
                output.done()
            }
        }
    }
}

async fn bind(runtime: &Runtime, args: BindArgs) -> Result<()> {
    let client = &runtime.client;
    if args.account.bearer_stdin {
        if args.principal != PrincipalRef::Me {
            return Err(CliError::message(
                "use --bearer-stdin only when binding your own account",
            ));
        }
        let secret = read_bearer_payload()?;
        let who = client.me().await?;
        let upstream_id = caller_bound_upstream(&who, &args.upstream)?;
        let slug = upstream_id.to_string();
        let response = client
            .put_account(
                &slug,
                &AccountScope::default(),
                &AccountPut {
                    upstream_id: Some(upstream_id),
                    secret,
                },
            )
            .await?;
        let account_id = response.account.account_id;
        let result = client
            .put_account_binding(
                PrincipalRef::Me,
                &args.upstream,
                &AccountBindingPut::ById { account_id },
            )
            .await
            .map_err(|error| {
                let state = if mutation_outcome_unknown(&error) {
                    "binding outcome is uncertain"
                } else {
                    "binding failed"
                };
                CliError::message(format!(
                    "account {account_id} is saved, but {state}. {error}"
                ))
            })?;
        return runtime.output.print(&result);
    }

    let body = match (args.account.account_id, args.account.account_slug) {
        (Some(account_id), None) => AccountBindingPut::ById { account_id },
        (None, Some(account_slug)) => AccountBindingPut::BySlug {
            account_slug,
            visibility: args.visibility,
            owner: normalize_owner(client, args.owner).await?,
        },
        _ => return Err(CliError::message("select one account to bind")),
    };
    runtime.output.print(
        &client
            .put_account_binding(args.principal, &args.upstream, &body)
            .await?,
    )
}

fn read_bearer_payload() -> Result<AccountSecretPayload> {
    Ok(AccountSecretPayload::HttpAuth {
        auth: HttpAuthSecret::Bearer {
            token: read_bearer_with_limit(None, MAX_INPUT_BYTES)?,
        },
    })
}

async fn normalize_owner(
    client: &HubClient,
    owner: Option<PrincipalId>,
) -> Result<Option<PrincipalId>> {
    let Some(owner) = owner else {
        return Ok(None);
    };
    let caller = client.me().await?.principal;
    if caller.kind != PrincipalKind::Admin && caller.principal_id == owner {
        return Ok(None);
    }
    Ok(Some(owner))
}

async fn resolve_optional_upstream(
    client: &HubClient,
    lookup: Option<&str>,
) -> Result<Option<UpstreamId>> {
    let Some(lookup) = lookup else {
        return Ok(None);
    };
    if let Ok(id) = lookup.parse() {
        return Ok(Some(id));
    }

    let who = client.me().await?;
    let id = if who.principal.kind == PrincipalKind::Admin {
        client.get_upstream(lookup).await?.summary.upstream_id
    } else {
        caller_bound_upstream(&who, lookup)?
    };
    Ok(Some(id))
}

fn caller_bound_upstream(who: &OwnIdentity, slug: &str) -> Result<UpstreamId> {
    who.caller_bound_upstreams
        .iter()
        .find(|upstream| upstream.slug == slug)
        .map(|upstream| upstream.upstream_id)
        .ok_or_else(|| CliError::message(format!("caller-bound upstream {slug:?} is not visible")))
}

pub(super) fn parse_visibility(
    value: &str,
) -> std::result::Result<AccountVisibility, &'static str> {
    match value {
        "private" => Ok(AccountVisibility::Private),
        "shared" => Ok(AccountVisibility::Shared),
        _ => Err("expected private or shared"),
    }
}
