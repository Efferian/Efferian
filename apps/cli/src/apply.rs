mod manifest;
mod preflight;

use std::path::{Path, PathBuf};

use clap::Args;
use efferian_client::{
    AccountBindingPut, AccountPut, ClientError, DiscoverSelection, GrantOutcome, HubClient,
    Outcome, PrincipalPut, PrincipalRef, PutGrant,
};
use efferian_protocol::{Capability, GrantScope, TraceId, error_codes, json_fits_byte_limit};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::support::{MAX_INPUT_BYTES, mutation_outcome_unknown, read_input};
use crate::{CliError, Result, Runtime};

use manifest::{GrantScopeInput, Manifest};
use preflight::{AccountKey, Catalog, Prepared};

const MAX_APPLY_PUT_BYTES: usize = 256 * 1024;

fn put_body_fits(request: &impl Serialize) -> bool {
    json_fits_byte_limit(request, MAX_APPLY_PUT_BYTES)
}

fn check_put_body(stage: &str, resource: &str, request: &impl Serialize) -> Result<()> {
    if !put_body_fits(request) {
        return Err(preflight::identified(
            stage,
            resource,
            "serialized request exceeds 256 KiB",
        ));
    }
    Ok(())
}

#[derive(Args)]
pub(crate) struct ApplyArgs {
    /// YAML manifest path, or - to read from stdin.
    #[arg(short = 'f', long, value_name = "FILE")]
    file: PathBuf,
    /// Validate the manifest and its references without writing to the Hub.
    #[arg(long)]
    dry_run: bool,
    /// Refresh discovery for all upstreams referenced by the manifest.
    #[arg(long)]
    discover: bool,
    /// Publish the profiles applied by this run.
    #[arg(long)]
    publish: bool,
}

pub(crate) async fn run(args: ApplyArgs, runtime: &Runtime) -> Result<()> {
    let raw = Zeroizing::new(read_input(&args.file, MAX_INPUT_BYTES)?);
    let manifest = Manifest::parse(&raw)?;
    drop(raw);
    let source_dir =
        (args.file != Path::new("-")).then(|| args.file.parent().unwrap_or(Path::new(".")));
    let identity = runtime.client.me().await?;
    let prepared = Prepared::new(manifest, &identity, source_dir)?;
    let catalog = prepared.preflight(&runtime.client, &identity).await?;

    let mut report = Report {
        dry_run: args.dry_run,
        operations: Vec::new(),
        failure: None,
    };
    let result = if args.dry_run {
        Ok(())
    } else {
        apply(
            prepared,
            catalog,
            &identity.principal.name,
            &args,
            &runtime.client,
            &mut report,
        )
        .await
    };
    runtime.output.print(&report)?;
    result
}

async fn apply(
    prepared: Prepared,
    mut catalog: Catalog,
    caller: &str,
    args: &ApplyArgs,
    client: &HubClient,
    report: &mut Report,
) -> Result<()> {
    for index in prepared.principal_order {
        let input = &prepared.principals[index];
        let request = PrincipalPut {
            kind: input.kind,
            owner_principal_id: input.owner.resolve(|name| catalog.principal(name))?,
            managed_by_principal_id: input.managed_by.resolve(|name| catalog.principal(name))?,
            inherit_owner_bindings: input.inherit_owner_bindings,
            is_orchestrator: input.is_orchestrator,
            allowed_node_tags: input.allowed_node_tags.clone(),
            observe_executions: input.observe_executions,
        };
        let response = report.check(
            "principal",
            &input.name,
            client.put_principal(&input.name, &request).await,
        )?;
        report.outcome("principal", &input.name, response.outcome);
        catalog.store_principal(&input.name, &response.principal);
    }

    for input in prepared.upstreams {
        let request = input.request();
        let response = report.check(
            "upstream",
            &input.slug,
            client.put_upstream(&input.slug, &request).await,
        )?;
        report.outcome("upstream", &input.slug, response.outcome);
        catalog
            .upstreams
            .insert(input.slug, response.upstream.into());
    }

    for input in prepared.accounts {
        let scope = input.key.scope(caller, &catalog)?;
        let request = AccountPut {
            upstream_id: input
                .upstream
                .as_deref()
                .map(|slug| catalog.upstream(slug).map(|item| item.id))
                .transpose()?,
            secret: input.secret,
        };
        let slug = &input.key.slug;
        let resource = match &input.key.owner {
            Some(owner) => format!("private/{owner}/{slug}"),
            None => format!("shared/{slug}"),
        };
        let response = report.check(
            "account",
            &resource,
            client.put_account(slug, &scope, &request).await,
        )?;
        report.outcome("account", &resource, response.outcome);
        catalog.accounts.insert(input.key, response.account);
    }

    for input in prepared.bindings {
        let principal = if input.use_caller_alias {
            PrincipalRef::Me
        } else {
            PrincipalRef::Id(catalog.principal(&input.principal)?)
        };
        let account_id = catalog.account(&input.account)?.account_id;
        let resource = format!("{}/{}", input.principal, input.upstream);
        let response = report.check(
            "account_binding",
            &resource,
            client
                .put_account_binding(
                    principal,
                    &input.upstream,
                    &AccountBindingPut::ById { account_id },
                )
                .await,
        )?;
        report.outcome("account_binding", &resource, response.outcome);
    }

    for item in prepared.discovery {
        if catalog.upstream(&item.upstream)?.discovered && !args.discover {
            continue;
        }
        let request = if let Some(key) = item.account {
            DiscoverSelection::ById {
                account_id: catalog.account(&key)?.account_id,
            }
        } else {
            DiscoverSelection::Bound {}
        };
        let response = report.check(
            "discover",
            &item.upstream,
            client.discover_upstream(&item.upstream, &request).await,
        )?;
        report.operations.push(Operation {
            stage: "discover",
            resource: item.upstream,
            outcome: None,
            discovered_tool_count: Some(response.discovered_tool_count),
        });
    }

    for input in prepared.tools {
        let request = input.resolve(
            |slug| Ok(catalog.upstream(slug)?.id),
            |slug| Ok(catalog.account(&AccountKey::shared(slug))?.account_id),
        )?;
        let response = report.check(
            "tool",
            &input.slug,
            client.put_tool(&input.slug, &request).await,
        )?;
        report.outcome("tool", &input.slug, response.outcome);
        catalog.tools.insert(input.slug, response.tool.into());
    }

    for input in &prepared.profiles {
        let request = input.request(|slug| {
            let tool = catalog.tool(slug)?;
            Ok((tool.id, tool.current_version))
        })?;
        if let Err(error) = check_put_body("profile", &input.slug, &request) {
            report.failure = Some(Failure {
                stage: "profile",
                resource: input.slug.clone(),
                code: Some(error_codes::BODY_TOO_LARGE.to_owned()),
                trace_id: None,
                outcome_unknown: false,
            });
            return Err(error);
        }
        let response = report.check(
            "profile",
            &input.slug,
            client.put_profile(&input.slug, &request).await,
        )?;
        report.outcome("profile", &input.slug, response.outcome);
        catalog
            .profiles
            .insert(input.slug.clone(), response.profile.summary.profile_id);
    }

    if args.publish {
        for input in &prepared.profiles {
            let response = report.check(
                "publish",
                &input.slug,
                client.publish_profile(&input.slug).await,
            )?;
            report.outcome("publish", &input.slug, response.outcome);
        }
    }

    for input in prepared.grants {
        let (scope, scope_name) = match input.scope {
            GrantScopeInput::Global {} => (GrantScope::Global, "global".to_owned()),
            GrantScopeInput::Profile { profile } => (
                GrantScope::Profile(catalog.profile(&profile)?),
                format!("profile/{profile}"),
            ),
        };
        let capability = match input.capability {
            Capability::Discover => "discover",
            Capability::Invoke => "invoke",
            Capability::Admin => "admin",
        };
        let resource = format!("{}/{capability}/{scope_name}", input.principal);
        let request = PutGrant {
            principal_id: catalog.principal(&input.principal)?,
            capability: input.capability,
            scope,
        };
        let response = report.check("grant", &resource, client.put_grant(&request).await)?;
        let outcome = match response.outcome {
            GrantOutcome::Created => Outcome::Created,
            GrantOutcome::Unchanged => Outcome::Unchanged,
        };
        report.outcome("grant", &resource, outcome);
    }
    Ok(())
}

#[derive(Serialize)]
struct Report {
    dry_run: bool,
    operations: Vec<Operation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    failure: Option<Failure>,
}

#[derive(Serialize)]
struct Operation {
    stage: &'static str,
    resource: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    outcome: Option<Outcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    discovered_tool_count: Option<usize>,
}

#[derive(Serialize)]
struct Failure {
    stage: &'static str,
    resource: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trace_id: Option<TraceId>,
    outcome_unknown: bool,
}

impl Report {
    fn outcome(&mut self, stage: &'static str, resource: &str, outcome: Outcome) {
        self.operations.push(Operation {
            stage,
            resource: resource.to_owned(),
            outcome: Some(outcome),
            discovered_tool_count: None,
        });
    }

    fn check<T>(
        &mut self,
        stage: &'static str,
        resource: &str,
        result: std::result::Result<T, ClientError>,
    ) -> Result<T> {
        result.map_err(|error| {
            let problem = error.problem();
            let outcome_unknown = mutation_outcome_unknown(&error);
            self.failure = Some(Failure {
                stage,
                resource: resource.to_owned(),
                code: error.diagnostic_code().map(str::to_owned),
                trace_id: problem.map(|problem| problem.trace_id),
                outcome_unknown,
            });
            let suffix = if outcome_unknown {
                ". The outcome of the last request is unknown"
            } else {
                ""
            };
            CliError::message(format!(
                "apply failed at {stage} {resource} ({error}){suffix}"
            ))
        })
    }
}
