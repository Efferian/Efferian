use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use clap::{Args, Subcommand};
use efferian_protocol::{
    API_CONTRACT_VERSION, DisableProfileRequest, DiscoveryMode, EditionId, ExecutionMode,
    MAX_PROFILE_BINDINGS, ProfileId, ProfilePlan, ProfilePlanRequest, Publication,
    PublicationBinding, PublicationDependencies, RevisionDetails, StaticAccountDependency, ToolId,
    ToolPins, UpstreamContractDependency, canonical_json_sha256, deserialize_object, error_codes,
    sha256_hex, validate_slug,
};
use serde::{Deserialize, Serialize};

use super::{
    artifacts::{
        Destination, Document, Prepared, absolute_name, parent, read_document, read_document_with,
        review_digest,
    },
    check_body,
    preparation::local::{check_local_path, read_local_input, reserve_local_out},
};
use crate::{
    CliError, Context, Output, Result, Runtime,
    source::{MAX_FILE_BYTES, resolve_relative, yaml},
    support::{present, read_regular_file},
};

#[derive(Subcommand)]
pub(crate) enum ProfileCommand {
    /// Preview a complete ordered profile, its changes and grant coverage.
    Plan {
        /// Prepared file written by stage.
        #[arg(short = 'f', long, value_name = "PREPARED")]
        file: PathBuf,
        /// YAML selecting the tools and public names in presentation order.
        #[arg(long, value_name = "YAML")]
        profile: PathBuf,
        /// New publication plan file. Save the command output for later review.
        #[arg(long, value_name = "PLAN")]
        out: PathBuf,
    },
    /// Read the current profile or a retained edition by ID.
    Get {
        slug: String,
        #[arg(long)]
        edition_id: Option<EditionId>,
    },
    /// Disable exactly the active edition returned by profile get.
    Disable {
        slug: String,
        #[arg(long)]
        profile_id: ProfileId,
        #[arg(long)]
        edition_id: EditionId,
        #[arg(long, value_parser = clap::value_parser!(u64).range(..=i64::MAX as u64))]
        access_revision: u64,
    },
}

#[derive(Args)]
pub(crate) struct PublishArgs {
    /// The same prepared file used for profile plan.
    #[arg(short = 'f', long, value_name = "PREPARED")]
    file: PathBuf,
    /// Reviewed publication plan. No new base or targets will be selected.
    #[arg(long, value_name = "PLAN")]
    plan: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileFile {
    slug: String,
    discovery_mode: DiscoveryMode,
    bindings: Vec<NamedBinding>,
}

// Derived structs would also admit positional arrays in place of mappings.
#[derive(Deserialize)]
#[serde(transparent)]
struct NamedBinding(#[serde(deserialize_with = "deserialize_object")] Binding);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    tool: String,
    public_name: String,
    #[serde(default, deserialize_with = "present")]
    description_override: Option<String>,
    #[serde(default)]
    curated_featured: bool,
    #[serde(default)]
    execution_mode: ExecutionMode,
    #[serde(default, deserialize_with = "present")]
    inline_wait_ms: Option<u32>,
}

struct Selection {
    slug: String,
    request: ProfilePlanRequest,
    revisions: BTreeMap<ToolId, Prepared>,
    prepared_digest: String,
    profile_digest: String,
}

impl Selection {
    // Both planning and publishing validate every local input. Only selected
    // dependencies go to the Hub. Never refresh pins or expand selectors here.
    fn read(
        context: &Context,
        prepared: &Path,
        profile: &Path,
        local_config_dir: Option<&Path>,
    ) -> Result<Self> {
        let verified = Document::<Prepared>::verify(prepared, context, local_config_dir)?;
        let bytes = match local_config_dir {
            Some(config_dir) => {
                let profile = check_local_path(profile, config_dir)?;
                read_local_input(&profile, config_dir, MAX_FILE_BYTES)?.0
            }
            None => read_regular_file(profile, MAX_FILE_BYTES)?,
        };
        let file: ProfileFile = yaml::decode(&yaml::document(&bytes, "")?, "profile")?;
        validate_slug(&file.slug).map_err(|_| CliError::message("invalid profile slug"))?;
        if !(1..=MAX_PROFILE_BINDINGS).contains(&file.bindings.len()) {
            return Err(CliError::message(format!(
                "expected 1 to {MAX_PROFILE_BINDINGS} profile bindings"
            )));
        }
        let tools: BTreeMap<_, _> = verified
            .entries
            .iter()
            .map(|t| (t.slug.as_str(), t))
            .collect();
        let mut selected = BTreeSet::new();
        let mut ordered_bindings = Vec::with_capacity(file.bindings.len());
        for (index, NamedBinding(binding)) in file.bindings.into_iter().enumerate() {
            let tool = tools.get(binding.tool.as_str()).ok_or_else(|| {
                CliError::message(format!(
                    "/bindings/{index}/tool is absent from the prepared deployment"
                ))
            })?;
            selected.insert(tool.tool_id);
            ordered_bindings.push(PublicationBinding {
                public_name: binding.public_name,
                description_override: binding.description_override,
                curated_featured: binding.curated_featured,
                execution_mode: binding.execution_mode,
                inline_wait_ms: binding.inline_wait_ms,
                tool_id: tool.tool_id,
                tool_version: tool.tool_version,
                definition_digest: tool.definition_digest.clone(),
            });
        }
        let revisions: BTreeMap<_, _> = verified
            .entries
            .into_iter()
            .filter(|tool| selected.contains(&tool.tool_id))
            .map(|tool| (tool.tool_id, tool))
            .collect();
        let mut accounts = BTreeSet::new();
        let mut contracts = BTreeSet::new();
        for tool in revisions.values() {
            if let Some(pin) = tool.pins.account() {
                accounts.insert(StaticAccountDependency {
                    account_id: pin.account_id,
                    secret_version: pin.secret_version,
                });
            }
            if let ToolPins::Upstream {
                upstream_id,
                contract_digest,
                ..
            } = &tool.pins
            {
                contracts.insert(UpstreamContractDependency {
                    upstream_id: *upstream_id,
                    contract_digest: contract_digest.clone(),
                });
            }
        }
        let mut request = ProfilePlanRequest {
            discovery_mode: file.discovery_mode,
            ordered_bindings,
            dependencies: PublicationDependencies {
                static_accounts: accounts.into_iter().collect(),
                selected_upstreams: contracts.into_iter().collect(),
            },
        };
        request.normalize().map_err(|issue| {
            let path = issue.path.replace("/ordered_bindings", "/bindings");
            CliError::message(format!("{path}: {}", issue.error.public_detail()))
        })?;
        check_body(&file.slug, "profile plan", &request)?;
        Ok(Self {
            slug: file.slug,
            request,
            revisions,
            prepared_digest: verified.prepared_digest,
            profile_digest: sha256_hex(&bytes),
        })
    }

    /// Verify that every selected revision in the Hub's review matches the
    /// exact locally staged pins and sealed review digest.
    fn check_review(&self, plan: &ProfilePlan) -> Result<()> {
        let revisions: BTreeMap<_, _> = plan
            .diff
            .revisions
            .iter()
            .map(|r| ((r.tool_id, r.tool_version), r))
            .collect();
        let mut checked = BTreeSet::new();
        for binding in &self.request.ordered_bindings {
            if !checked.insert((binding.tool_id, binding.tool_version)) {
                continue;
            }
            let Some(tool) = self.revisions.get(&binding.tool_id) else {
                return Err(CliError::message(
                    "selected binding is absent from the prepared deployment",
                ));
            };
            let Some(revision) = revisions.get(&(tool.tool_id, tool.tool_version)) else {
                return Err(CliError::message(format!(
                    "profile review omitted prepared tool {} version {}",
                    tool.slug, tool.tool_version
                )));
            };
            let matches_target = match &tool.pins {
                ToolPins::Managed { node_ids, .. } => node_ids == &revision.node_ids,
                ToolPins::Upstream {
                    upstream_id,
                    contract_digest,
                    ..
                } => {
                    revision.node_ids.is_empty()
                        && matches!(
                            &revision.details,
                            RevisionDetails::UpstreamRef {
                                upstream_id: id,
                                contract_digest: digest,
                                ..
                            } if id == upstream_id && digest == contract_digest
                        )
                }
            };
            if tool.definition_digest != revision.definition_digest
                || !matches_target
                || tool.pins.account().map(|pin| pin.account_id) != revision.account_id
                || tool.review_digest
                    != review_digest(
                        &revision.input_schema_sha256,
                        revision.runtime_ms,
                        revision.max_output_bytes,
                        &revision.details,
                        &revision.field_digests,
                    )?
            {
                return Err(CliError::message(format!(
                    "profile review does not match prepared tool {} version {}",
                    tool.slug, tool.tool_version
                )));
            }
        }
        Ok(())
    }
}

const PLAN_KIND: &str = "publication_plan";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Release {
    kind: String,
    contract_version: u32,
    prepared: PathBuf,
    prepared_digest: String,
    profile: PathBuf,
    profile_digest: String,
    publication: Publication,
    publication_digest: String,
}

fn digest(publication: &Publication) -> Result<String> {
    canonical_json_sha256(&serde_json::to_value(publication)?)
        .map_err(|_| CliError::message("could not hash the publication"))
}

impl Release {
    fn verify(
        path: &Path,
        requested: &Path,
        context: &Context,
        local_config_dir: Option<&Path>,
    ) -> Result<Self> {
        let release: Self = match local_config_dir {
            Some(config_dir) => {
                let path = check_local_path(path, config_dir)?;
                let _ = check_local_path(requested, config_dir)?;
                read_document_with(&path, "invalid publication plan file", |input, limit| {
                    read_local_input(input, config_dir, limit).map(|(bytes, _)| bytes)
                })?
            }
            None => read_document(path, "invalid publication plan file")?,
        };
        let publication = &release.publication;
        if release.kind != PLAN_KIND
            || release.contract_version != API_CONTRACT_VERSION
            || publication.hub_id != context.hub_id
            || publication.history_id != context.history_id
            || publication.validate_shape().is_err()
        {
            return Err(CliError::message(
                "publication plan, contract, Hub or history mismatch",
            ));
        }
        check_body(&publication.slug, "publish", publication)?;
        if digest(publication)? != release.publication_digest {
            return Err(CliError::message("publication digest mismatch"));
        }
        let prepared = resolve_relative(parent(path), &release.prepared, "/prepared")?;
        if absolute_name(requested)? != absolute_name(&prepared)? {
            return Err(CliError::message(
                "the plan points to a different prepared file",
            ));
        }
        let profile = resolve_relative(parent(path), &release.profile, "/profile")?;
        let selected = Selection::read(context, &prepared, &profile, local_config_dir)?;
        if release.prepared_digest != selected.prepared_digest
            || release.profile_digest != selected.profile_digest
            || publication.slug != selected.slug
            || !publication.matches_composition(&selected.request)
        {
            return Err(CliError::message(
                "publication inputs changed. Review a new profile plan",
            ));
        }
        Ok(release)
    }

    fn publish_error(&self, error: efferian_client::ClientError) -> CliError {
        let advice = match error.problem().map(|p| (p.status, p.code.as_str())) {
            Some((409, error_codes::REVISION_CONFLICT)) => " Review a new profile plan.",
            Some((503, error_codes::STORAGE_PRESSURE)) => {
                " Retry with the same plan after storage pressure clears."
            }
            Some((400..=499, _)) => "",
            _ => {
                " The outcome may be unknown. Retry only with the same prepared file and publication plan."
            }
        };
        let p = &self.publication;
        let detail = crate::support::format_client_error(&error);
        CliError::message(format!(
            "publish {} on {} history {} ({}): {detail}.{advice}",
            p.slug, p.hub_id, p.history_id, self.publication_digest,
        ))
    }
}

fn print_report(output: Output, publication_digest: &str, result: &impl Serialize) -> Result<()> {
    #[derive(Serialize)]
    struct Report<'a, T> {
        publication_digest: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        impact_scope: Option<&'static str>,
        #[serde(flatten)]
        result: &'a T,
    }

    output.print(&Report {
        publication_digest,
        impact_scope: matches!(output, Output::Text).then_some(
            "Grant coverage by target. Token and caller restrictions still apply. No grants are issued.",
        ),
        result,
    })
}

impl ProfileCommand {
    pub(crate) async fn run(self, runtime: &Runtime) -> Result<()> {
        let client = &runtime.client;
        match self {
            Self::Plan { file, profile, out } => {
                let local_config_dir = runtime.local_config_dir.as_deref();
                let selection =
                    Selection::read(&runtime.context, &file, &profile, local_config_dir)?;
                let out = match local_config_dir {
                    Some(config_dir) => reserve_local_out(&out, config_dir)?,
                    None => Destination::reserve(&out)?,
                };
                let prepared = out.relative_path(&file)?;
                let profile = out.relative_path(&profile)?;
                client.verify_identity().await?;
                let plan = client
                    .plan_profile(&selection.slug, &selection.request)
                    .await
                    .map_err(|error| {
                        CliError::message(crate::support::format_client_error(&error))
                    })?;
                selection.check_review(&plan)?;
                let publication_digest = digest(&plan.publication)?;
                // A failed review output must not leave a usable plan on disk.
                print_report(runtime.output, &publication_digest, &plan)?;
                out.publish(&Release {
                    kind: PLAN_KIND.to_owned(),
                    contract_version: API_CONTRACT_VERSION,
                    prepared,
                    prepared_digest: selection.prepared_digest,
                    profile,
                    profile_digest: selection.profile_digest,
                    publication: plan.publication,
                    publication_digest,
                })
            }
            Self::Get { slug, edition_id } => {
                validate_slug(&slug).map_err(|_| CliError::message("invalid profile slug"))?;
                runtime
                    .output
                    .print(&client.get_profile(&slug, edition_id).await?)
            }
            Self::Disable {
                slug,
                profile_id,
                edition_id,
                access_revision,
            } => {
                validate_slug(&slug).map_err(|_| CliError::message("invalid profile slug"))?;
                let request = DisableProfileRequest {
                    profile_id,
                    edition_id,
                    access_revision,
                };
                client.verify_identity().await?;
                let response = client
                    .disable_profile(&slug, &request)
                    .await
                    .map_err(|error| {
                        CliError::message(crate::support::format_client_error(&error))
                    })?;
                runtime.output.print(&response).map_err(|error| {
                    CliError::message(format!(
                        "could not print confirmed disable of {} edition {} (access_revision {}). {error}",
                        response.slug, response.edition_id, response.access_revision
                    ))
                })
            }
        }
    }
}

impl PublishArgs {
    pub(crate) async fn run(self, runtime: &Runtime) -> Result<()> {
        let release = Release::verify(
            &self.plan,
            &self.file,
            &runtime.context,
            runtime.local_config_dir.as_deref(),
        )?;
        let publication = &release.publication;
        let digest = &release.publication_digest;
        runtime.client.verify_identity().await?;
        let response = runtime
            .client
            .publish_profile(publication)
            .await
            .map_err(|error| release.publish_error(error))?;
        print_report(runtime.output, digest, &response).map_err(|error| {
            CliError::message(format!(
                "could not print confirmed edition {} ({digest}). {error}",
                response.edition_id,
            ))
        })
    }
}
