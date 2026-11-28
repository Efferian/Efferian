use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use efferian_client::{AccountBindingQuery, AccountScope, Invocation, Outcome, SubjectPageQuery};
use efferian_platform::PrivateFs;
use efferian_protocol::{
    AccountId, AccountVisibility, Capability, ExecutionState, GrantScope, HttpAuthSecret,
    PrincipalId, RequestId, SecretString, ToolDefinition, ToolId, ToolSpec, UpstreamId,
};
use serde::Deserialize;
use serde_json::json;

use super::{CallerCredentials, SdkFixture, catalog_versions, invoke, mint};
use crate::config::Config;
use crate::test_support::{TestDir, TestHub, TestResult};

const PORTABLE_MUTATIONS: usize = 16;
const MEMBERS: [&str; 2] = ["first-member", "second-member"];

#[derive(Deserialize)]
struct Report {
    operations: Vec<Operation>,
}

#[derive(Deserialize)]
struct Operation {
    stage: String,
    resource: String,
    outcome: Option<Outcome>,
    discovered_tool_count: Option<usize>,
}

impl Report {
    fn check(
        self,
        outcome: Outcome,
        mutations: usize,
        discoveries: &[(&str, usize)],
    ) -> TestResult {
        let (writes, reads): (Vec<_>, Vec<_>) = self
            .operations
            .iter()
            .partition(|operation| operation.stage != "discover");
        assert_eq!(writes.len(), mutations);
        for operation in writes {
            assert_eq!(
                operation.outcome,
                Some(outcome),
                "{} {}",
                operation.stage,
                operation.resource
            );
        }
        let discovered = reads
            .into_iter()
            .map(|entry| {
                Ok((
                    entry.resource.as_str(),
                    entry.discovered_tool_count.ok_or("no discovery count")?,
                ))
            })
            .collect::<TestResult<Vec<_>>>()?;
        assert_eq!(discovered, discoveries);
        Ok(())
    }
}

struct Cli {
    executable: PathBuf,
    config_dir: PathBuf,
}

impl Cli {
    async fn output(&self, args: &[&str]) -> TestResult<Vec<u8>> {
        let mut command = Command::new(&self.executable);
        command
            .arg("--config-dir")
            .arg(&self.config_dir)
            .args(args)
            .stdin(Stdio::null());
        let output = tokio::task::spawn_blocking(move || command.output()).await??;
        if output.status.success() {
            Ok(output.stdout)
        } else {
            Err(format!(
                "CLI command {} failed with {}: {}",
                args.join(" "),
                output.status,
                String::from_utf8_lossy(&output.stderr)
            )
            .into())
        }
    }

    async fn login(&self, fixture: &SdkFixture, name: &str, token: &str) -> TestResult {
        let filename = format!("{name}.token");
        PrivateFs::write_private_file_atomic(&fixture.hub._dir.0, &filename, token.as_bytes())?;
        let file = fixture.hub._dir.join(&filename);
        self.output(&[
            "--context",
            name,
            "auth",
            "login",
            "--hub",
            &fixture.url,
            "--token-file",
            path_str(&file)?,
        ])
        .await?;
        Ok(())
    }

    async fn apply(&self, context: &str, file: &Path, options: &[&str]) -> TestResult<Report> {
        let mut args = vec![
            "--context",
            context,
            "apply",
            "-f",
            path_str(file)?,
            "-o",
            "json",
        ];
        args.extend_from_slice(options);
        Ok(serde_json::from_slice(&self.output(&args).await?)?)
    }
}

fn path_str(path: &Path) -> TestResult<&str> {
    path.to_str()
        .ok_or_else(|| "fixture path must be UTF-8".into())
}

#[tokio::test]
async fn cli_apply_converges_on_two_hubs_with_discovery_and_member_bindings() -> TestResult {
    let harness = std::env::current_exe()?;
    let executable = harness
        .parent()
        .and_then(Path::parent)
        .ok_or("cannot find the Cargo build directory")?
        .join("efferian");
    if !executable.is_file() {
        eprintln!("skipping portable CLI apply; build the CLI with make build app=cli");
        return Ok(());
    }

    let source = TestDir::new("cli-apply-source")?;
    let manifest = source.join("apply.yaml");
    fs::write(&manifest, include_str!("apply.yaml"))?;
    PrivateFs::write_private_file_atomic(&source.0, "shared-bearer", b"fixture-shared-bearer")?;

    let first = apply_to_new_hub(&executable, &manifest, &source).await?;
    let second = apply_to_new_hub(&executable, &manifest, &source).await?;
    assert_eq!(first.len(), second.len());
    for (left, right) in first.iter().zip(&second) {
        assert_ne!(
            left, right,
            "resource ID was reused across independent Hubs"
        );
    }
    eprintln!("exercised portable CLI apply on two Hub instances");
    Ok(())
}

async fn apply_to_new_hub(
    executable: &Path,
    manifest: &Path,
    source: &TestDir,
) -> TestResult<Vec<String>> {
    let remote = Arc::new(CallerCredentials::default());
    let hub = TestHub::start_with_dispatchers(
        "cli-apply",
        Config::default(),
        RequestId::new().timestamp_ms(),
        None,
        remote.clone(),
    )
    .await?;
    let fixture = SdkFixture::serve(hub).await?;
    let cli = Cli {
        executable: executable.to_path_buf(),
        config_dir: fixture.hub._dir.join("client"),
    };
    cli.login(&fixture, "admin", &fixture.hub.admin_token)
        .await?;
    let external = seed_external(&fixture).await?;

    let first = cli.apply("admin", manifest, &["--publish"]).await?;
    let discovery_report = [("remote", 1), ("empty-cache", 0)];
    first.check(Outcome::Created, PORTABLE_MUTATIONS, &discovery_report)?;
    let applied = inspect_catalog(&fixture, external).await?;
    let base_versions = (5, 1, vec![1, 1]);
    assert_eq!(catalog_versions(&fixture.hub).await?, base_versions);

    cli.apply("admin", manifest, &["--publish"]).await?.check(
        Outcome::Unchanged,
        PORTABLE_MUTATIONS,
        &[],
    )?;
    assert_eq!(catalog_versions(&fixture.hub).await?, base_versions);
    let expected_discoveries = [
        (applied.upstream, Some(applied.shared)),
        (applied.empty, None),
    ];
    assert_eq!(
        *remote
            .discoveries
            .lock()
            .map_err(|_| "poisoned discovery log")?,
        expected_discoveries
    );
    cli.apply("admin", manifest, &["--publish", "--discover"])
        .await?
        .check(Outcome::Unchanged, PORTABLE_MUTATIONS, &discovery_report)?;
    assert_eq!(catalog_versions(&fixture.hub).await?, base_versions);
    assert_eq!(
        *remote
            .discoveries
            .lock()
            .map_err(|_| "poisoned discovery log")?,
        expected_discoveries.repeat(2)
    );

    let members = apply_as_members(&fixture, &cli, source, &applied).await?;
    assert_eq!(catalog_versions(&fixture.hub).await?, (5, 1, vec![1; 4]));
    {
        let received = remote
            .invocations
            .lock()
            .map_err(|_| "poisoned credential log")?;
        assert_eq!(received.len(), members.len());
        for ((id, auth), (name, expected)) in received.iter().zip(MEMBERS.into_iter().zip(&members))
        {
            assert_eq!(id, expected);
            assert!(auth.ct_eq(&HttpAuthSecret::Bearer {
                token: member_secret(name)
            }));
        }
    }
    let mut ids = applied.ids;
    ids.extend(members.into_iter().map(|id| id.to_string()));
    fixture.shutdown().await?;
    Ok(ids)
}

async fn seed_external(fixture: &SdkFixture) -> TestResult<ToolId> {
    let mut definition: ToolDefinition = serde_json::from_value(super::super::command(
        "/bin/echo",
        json!({"kind": "tag", "tag": "lab"}),
    ))?;
    let created = fixture.admin.put_tool("external", &definition).await?;
    assert_eq!(created.outcome, Outcome::Created);
    definition.description = Some("Second external revision".to_owned());
    let updated = fixture.admin.put_tool("external", &definition).await?;
    assert_eq!(updated.outcome, Outcome::Updated);
    assert_eq!(updated.tool.summary.current_version, 2);
    assert_eq!(updated.tool.summary.tool_id, created.tool.summary.tool_id);
    Ok(updated.tool.summary.tool_id)
}

struct AppliedCatalog {
    upstream: UpstreamId,
    empty: UpstreamId,
    shared: AccountId,
    members: [PrincipalId; 2],
    ids: Vec<String>,
}

async fn inspect_catalog(fixture: &SdkFixture, external: ToolId) -> TestResult<AppliedCatalog> {
    let admin = &fixture.admin;
    let upstream = admin.get_upstream("remote").await?;
    assert_eq!(upstream.summary.discovered_tool_count, 1);
    assert!(upstream.summary.discovered_at_ms.is_some());
    let empty = admin.get_upstream("empty-cache").await?;
    assert_eq!(empty.summary.discovered_tool_count, 0);
    assert!(empty.summary.discovered_at_ms.is_some());

    let scope = AccountScope {
        visibility: Some(AccountVisibility::Shared),
        owner: None,
    };
    let shared = admin.get_account("remote-auth", &scope).await?;
    assert_eq!(shared.upstream_id, Some(upstream.summary.upstream_id));
    let web_auth = admin.get_account("web-auth", &scope).await?;
    let worker = admin.get_principal("worker").await?;
    let first = admin.get_principal(MEMBERS[0]).await?;
    let second = admin.get_principal(MEMBERS[1]).await?;
    assert_eq!(worker.owner_principal_id, Some(first.principal_id));
    let query = AccountBindingQuery {
        principal_id: Some(worker.principal_id),
        ..Default::default()
    };
    let bindings = admin.list_account_bindings(&query).await?;
    let [binding] = bindings.items.as_slice() else {
        return Err("expected one binding for the worker".into());
    };
    assert_eq!(binding.account_id, shared.account_id);
    assert_eq!(binding.upstream_id, upstream.summary.upstream_id);

    let shared_echo = admin.get_tool("shared-echo").await?;
    assert!(matches!(
        shared_echo.definition.spec,
        ToolSpec::UpstreamRef { upstream_id, shared_account_id: Some(account_id), .. }
            if upstream_id == upstream.summary.upstream_id && account_id == shared.account_id
    ));
    let personal_echo = admin.get_tool("personal-echo").await?;
    let web = admin.get_tool("web").await?;
    assert!(matches!(
        web.definition.spec,
        ToolSpec::Http { account_id: Some(account_id), .. } if account_id == web_auth.account_id
    ));
    let jobs = admin.get_profile("jobs").await?;
    let edition = jobs.published_edition.ok_or("profile was not published")?;
    assert_eq!(edition.version, 1);
    let expected = [
        ("z-external-current", external, 2),
        ("a-external-pinned", external, 1),
        ("shared", shared_echo.summary.tool_id, 1),
        ("personal", personal_echo.summary.tool_id, 1),
        ("web", web.summary.tool_id, 1),
    ];
    assert_eq!(jobs.draft_bindings, edition.bindings);
    assert_eq!(
        edition
            .bindings
            .iter()
            .map(|binding| (
                binding.public_name.as_str(),
                binding.tool_id,
                binding.tool_version
            ))
            .collect::<Vec<_>>(),
        expected
    );
    let members = [first.principal_id, second.principal_id];
    let mut ids = vec![
        fixture.hub.state.storage.hub_id().to_string(),
        upstream.summary.upstream_id.to_string(),
        empty.summary.upstream_id.to_string(),
        shared.account_id.to_string(),
        web_auth.account_id.to_string(),
        external.to_string(),
        shared_echo.summary.tool_id.to_string(),
        personal_echo.summary.tool_id.to_string(),
        web.summary.tool_id.to_string(),
        jobs.summary.profile_id.to_string(),
    ];
    for principal_id in [worker.principal_id, members[0], members[1]] {
        let grants = admin
            .list_grants(&SubjectPageQuery {
                principal_id: Some(principal_id),
                ..Default::default()
            })
            .await?;
        let [grant] = grants.items.as_slice() else {
            return Err("expected one scoped grant for the manifest principal".into());
        };
        assert_eq!(grant.scope, GrantScope::Profile(jobs.summary.profile_id));
        assert_eq!(grant.capability, Capability::Invoke);
        ids.extend([principal_id.to_string(), grant.grant_id.to_string()]);
    }
    Ok(AppliedCatalog {
        upstream: upstream.summary.upstream_id,
        empty: empty.summary.upstream_id,
        shared: shared.account_id,
        members,
        ids,
    })
}

async fn apply_as_members(
    fixture: &SdkFixture,
    cli: &Cli,
    source: &TestDir,
    applied: &AppliedCatalog,
) -> TestResult<Vec<AccountId>> {
    let mut ids = Vec::new();
    for (name, principal_id) in MEMBERS.into_iter().zip(applied.members) {
        let token = fixture.admin.mint_token(&mint(principal_id)).await?.token;
        cli.login(fixture, name, token.expose_secret()).await?;
        let file = write_member_manifest(source, name)?;
        cli.apply(name, &file, &[])
            .await?
            .check(Outcome::Created, 2, &[])?;
        cli.apply(name, &file, &[])
            .await?
            .check(Outcome::Unchanged, 2, &[])?;

        let client = fixture.admin.with_api_token(token);
        let own = client
            .get_account("personal", &AccountScope::default())
            .await?;
        assert_eq!(own.owner_principal_id, principal_id);
        assert_eq!(own.upstream_id, Some(applied.upstream));
        assert_eq!(own.secret_version, 1);
        let page = client
            .list_account_bindings(&AccountBindingQuery {
                principal_id: Some(principal_id),
                ..Default::default()
            })
            .await?;
        let [binding] = page.items.as_slice() else {
            return Err("expected only the calling member's binding".into());
        };
        assert_eq!(binding.principal_id, principal_id);
        assert_eq!(binding.account_id, own.account_id);
        let request = client
            .invoke_profile("jobs", &invoke("personal", 5_000))
            .await?;
        let Invocation::Finished(finished) = request else {
            return Err("expected a completed invocation using the member account".into());
        };
        assert_eq!(finished.fields.state, ExecutionState::Succeeded);
        ids.push(own.account_id);
    }
    assert_ne!(ids[0], ids[1]);
    Ok(ids)
}

fn member_secret(name: &str) -> SecretString {
    SecretString::new(format!("fixture-bearer-{name}"))
}

fn write_member_manifest(source: &TestDir, name: &str) -> TestResult<PathBuf> {
    let secret_file = format!("{name}.bearer");
    PrivateFs::write_private_file_atomic(
        &source.0,
        &secret_file,
        member_secret(name).expose_secret().as_bytes(),
    )?;
    let file = source.join(&format!("{name}.yaml"));
    fs::write(
        &file,
        format!(
            "accounts:\n  - slug: personal\n    owner: {name}\n    upstream: remote\n    secret:\n      kind: http_auth\n      auth: {{kind: bearer, token: 'file:{secret_file}'}}\naccount_bindings:\n  - {{principal: me, upstream: remote, account: personal}}\n"
        ),
    )?;
    Ok(file)
}
