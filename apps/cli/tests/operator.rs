mod support;

use std::{
    fs::{self, Permissions},
    io,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::Arc,
};

use efferian_platform::{FileLock, PrivateFs};
use efferian_protocol::{
    AccountId, EnrollmentId, HubId, NodeId, PrincipalId, PrincipalKind, ProblemDetails, ProfileId,
    TokenId, TraceId, UpstreamId,
};
use serde_json::{Value, json};
use support::{Harness, Reply, Request, TestResult, output_json, stderr};

fn identity(kind: PrincipalKind, principal_id: PrincipalId, name: &str, upstreams: Value) -> Value {
    json!({
        "principal": {
            "principal_id": principal_id, "kind": kind, "name": name,
            "owner_principal_id": null, "managed_by_principal_id": null, "inherit_owner_bindings": false,
            "is_orchestrator": false, "allowed_node_tags": [], "observe_executions": false,
            "disabled_at_ms": null, "created_at_ms": 1, "updated_at_ms": 1
        },
        "token_scope": {
            "token_id": TokenId::new_for_kind(kind), "label": "test", "max_capability": null,
            "allowed_profiles": null, "allowed_nodes": null, "withhold_sensitive": false, "expires_at_ms": null
        },
        "owned_agents": [],
        "caller_bound_upstreams": upstreams
    })
}

fn member(name: &str) -> Value {
    let id = PrincipalId::new_for_kind(PrincipalKind::Member);
    identity(PrincipalKind::Member, id, name, json!([]))
}

fn info(hub_id: HubId) -> TestResult<Reply> {
    Reply::json("200 OK", &json!({ "hub_id": hub_id, "version": "0.1.0" }))
}

fn authorization(request: &Request) -> Option<&str> {
    request.headers.get("authorization").map(String::as_str)
}

fn mode(path: &Path) -> TestResult<u32> {
    Ok(path.metadata()?.permissions().mode() & 0o777)
}

fn credential_path(directory: &Path, context: &str) -> TestResult<PathBuf> {
    let config: toml::Value = toml::from_str(&fs::read_to_string(directory.join("config.toml"))?)?;
    let file = config["contexts"][context]["token_file"]
        .as_str()
        .ok_or("missing credential file")?;
    Ok(directory.join(file))
}

fn require_success(output: &Output) -> io::Result<()> {
    if output.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(stderr(output)))
    }
}

#[test]
fn contexts_are_private_independent_and_lock_free_for_readers() -> TestResult {
    let harness = Harness::new()?;
    let hub_url = harness.hub_url()?;
    let config_path = harness.directory.join("config.toml");

    for (name, token) in [
        ("alice", "operator-test-apple"),
        ("bob", "operator-test-berry"),
    ] {
        let input = format!("{token}\r\n");
        let (output, requests) = harness.run_with_input(
            &[
                "-o",
                "json",
                "--context",
                name,
                "auth",
                "login",
                "--hub",
                &hub_url,
                "--token-stdin",
            ],
            vec![info(harness.hub_id)?, Reply::json("200 OK", &member(name))?],
            input.as_bytes(),
        )?;
        assert!(output.status.success(), "{}", stderr(&output));
        assert_eq!(output_json(&output)?["name"], name);
        assert!(!String::from_utf8_lossy(&output.stdout).contains(token));
        assert!(!stderr(&output).contains(token));
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].url.path(), "/v1/info");
        assert_eq!(authorization(&requests[0]), None);
        assert_eq!(requests[1].url.path(), "/v1/me");
        assert_eq!(
            authorization(&requests[1]),
            Some(format!("Bearer {token}").as_str())
        );
        assert_eq!(
            requests[1].headers["x-efferian-hub"],
            harness.hub_id.to_string()
        );
    }

    let config = fs::read_to_string(&config_path)?;
    let decoded: toml::Value = toml::from_str(&config)?;
    assert_eq!(decoded["current_context"].as_str(), Some("bob"));
    assert_eq!(mode(&config_path)?, 0o600);
    assert_eq!(mode(&harness.directory)?, 0o700);
    for (name, expected) in [
        ("alice", b"operator-test-apple" as &[u8]),
        ("bob", b"operator-test-berry"),
    ] {
        let file = decoded["contexts"][name]["token_file"]
            .as_str()
            .ok_or("missing credential file")?;
        let path = harness.directory.join(file);
        assert_eq!(mode(&path)?, 0o600);
        assert_eq!(fs::read(path)?, expected);
        assert!(!config.contains(std::str::from_utf8(expected)?));
    }

    let lock = FileLock::acquire_exclusive(&harness.directory.join("config.lock"))?;
    fs::set_permissions(&harness.directory, Permissions::from_mode(0o500))?;
    let alice_status = harness.run(
        &["--context", "alice", "status", "-o", "json"],
        vec![Reply::json("200 OK", &member("alice"))?],
    );
    fs::set_permissions(&harness.directory, Permissions::from_mode(0o700))?;
    drop(lock);
    let (output, requests) = alice_status?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        output_json(&output)?["identity"]["principal"]["name"],
        "alice"
    );
    assert_eq!(
        authorization(&requests[0]),
        Some("Bearer operator-test-apple")
    );

    let (output, requests) = harness.run(
        &["status", "-o", "json"],
        vec![Reply::json("200 OK", &member("bob"))?],
    )?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        authorization(&requests[0]),
        Some("Bearer operator-test-berry")
    );

    let (output, requests) = harness.run_with_input(
        &[
            "--context",
            "alice",
            "auth",
            "login",
            "--hub",
            &hub_url,
            "--token-stdin",
        ],
        vec![info(HubId::new())?],
        b"replacement-cred\n",
    )?;
    assert!(!output.status.success());
    assert_eq!(requests.len(), 1);
    assert_eq!(fs::read_to_string(&config_path)?, config);
    assert!(!stderr(&output).contains("replacement-cred"));

    let external = harness.directory.join("external-token");
    fs::write(&external, b"wrong-mode-token")?;
    fs::set_permissions(&external, Permissions::from_mode(0o644))?;
    let (output, requests) = harness.run(
        &[
            "auth",
            "login",
            "--hub",
            &hub_url,
            "--token-file",
            external.to_str().ok_or("non-UTF-8 path")?,
        ],
        vec![],
    )?;
    assert!(!output.status.success());
    assert!(requests.is_empty());
    assert_eq!(fs::read_to_string(&config_path)?, config);
    assert!(!stderr(&output).contains("wrong-mode-token"));

    let (output, _) = harness.run(&["context", "rm", "bob"], vec![])?;
    assert!(output.status.success(), "{}", stderr(&output));
    let file = decoded["contexts"]["bob"]["token_file"]
        .as_str()
        .ok_or("missing credential file")?;
    assert!(!harness.directory.join(file).exists());
    let (output, _) = harness.run(&["context", "use", "alice"], vec![])?;
    assert!(output.status.success(), "{}", stderr(&output));
    let (output, _) = harness.run(&["context", "set-profile", "chosen"], vec![])?;
    assert!(output.status.success(), "{}", stderr(&output));
    let (output, _) = harness.run(&["context", "list", "-o", "json"], vec![])?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(output_json(&output)?[0]["default_profile"], "chosen");
    Ok(())
}

#[test]
fn login_preserves_a_concurrent_profile_change_and_in_flight_reader() -> TestResult {
    let harness = Arc::new(Harness::new()?);
    let prior_token = credential_path(&harness.directory, "default")?;
    let profile_directory = harness.directory.clone();
    let new_identity = Reply::json("200 OK", &member("rotated"))?.before_write(move || {
        let output = Command::new(env!("CARGO_BIN_EXE_efferian"))
            .arg("--config-dir")
            .arg(profile_directory)
            .args(["context", "set-profile", "changed-during-login"])
            .output()?;
        require_success(&output)
    });

    let concurrent = Arc::clone(&harness);
    let hub_info = info(concurrent.hub_id)?;
    let hub_url = concurrent.hub_url()?;
    let old_identity = Reply::json("200 OK", &member("original"))?.before_write(move || {
        let (output, _) = concurrent
            .run_with_input(
                &["auth", "login", "--hub", &hub_url, "--token-stdin"],
                vec![hub_info, new_identity],
                b"rotated-credential\n",
            )
            .map_err(|error| io::Error::other(error.to_string()))?;
        require_success(&output)
    });
    let (output, requests) = harness.run(&["status", "-o", "json"], vec![old_identity])?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        output_json(&output)?["identity"]["principal"]["name"],
        "original"
    );
    assert_eq!(authorization(&requests[0]), Some("Bearer cli-test-bearer"));
    assert!(!prior_token.exists());
    let current_token = credential_path(&harness.directory, "default")?;
    assert_eq!(fs::read(current_token)?, b"rotated-credential");
    let (output, requests) = harness.run(
        &["status", "-o", "json"],
        vec![Reply::json("200 OK", &member("rotated"))?],
    )?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        authorization(&requests[0]),
        Some("Bearer rotated-credential")
    );
    let (output, _) = harness.run(&["context", "list", "-o", "json"], vec![])?;
    assert_eq!(
        output_json(&output)?[0]["default_profile"],
        "changed-during-login"
    );
    Ok(())
}

#[test]
fn login_caches_a_symlink_ca_bundle_and_can_clear_it() -> TestResult {
    const CA: &[u8] = include_bytes!("../../../packages/efferian-client/tests/fixtures/sdk-ca.pem");
    let harness = Harness::new()?;
    let ca = harness.directory.join("ca.pem");
    let linked_ca = harness.directory.join("ca-link.pem");
    fs::write(&ca, CA)?;
    fs::set_permissions(&ca, Permissions::from_mode(0o644))?;
    symlink(&ca, &linked_ca)?;
    let hub_url = harness.hub_url()?;
    let login = [
        "auth",
        "login",
        "--hub",
        &hub_url,
        "--token-stdin",
        "-o",
        "json",
    ];
    let ca_args = ["--ca-cert", linked_ca.to_str().ok_or("non-UTF-8 path")?];
    let run = |args: &[&str], expect_network| -> TestResult<_> {
        let replies = if expect_network {
            vec![
                info(harness.hub_id)?,
                Reply::json("200 OK", &member("operator"))?,
            ]
        } else {
            vec![]
        };
        harness.run_with_input(
            &[login.as_slice(), args].concat(),
            replies,
            b"test-ca-credential\n",
        )
    };
    let (output, _) = run(&ca_args, true)?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(output_json(&output)?["custom_ca"], true);
    let config_path = harness.directory.join("config.toml");
    let config: toml::Value = toml::from_str(&fs::read_to_string(&config_path)?)?;
    assert_eq!(
        config["contexts"]["default"]["ca_cert_pem"].as_str(),
        Some(std::str::from_utf8(CA)?)
    );

    fs::write(&ca, b"invalid CA")?;
    let (output, requests) = run(&ca_args, false)?;
    assert!(!output.status.success());
    assert!(requests.is_empty());
    let (output, _) = run(&[], true)?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(output_json(&output)?["custom_ca"], true);
    let (output, _) = run(&["--clear-ca-cert"], true)?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(output_json(&output)?["custom_ca"], false);
    let config: toml::Value = toml::from_str(&fs::read_to_string(config_path)?)?;
    assert!(config["contexts"]["default"].get("ca_cert_pem").is_none());
    Ok(())
}

#[test]
fn read_only_commands_on_a_fresh_install_leave_no_files() -> TestResult {
    let harness = Harness::new()?;
    let fresh = harness.directory.join("fresh");
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_efferian"))
            .arg("--config-dir")
            .arg(&fresh)
            .args(args)
            .output()
    };

    let output = run(&["context", "list", "-o", "json"])?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(output_json(&output)?, json!([]));
    let output = run(&["status"])?;
    assert!(!output.status.success());
    assert!(stderr(&output).contains("no active context"));
    assert!(!fresh.exists());

    // A config edited by hand must not read a token through a parent traversal.
    let outside = harness.directory.join("outside");
    PrivateFs::write_private_file_atomic(&harness.directory, "outside", b"outside-token")?;
    fs::create_dir(&fresh)?;
    fs::set_permissions(&fresh, Permissions::from_mode(0o700))?;
    let forged = format!(
        "current_context = 'default'\n[contexts.default]\nhub_url = '{}'\nhub_id = '{}'\ntoken_file = '../outside'\n",
        harness.hub_url()?,
        harness.hub_id,
    );
    PrivateFs::write_private_file_atomic(&fresh, "config.toml", forged.as_bytes())?;
    let output = run(&["status"])?;
    assert!(!output.status.success());
    assert!(stderr(&output).contains("invalid managed token filename"));
    assert!(outside.exists());
    assert!(!fresh.join("config.lock").exists());
    Ok(())
}

#[test]
fn narrowed_admin_status_retains_identity_but_other_rejections_fail() -> TestResult {
    let harness = Harness::new()?;
    let admin = identity(
        PrincipalKind::Admin,
        PrincipalId::new_for_kind(PrincipalKind::Admin),
        "admin",
        json!([]),
    );
    for (code, succeeds) in [
        ("forbidden", true),
        ("token_narrowed", true),
        ("principal_disabled", false),
    ] {
        let (output, requests) = harness.run(
            &["status", "-o", "json"],
            vec![
                Reply::json("200 OK", &admin)?,
                Reply::problem(
                    "403 Forbidden",
                    &ProblemDetails::new(403, code, "Rejected", false, TraceId::new()),
                )?,
            ],
        )?;
        assert_eq!(output.status.success(), succeeds, "{}", stderr(&output));
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[1].url.path(), "/v1/admin/status");
        if succeeds {
            let response = output_json(&output)?;
            assert_eq!(response["identity"]["principal"]["name"], "admin");
            assert_eq!(response["admin_status_restriction"], code);
        } else {
            assert!(stderr(&output).contains(code));
        }
    }
    Ok(())
}

#[test]
fn reenrollment_looks_through_all_pages_and_tickets_use_separate_channels() -> TestResult {
    let harness = Harness::new()?;
    let first = NodeId::new();
    let second = NodeId::new();
    let node = |id| {
        json!({
            "node_id": id, "name": "runner", "tags": [], "managed_by_principal_id": null,
            "revoked_at_ms": null, "platform_os": null, "platform_arch": null, "allowed_cwd_roots": [],
            "max_concurrent_executions": null, "last_connected_at_ms": null,
            "last_disconnected_at_ms": null, "created_at_ms": 1, "updated_at_ms": 1, "live_status": "offline"
        })
    };
    let (output, requests) = harness.run(
        &["node", "reenroll", "runner"],
        vec![
            Reply::json(
                "200 OK",
                &json!({"items": [node(first)], "next_cursor": first}),
            )?,
            Reply::json(
                "200 OK",
                &json!({"items": [node(second)], "next_cursor": null}),
            )?,
        ],
    )?;
    assert!(!output.status.success());
    assert!(stderr(&output).contains("more than one node"));
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1].query()["cursor"], first.to_string());

    let ticket = json!({
        "enrollment_id": EnrollmentId::new(), "enrollment_token": "operator-test-enrollment-ticket", "expires_at_ms": 1000
    });
    let (output, requests) = harness.run(
        &[
            "node",
            "reenroll",
            &first.to_string(),
            "--ttl",
            "15m",
            "-o",
            "json",
        ],
        vec![Reply::json("201 Created", &ticket)?],
    )?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(output.stdout, b"operator-test-enrollment-ticket\n");
    assert!(!stderr(&output).contains("operator-test-enrollment-ticket"));
    assert!(stderr(&output).contains("--token-stdin --replace"));
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].url.path(),
        format!("/v1/nodes/{first}/reenroll-tokens")
    );
    assert_eq!(requests[0].json()?, json!({"ttl_ms": 900000}));
    Ok(())
}

#[test]
fn member_binding_resolves_visible_upstream_and_keeps_secrets_out_of_output() -> TestResult {
    let harness = Harness::new()?;
    let upstream = UpstreamId::new();
    let principal = PrincipalId::new_for_kind(PrincipalKind::Member);
    let account = AccountId::new();
    let who = identity(
        PrincipalKind::Member,
        principal,
        "alice",
        json!([{"upstream_id": upstream, "slug": "private-api"}]),
    );
    let account_reply = json!({
        "outcome": "created",
        "account": {
            "account_id": account, "slug": upstream.to_string(), "owner_principal_id": principal,
            "visibility": "private", "kind": "http_auth", "upstream_id": upstream,
            "secret_version": 1, "created_at_ms": 1, "updated_at_ms": 1
        }
    });
    let binding = json!({
        "outcome": "created",
        "binding": {
            "principal_id": principal, "upstream_id": upstream, "upstream_slug": "private-api",
            "account_id": account, "account_slug": upstream.to_string(), "created_at_ms": 1
        }
    });
    let bearer = format!("member-upstream-bearer.{}", "a".repeat(1024));
    let input = format!("{bearer}\r\n");
    let (output, requests) = harness.run_with_input(
        &[
            "account",
            "bind",
            "private-api",
            "--bearer-stdin",
            "-o",
            "json",
        ],
        vec![
            Reply::json("200 OK", &who)?,
            Reply::json("201 Created", &account_reply)?,
            Reply::json("201 Created", &binding)?,
        ],
        input.as_bytes(),
    )?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(!String::from_utf8_lossy(&output.stdout).contains("member-upstream-bearer"));
    assert!(!stderr(&output).contains("member-upstream-bearer"));
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[0].url.path(), "/v1/me");
    assert_eq!(requests[1].url.path(), format!("/v1/accounts/{upstream}"));
    assert!(requests[1].query().is_empty());
    assert_eq!(
        requests[1].json()?["secret"]["auth"]["token"].as_str(),
        Some(bearer.as_str())
    );
    assert_eq!(
        requests[2].url.path(),
        "/v1/account-bindings/me/private-api"
    );
    assert_eq!(requests[2].json()?, json!({"account_id": account}));

    for (reply, diagnostic) in [
        (
            Reply::json("201 Created", &Value::Null)?,
            "binding outcome is uncertain",
        ),
        (
            Reply::problem(
                "403 Forbidden",
                &ProblemDetails::new(403, "forbidden", "Forbidden", false, TraceId::new()),
            )?,
            "binding failed",
        ),
    ] {
        let (output, requests) = harness.run_with_input(
            &["account", "bind", "private-api", "--bearer-stdin"],
            vec![
                Reply::json("200 OK", &who)?,
                Reply::json("200 OK", &account_reply)?,
                reply,
            ],
            input.as_bytes(),
        )?;
        assert!(!output.status.success());
        assert!(stderr(&output).contains(diagnostic));
        assert!(stderr(&output).contains(&account.to_string()));
        assert_eq!(requests.len(), 3);
    }

    let (output, requests) = harness.run(
        &[
            "account",
            "bind",
            "private-api",
            "--account-slug",
            "my-account",
            "--owner",
            &principal.to_string(),
        ],
        vec![
            Reply::json("200 OK", &who)?,
            Reply::json("201 Created", &binding)?,
        ],
    )?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(requests[1].json()?, json!({"account_slug": "my-account"}));

    let (output, requests) = harness.run(
        &[
            "account",
            "get",
            "my-account",
            "--owner",
            &principal.to_string(),
        ],
        vec![
            Reply::json("200 OK", &who)?,
            Reply::json("200 OK", &account_reply["account"])?,
        ],
    )?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(requests[1].query().is_empty());

    let (output, requests) = harness.run(
        &["account", "unbind", "private-api"],
        vec![Reply::json("204 No Content", &Value::Null)?],
    )?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(requests[0].method, "DELETE");
    assert_eq!(
        requests[0].url.path(),
        "/v1/account-bindings/me/private-api"
    );
    Ok(())
}

#[test]
fn token_mint_accepts_profile_ids_without_an_admin_lookup() -> TestResult {
    let harness = Harness::new()?;
    let subject = PrincipalId::new_for_kind(PrincipalKind::Agent);
    let profile = ProfileId::new();
    let token_id = TokenId::new_user_or_agent();
    let (output, requests) = harness.run(
        &[
            "token",
            "create",
            &subject.to_string(),
            "--label",
            "agent",
            "--allowed-profile",
            &profile.to_string(),
            "--max-capability",
            "invoke",
            "--withhold-sensitive",
            "--expires-at-ms",
            "6000000",
            "-o",
            "json",
        ],
        vec![Reply::json(
            "201 Created",
            &json!({
                "token_id": token_id, "token": "operator-test-minted-token"
            }),
        )?],
    )?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(output.stdout, b"operator-test-minted-token\n");
    assert!(stderr(&output).contains(&token_id.to_string()));
    assert!(!stderr(&output).contains("operator-test-minted-token"));
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url.path(), "/v1/tokens");
    assert_eq!(
        requests[0].json()?,
        json!({
            "principal_id": subject, "label": "agent", "allowed_profiles": [profile],
            "max_capability": "invoke", "withhold_sensitive": true, "expires_at_ms": 6000000
        })
    );
    Ok(())
}

#[test]
fn token_mint_resolves_multiple_slugs_with_one_identity_read() -> TestResult {
    let harness = Harness::new()?;
    let admin = PrincipalId::new_user();
    let mut replies = vec![Reply::json(
        "200 OK",
        &identity(PrincipalKind::Admin, admin, "admin", json!([])),
    )?];
    let mut expected = Vec::new();
    for slug in ["dev", "prod"] {
        let id = ProfileId::new();
        expected.push(id);
        replies.push(Reply::json("200 OK", &json!({
            "profile_id": id, "slug": slug, "discovery_mode": "full",
            "published_version": 0, "created_at_ms": 1, "updated_at_ms": 1, "draft_bindings": [],
        }))?);
    }
    replies.push(Reply::json(
        "201 Created",
        &json!({"token_id": TokenId::new_user_or_agent(), "token": "fixture"}),
    )?);
    let (output, requests) = harness.run(
        &[
            "token",
            "create",
            &admin.to_string(),
            "--label",
            "ci",
            "--allowed-profile",
            "dev",
            "--allowed-profile",
            "prod",
        ],
        replies,
    )?;
    require_success(&output)?;
    assert_eq!(
        requests.iter().map(|r| r.url.path()).collect::<Vec<_>>(),
        [
            "/v1/me",
            "/v1/profiles/dev",
            "/v1/profiles/prod",
            "/v1/tokens"
        ]
    );
    assert_eq!(requests[3].json()?["allowed_profiles"], json!(expected));
    Ok(())
}
