#[path = "operator/history.rs"]
mod history;
mod support;
#[path = "operator/tools.rs"]
mod tools;
#[path = "operator/upstreams.rs"]
mod upstreams;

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
    EnrollmentId, HubId, NodeId, PageCursor, PrincipalId, PrincipalKind, ProblemDetails, TokenId,
    TraceId, page_scope_digest,
};
use serde_json::{Value, json};
use support::{Harness, Reply, Request, TestResult, output_json, stderr};

fn identity(kind: PrincipalKind, principal_id: PrincipalId, name: &str) -> Value {
    json!({
        "principal": {
            "principal_id": principal_id, "kind": kind, "name": name,
            "owner_principal_id": null, "managed_by_principal_id": null, "inherit_owner_bindings": false,
            "is_orchestrator": false, "allowed_node_tags": [], "observe_executions": false,
            "disabled_at_ms": null, "created_at_ms": 1, "updated_at_ms": 1
        },
        "token_scope": {
            "token_id": TokenId::new_for_kind(kind), "label": "test", "max_capability": null,
            "limits": null, "withhold_sensitive": false, "expires_at_ms": null
        },
        "owned_agents": [],
        "caller_bound_upstreams": []
    })
}

fn member(name: &str) -> Value {
    let id = PrincipalId::new_for_kind(PrincipalKind::Member);
    identity(PrincipalKind::Member, id, name)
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
            vec![harness.info()?, Reply::json("200 OK", &member(name))?],
            input.as_bytes(),
        )?;
        assert!(output.status.success(), "{}", stderr(&output));
        assert_eq!(output_json(&output)?["name"], name);
        assert_eq!(
            output_json(&output)?["history_id"],
            json!(harness.history_id)
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains(token));
        assert!(!stderr(&output).contains(token));
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].url.path(), "/v1/info");
        assert_eq!(authorization(&requests[0]), None);
        assert_eq!(requests[1].url.path(), "/v1/me");
        assert_eq!(requests[1].headers["x-efferian-contract"], "2");
        assert_eq!(
            requests[1].headers["x-efferian-history"],
            harness.history_id.to_string()
        );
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
    assert_eq!(decoded["version"].as_integer(), Some(2));
    assert_eq!(decoded["current_context"].as_str(), Some("bob"));
    assert_eq!(mode(&config_path)?, 0o600);
    assert_eq!(mode(&harness.directory)?, 0o700);
    for (name, expected) in [
        ("alice", b"operator-test-apple" as &[u8]),
        ("bob", b"operator-test-berry"),
    ] {
        assert_eq!(
            decoded["contexts"][name]["history_id"].as_str(),
            Some(harness.history_id.to_string().as_str())
        );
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
        vec![Reply::info(HubId::new(), harness.history_id)?],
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
    let hub_info = concurrent.info()?;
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
            vec![harness.info()?, Reply::json("200 OK", &member("operator"))?]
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
        "version = 2\ncurrent_context = 'default'\n[contexts.default]\nhub_url = '{}'\nhub_id = '{}'\nhistory_id = '{}'\ntoken_file = '../outside'\n",
        harness.hub_url()?,
        harness.hub_id,
        harness.history_id,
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
    let cursor = PageCursor {
        hub_id: harness.hub_id,
        history_id: harness.history_id,
        subject: harness.principal_id,
        scope_digest: page_scope_digest("nodes", &Default::default())?,
        after_id: first.to_string(),
    }
    .encode()?;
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
                &json!({"items": [node(first)], "next_cursor": cursor}),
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
    assert_eq!(requests[1].query()["cursor"], cursor);

    let ticket = json!({
        "hub_id": harness.hub_id, "history_id": harness.history_id,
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
        vec![harness.info()?, Reply::json("201 Created", &ticket)?],
    )?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(output.stdout, b"operator-test-enrollment-ticket\n");
    assert!(!stderr(&output).contains("operator-test-enrollment-ticket"));
    assert!(stderr(&output).contains("--token-stdin --replace"));
    let flags = format!(
        "--hub-id '{}' --history-id '{}'",
        harness.hub_id, harness.history_id
    );
    assert!(stderr(&output).contains(&flags));
    assert_eq!(requests.len(), 2);
    check_preflight(&harness, &requests);
    assert_eq!(
        requests[1].url.path(),
        format!("/v1/nodes/{first}/reenroll-tokens")
    );
    assert_eq!(requests[1].json()?, json!({"ttl_ms": 900000}));

    let (output, requests) = harness.run(
        &["node", "enroll", "runner", "--tag", "lab"],
        vec![harness.info()?, Reply::json("201 Created", &ticket)?],
    )?;
    require_success(&output)?;
    check_preflight(&harness, &requests);
    assert_eq!(
        requests[1].json()?,
        json!({"target_node_name":"runner","tags":["lab"]})
    );
    assert_eq!(output.stdout, b"operator-test-enrollment-ticket\n");
    assert!(!stderr(&output).contains("operator-test-enrollment-ticket"));
    assert!(stderr(&output).contains(&flags));
    assert!(!stderr(&output).contains("--replace"));
    Ok(())
}

fn check_preflight(harness: &Harness, requests: &[Request]) {
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].method, "GET");
    assert_eq!(requests[0].url.path(), "/v1/info");
    assert_eq!(authorization(&requests[0]), None);
    assert_eq!(requests[1].method, "POST");
    assert_eq!(authorization(&requests[1]), Some("Bearer cli-test-bearer"));
    assert_eq!(requests[1].headers["x-efferian-contract"], "2");
    assert_eq!(
        requests[1].headers["x-efferian-hub"],
        harness.hub_id.to_string()
    );
    assert_eq!(
        requests[1].headers["x-efferian-history"],
        harness.history_id.to_string()
    );
}

#[test]
fn old_commands_and_token_options_are_rejected_before_network_access() -> TestResult {
    let harness = Harness::new()?;
    for name in ["apply", "tool", "grant", "tools", "call"] {
        let (output, requests) = harness.run(&[name, "--help"], vec![])?;
        assert!(!output.status.success(), "{name}");
        assert!(stderr(&output).contains("unrecognized subcommand"));
        assert!(requests.is_empty());
    }
    for (resource, verb) in [
        ("account", "list"),
        ("account", "rm"),
        ("profile", "list"),
        ("profile", "enable"),
        ("profile", "put"),
        ("profile", "publish"),
        ("profile", "rm"),
        ("upstream", "list"),
        ("upstream", "enable"),
        ("upstream", "disable"),
        ("upstream", "rm"),
        ("execution", "list"),
        ("execution", "by-request"),
        ("execution", "cancel"),
    ] {
        let (output, requests) = harness.run(&[resource, verb, "--help"], vec![])?;
        assert!(!output.status.success(), "{resource} {verb}");
        assert!(stderr(&output).contains("unrecognized subcommand"));
        assert!(requests.is_empty());
    }
    for flag in ["--allowed-profile", "--allowed-node"] {
        let (output, requests) = harness.run(
            &[
                "token",
                "create",
                &harness.principal_id.to_string(),
                "--label",
                "local",
                flag,
                "old",
            ],
            vec![],
        )?;
        assert!(!output.status.success());
        assert!(stderr(&output).contains("unexpected argument"));
        assert!(requests.is_empty());
    }
    let body = json!({"principal_id": harness.principal_id, "label": "local"});
    for input in [
        json!({"principal_id": harness.principal_id, "label":"local", "allowed_nodes":[]})
            .to_string(),
        json!({"principal_id": harness.principal_id, "label":"local", "allowed_profiles":[]})
            .to_string(),
        json!([harness.principal_id, "local", null, [], true, null]).to_string(),
        format!("{body} {body}"),
    ] {
        let (output, requests) =
            harness.run_with_input(&["token", "create", "-f", "-"], vec![], input.as_bytes())?;
        assert!(!output.status.success());
        assert!(stderr(&output).contains("invalid JSON input"));
        assert!(requests.is_empty());
    }
    Ok(())
}

#[test]
fn issuing_tokens_preserves_absent_and_empty_limits_and_separates_the_secret() -> TestResult {
    let harness = Harness::new()?;
    let token_id = TokenId::new_user_or_agent();
    let principal = harness.principal_id.to_string();
    let mut body = json!({
        "principal_id": principal, "label": "agent", "max_capability": "invoke",
        "withhold_sensitive": true, "expires_at_ms": 6000000
    });
    let args = [
        "token",
        "create",
        &principal,
        "--label",
        "agent",
        "--max-capability",
        "invoke",
        "--withhold-sensitive",
        "--expires-at-ms",
        "6000000",
        "-o",
        "json",
    ];
    for command in [args.as_slice(), &["token", "create", "-f", "-"]] {
        let reply = Reply::json(
            "201 Created",
            &json!({
                "token_id": token_id, "token":"operator-test-minted-token"
            }),
        )?;
        let (output, requests) = harness.run_with_input(
            command,
            vec![harness.info()?, reply],
            &serde_json::to_vec(&body)?,
        )?;
        require_success(&output)?;
        assert_eq!(output.stdout, b"operator-test-minted-token\n");
        assert!(stderr(&output).contains(&token_id.to_string()));
        assert!(!stderr(&output).contains("operator-test-minted-token"));
        check_preflight(&harness, &requests);
        assert_eq!(requests[1].url.path(), "/v1/tokens");
        assert_eq!(requests[1].json()?, body);
        body["limits"] = json!([]);
    }
    Ok(())
}
