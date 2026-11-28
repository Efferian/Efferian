mod support;

use efferian_client::ProfilePut;
use efferian_protocol::{
    AccountId, DiscoveryMode, ExecutionMode, NodeId, PrincipalId, ProblemDetails,
    ProfileToolBinding, TokenId, ToolId, TraceId, UpstreamId,
};
use serde_json::{Value, json};
use std::{fmt::Write as _, fs, os::unix::fs::PermissionsExt, path::Path};
use support::{Harness, Reply, TestResult, output_json, stderr};

fn principal(id: PrincipalId, name: &str, kind: &str) -> Value {
    json!({
        "principal_id": id, "name": name, "kind": kind, "owner_principal_id": null,
        "managed_by_principal_id": null, "inherit_owner_bindings": false,
        "is_orchestrator": false, "allowed_node_tags": [], "observe_executions": false,
        "disabled_at_ms": null, "created_at_ms": 1, "updated_at_ms": 1,
    })
}

fn who(name: &str, id: PrincipalId, kind: &str, caller_bound_upstreams: Value) -> Value {
    json!({
        "principal": principal(id, name, kind),
        "token_scope": {
            "token_id": TokenId::new_user_or_agent(), "label": "test",
            "max_capability": null, "allowed_profiles": null, "allowed_nodes": null,
            "withhold_sensitive": false, "expires_at_ms": null,
        },
        "owned_agents": [],
        "caller_bound_upstreams": caller_bound_upstreams,
    })
}

fn admin() -> Value {
    who("root-user", PrincipalId::new_user(), "admin", json!([]))
}

fn path_str(path: &Path) -> TestResult<&str> {
    path.to_str()
        .ok_or_else(|| std::io::Error::other("expected a UTF-8 path").into())
}

fn tool_detail(id: ToolId, slug: &str, version: u64, spec: &Value) -> Value {
    json!({
        "tool_id": id, "slug": slug, "kind": spec["kind"], "current_version": version,
        "input_schema_sha256": "fixture", "disabled_at_ms": null, "created_at_ms": 1,
        "updated_at_ms": 1, "definition": {"spec": spec},
    })
}

const TAG_TOOL: &str = r#"
tools:
  - slug: on
    description: Echo a test message
    input_schema: {type: object, default: off}
    spec:
      kind: command
      program: /bin/echo
      args: [{kind: literal, value: yes}]
      cwd: /tmp
      env: {}
      target_selector: {kind: tag, tag: lab}
      runtime_ms: 1000
      max_output_bytes: 4096
"#;

#[test]
fn tag_dry_run_checks_manifest_without_listing_or_writing_nodes() -> TestResult {
    let harness = Harness::new()?;
    let manifest = harness.directory.join("apply.yaml");
    fs::write(&manifest, TAG_TOOL)?;
    let (output, requests) = harness.run(
        &[
            "apply",
            "-f",
            path_str(&manifest)?,
            "--dry-run",
            "--publish",
            "--discover",
            "-o",
            "json",
        ],
        vec![Reply::json("200 OK", &admin())?],
    )?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        output_json(&output)?,
        json!({"dry_run": true, "operations": []})
    );
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].method, "GET");
    assert_eq!(requests[0].url.path(), "/v1/me");
    Ok(())
}

#[test]
fn fixed_nodes_are_checked_before_any_upsert() -> TestResult {
    let harness = Harness::new()?;
    let manifest = harness.directory.join("apply.yaml");
    let id = NodeId::new();
    let input = format!(
        "{TAG_TOOL}\nprofiles:\n  - slug: selected\n    discovery_mode: full\n    bindings:\n      - public_name: echo\n        tool: on\n        fixed_node_id: {id}\n"
    );
    fs::write(&manifest, &input)?;
    let node = |tags: &[&str], revoked_at_ms: Option<i64>| {
        json!({
            "node_id": id, "name": "local", "tags": tags, "managed_by_principal_id": null,
            "revoked_at_ms": revoked_at_ms, "platform_os": null, "platform_arch": null,
            "allowed_cwd_roots": [], "max_concurrent_executions": null, "last_connected_at_ms": null,
            "last_disconnected_at_ms": null, "created_at_ms": 1, "updated_at_ms": 1,
            "live_status": "offline",
        })
    };
    let args = ["apply", "-f", path_str(&manifest)?, "--dry-run"];
    for (tags, revoked, success) in [
        (&["lab"][..], None, true),
        (&["other"][..], None, false),
        (&["lab"][..], Some(2), false),
    ] {
        let (output, requests) = harness.run(
            &args,
            vec![
                Reply::json("200 OK", &admin())?,
                Reply::json("200 OK", &node(tags, revoked))?,
            ],
        )?;
        assert_eq!(output.status.success(), success, "{}", stderr(&output));
        assert_eq!(requests.len(), 2);
        assert!(requests.iter().all(|request| request.method == "GET"));
        assert_eq!(requests[1].url.path(), format!("/v1/nodes/{id}"));
    }
    fs::write(
        &manifest,
        input.replace(
            "{kind: tag, tag: lab}",
            &format!("{{kind: fixed, node_ids: [{id}]}}"),
        ),
    )?;
    let (output, requests) = harness.run(
        &args,
        vec![
            Reply::json("200 OK", &admin())?,
            Reply::json("200 OK", &node(&[], None))?,
        ],
    )?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1].url.path(), format!("/v1/nodes/{id}"));
    Ok(())
}

#[test]
fn bad_yaml_and_literal_credentials_do_not_appear_in_diagnostics() -> TestResult {
    const CANARY: &str = "must-not-be-printed-by-apply";
    let harness = Harness::new()?;
    let manifest = harness.directory.join("apply.yaml");
    let insecure = harness.directory.join("insecure-bearer");
    fs::write(&insecure, CANARY)?;
    fs::set_permissions(&insecure, fs::Permissions::from_mode(0o644))?;
    for input in [
        format!("{CANARY}: wrong-field"),
        format!("principals: {CANARY}\nprincipals: []"),
        format!("principals: []\n---\n{CANARY}: []"),
        format!(
            "accounts:\n  - slug: demo\n    secret:\n      kind: http_auth\n      auth: {{kind: bearer, token: {CANARY}}}"
        ),
        "accounts:\n  - slug: demo\n    secret:\n      kind: http_auth\n      auth: {kind: bearer, token: 'file:insecure-bearer'}".to_owned(),
    ] {
        fs::write(&manifest, input)?;
        let (output, requests) = harness.run(
            &["apply", "-f", path_str(&manifest)?],
            vec![Reply::json("200 OK", &admin())?],
        )?;
        assert!(!output.status.success());
        assert!(!stderr(&output).contains(CANARY));
        assert!(!String::from_utf8_lossy(&output.stdout).contains(CANARY));
        assert!(requests.iter().all(|request| request.method == "GET"));
    }
    Ok(())
}

#[test]
fn missing_external_reference_in_last_section_prevents_all_upserts() -> TestResult {
    let harness = Harness::new()?;
    let manifest = harness.directory.join("apply.yaml");
    fs::write(
        &manifest,
        "principals: [{name: teammate, kind: member}]\ngrants: [{principal: teammate, capability: invoke, scope: {scope_kind: profile, profile: missing}}]\n",
    )?;
    let trace = TraceId::new();
    let (output, requests) = harness.run(
        &["apply", "-f", path_str(&manifest)?],
        vec![
            Reply::json("200 OK", &admin())?,
            Reply::problem(
                "404 Not Found",
                &ProblemDetails::new(404, "not_found", "Not found", false, trace),
            )?,
        ],
    )?;
    assert!(!output.status.success());
    assert!(stderr(&output).contains(&trace.to_string()));
    assert_eq!(requests.len(), 2);
    assert!(requests.iter().all(|request| request.method == "GET"));
    assert_eq!(requests[1].url.path(), "/v1/profiles/missing");
    Ok(())
}

#[test]
fn member_apply_uses_own_scope_and_retry_preserves_completed_progress() -> TestResult {
    let harness = Harness::new()?;
    let manifest = harness.directory.join("apply.yaml");
    let upstream = UpstreamId::new();
    let trace = TraceId::new();
    for name in ["first-member", "me"] {
        let member_id = PrincipalId::new_user();
        let secret = format!("test-bearer-{name}");
        efferian_platform::PrivateFs::write_private_file_atomic(
            &harness.directory,
            "bearer",
            secret.as_bytes(),
        )?;
        let principal_ref = if name == "me" { "{name: me}" } else { "me" };
        let manifest_text = format!(
            "accounts:\n  - slug: personal\n    owner: {name}\n    upstream: docs\n    secret:\n      kind: http_auth\n      auth: {{kind: bearer, token: 'file:bearer'}}\naccount_bindings:\n  - {{principal: {principal_ref}, upstream: docs, account: personal}}\n"
        );
        fs::write(&manifest, &manifest_text)?;
        let account_id = AccountId::new();
        let member = who(
            name,
            member_id,
            "member",
            json!([{"slug": "docs", "upstream_id": upstream}]),
        );
        for (account_status, account_outcome, succeeds) in [
            ("201 Created", "created", false),
            ("200 OK", "unchanged", true),
        ] {
            let account = json!({
                "outcome": account_outcome,
                "account": {
                    "account_id": account_id, "slug": "personal", "owner_principal_id": member_id,
                    "visibility": "private", "kind": "http_auth", "upstream_id": upstream,
                    "secret_version": 1, "created_at_ms": 1, "updated_at_ms": 1,
                },
            });
            let last_reply = if succeeds {
                Reply::json(
                    "201 Created",
                    &json!({
                        "outcome": "created",
                        "binding": {
                            "principal_id": member_id, "upstream_id": upstream, "upstream_slug": "docs",
                            "account_id": account_id, "account_slug": "personal", "created_at_ms": 1,
                        },
                    }),
                )?
            } else {
                Reply::problem(
                    "403 Forbidden",
                    &ProblemDetails::new(403, "forbidden", "Forbidden", false, trace),
                )?
            };
            let (output, requests) = harness.run(
                &["apply", "-f", path_str(&manifest)?, "-o", "json"],
                vec![
                    Reply::json("200 OK", &member)?,
                    Reply::json(account_status, &account)?,
                    last_reply,
                ],
            )?;
            assert_eq!(output.status.success(), succeeds, "{}", stderr(&output));
            assert_eq!(requests.len(), 3);
            assert_eq!(requests[0].url.path(), "/v1/me");
            assert_eq!(requests[1].url.path(), "/v1/accounts/personal");
            assert_eq!(requests[1].method, "PUT");
            assert!(!requests[1].query().contains_key("owner"));
            assert_eq!(requests[1].json()?["upstream_id"], upstream.to_string());
            assert_eq!(requests[1].json()?["secret"]["auth"]["token"], secret);
            let subject = if name == "me" {
                member_id.to_string()
            } else {
                "me".to_owned()
            };
            assert_eq!(
                requests[2].url.path(),
                format!("/v1/account-bindings/{subject}/docs")
            );
            assert_eq!(requests[2].json()?, json!({"account_id": account_id}));
            let report = output_json(&output)?;
            assert_eq!(
                report["operations"][0]["resource"],
                format!("private/{name}/personal")
            );
            assert_eq!(report["operations"][0]["outcome"], account_outcome);
            if succeeds {
                assert_eq!(report["operations"][1]["stage"], "account_binding");
            } else {
                assert_eq!(report["operations"].as_array().map(Vec::len), Some(1));
                assert_eq!(report["failure"]["trace_id"], trace.to_string());
                assert_eq!(report["failure"]["outcome_unknown"], false);
            }
            assert!(!stderr(&output).contains(&secret));
            assert!(!String::from_utf8_lossy(&output.stdout).contains(&secret));
        }
        if name == "me" {
            fs::write(
                &manifest,
                format!(
                    "{manifest_text}  - {{principal: me, upstream: docs, account: personal}}\n"
                ),
            )?;
            let (output, requests) = harness.run(
                &["apply", "-f", path_str(&manifest)?],
                vec![Reply::json("200 OK", &member)?],
            )?;
            assert!(!output.status.success());
            assert!(stderr(&output).contains("duplicate binding"));
            assert_eq!(requests.len(), 1);
        }
    }
    Ok(())
}

#[test]
fn resolves_all_sections_to_each_hubs_ids_and_keeps_binding_order() -> TestResult {
    use efferian_protocol::{GrantId, ProfileId};
    const MANIFEST: &str = r#"
principals:
  - name: worker
    kind: agent
    owner: operator
    managed_by: null
  - {name: operator, kind: member}
upstreams:
  - slug: remote
    url: https://example.org/mcp
    discover_account: {slug: remote-auth, visibility: shared}
accounts:
  - slug: remote-auth
    visibility: shared
    upstream: remote
    secret:
      kind: http_auth
      auth: {kind: bearer, token: "file:bearer"}
account_bindings:
  - {principal: worker, upstream: remote, account: {slug: remote-auth, visibility: shared}}
tools:
  - slug: published
    spec:
      kind: upstream_ref
      upstream: remote
      upstream_tool_name: echo
      account_mode: shared_account
      shared_account: remote-auth
      runtime_ms: 1000
profiles:
  - slug: jobs
    discovery_mode: full
    bindings:
      - {public_name: z-implicit, tool: published}
      - {public_name: a-explicit, tool: published, tool_version: 1}
grants:
  - {principal: worker, capability: invoke, scope: {scope_kind: profile, profile: jobs}}
"#;
    for _ in 0..2 {
        let harness = Harness::new()?;
        let manifest = harness.directory.join("apply.yaml");
        fs::write(&manifest, MANIFEST)?;
        efferian_platform::PrivateFs::write_private_file_atomic(
            &harness.directory,
            "bearer",
            b"fixture-bearer",
        )?;
        let root = PrincipalId::new_user();
        let owner = PrincipalId::new_user();
        let agent = PrincipalId::new_agent();
        let upstream = UpstreamId::new();
        let account = AccountId::new();
        let tool = ToolId::new();
        let profile = ProfileId::new();
        let mut worker = principal(agent, "worker", "agent");
        worker["owner_principal_id"] = json!(owner);
        let expected_bindings = json!([
            {"public_name": "z-implicit", "tool_id": tool, "tool_version": 2, "curated_featured": false, "execution_mode": "auto"},
            {"public_name": "a-explicit", "tool_id": tool, "tool_version": 1, "curated_featured": false, "execution_mode": "auto"},
        ]);
        let expected_spec = json!({
            "kind": "upstream_ref", "upstream_id": upstream, "upstream_tool_name": "echo",
            "account_mode": "shared_account", "shared_account_id": account, "runtime_ms": 1000,
        });
        let (output, requests) = harness.run(
            &["apply", "-f", path_str(&manifest)?, "--publish", "-o", "json"],
            vec![
                Reply::json("200 OK", &who("root-user", root, "admin", json!([])))?,
                Reply::json("200 OK", &tool_detail(tool, "published", 1, &expected_spec))?,
                Reply::json("201 Created", &json!({"outcome": "created", "principal": principal(owner, "operator", "member")}))?,
                Reply::json("201 Created", &json!({"outcome": "created", "principal": worker}))?,
                Reply::json("201 Created", &json!({
                    "outcome": "created", "upstream": {
                        "upstream_id": upstream, "slug": "remote", "url": "https://example.org/mcp",
                        "headers": {}, "config_version": 1, "discovered_at_ms": null, "discovered_tool_count": 0,
                        "disabled_at_ms": null, "created_at_ms": 1, "updated_at_ms": 1,
                    },
                }))?,
                Reply::json("201 Created", &json!({
                    "outcome": "created", "account": {
                        "account_id": account, "slug": "remote-auth", "owner_principal_id": root,
                        "visibility": "shared", "kind": "http_auth", "upstream_id": upstream,
                        "secret_version": 1, "created_at_ms": 1, "updated_at_ms": 1,
                    },
                }))?,
                Reply::json("201 Created", &json!({
                    "outcome": "created", "binding": {
                        "principal_id": agent, "upstream_id": upstream, "upstream_slug": "remote",
                        "account_id": account, "account_slug": "remote-auth", "created_at_ms": 1,
                    },
                }))?,
                Reply::json("200 OK", &json!({
                    "upstream_id": upstream, "config_version": 1, "discovered_at_ms": 1,
                    "discovered_tool_count": 1, "tools": [{"tool_name": "echo", "input_schema": {"type": "object"}}],
                }))?,
                Reply::json("200 OK", &json!({
                    "outcome": "updated", "tool": tool_detail(tool, "published", 2, &expected_spec),
                }))?,
                Reply::json("201 Created", &json!({
                    "outcome": "created", "profile": {
                        "profile_id": profile, "slug": "jobs", "discovery_mode": "full", "published_version": 0,
                        "disabled_at_ms": null, "created_at_ms": 1, "updated_at_ms": 1,
                        "draft_bindings": expected_bindings, "published_edition": null,
                    },
                }))?,
                Reply::json("201 Created", &json!({
                    "outcome": "created", "edition": {
                        "profile_id": profile, "version": 1, "discovery_mode": "full", "published_by": root,
                        "published_at_ms": 1, "disabled_at_ms": null, "bindings": expected_bindings,
                    },
                }))?,
                Reply::json("201 Created", &json!({
                    "outcome": "created", "grant": {
                        "grant_id": GrantId::new(), "principal_id": agent, "capability": "invoke",
                        "scope": {"scope_kind": "profile", "scope_id": profile},
                        "issuer_principal_id": root, "created_at_ms": 1, "revoked_at_ms": null,
                    },
                }))?,
            ],
        )?;
        assert!(output.status.success(), "{}", stderr(&output));
        let path = format!("/v1/account-bindings/{agent}/remote");
        let expected = [
            "/v1/me",
            "/v1/tools/published",
            "/v1/principals/operator",
            "/v1/principals/worker",
            "/v1/upstreams/remote",
            "/v1/accounts/remote-auth",
            &path,
            "/v1/upstreams/remote/discover",
            "/v1/tools/published",
            "/v1/profiles/jobs",
            "/v1/profiles/jobs/publish",
            "/v1/grants",
        ];
        assert_eq!(
            requests
                .iter()
                .map(|item| item.url.path())
                .collect::<Vec<_>>(),
            expected
        );
        assert!(
            !requests[2]
                .json()?
                .as_object()
                .is_some_and(|body| body.contains_key("owner_principal_id"))
        );
        let worker = requests[3].json()?;
        assert_eq!(worker["owner_principal_id"], owner.to_string());
        assert!(
            worker
                .as_object()
                .is_some_and(|body| body.get("managed_by_principal_id") == Some(&Value::Null))
        );
        assert_eq!(requests[5].json()?["upstream_id"], upstream.to_string());
        assert_eq!(requests[6].json()?, json!({"account_id": account}));
        assert_eq!(requests[7].json()?, json!({"account_id": account}));
        assert_eq!(requests[8].json()?["spec"], expected_spec);
        assert_eq!(requests[9].json()?["bindings"], expected_bindings);
        assert_eq!(
            requests[11].json()?["scope"],
            json!({"scope_kind": "profile", "scope_id": profile})
        );
        assert_eq!(
            output_json(&output)?["operations"][5]["discovered_tool_count"],
            1
        );
        let report = output_json(&output)?;
        assert_eq!(report["operations"][3]["resource"], "shared/remote-auth");
        assert_eq!(
            report["operations"][9]["resource"],
            "worker/invoke/profile/jobs"
        );
    }
    Ok(())
}

#[test]
fn apply_reports_an_interrupted_response_without_replaying_the_mutation() -> TestResult {
    let harness = Harness::new()?;
    let manifest = harness.directory.join("apply.yaml");
    fs::write(&manifest, "principals: [{name: teammate, kind: member}]\n")?;
    let mut interrupted = Reply::json(
        "201 Created",
        &json!({"outcome": "created", "principal": principal(PrincipalId::new_user(), "teammate", "member")}),
    )?;
    interrupted.interrupted = true;
    let (output, requests) = harness.run(
        &["apply", "-f", path_str(&manifest)?, "-o", "json"],
        vec![Reply::json("200 OK", &admin())?, interrupted],
    )?;
    assert!(!output.status.success());
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1].method, "PUT");
    assert_eq!(requests[1].url.path(), "/v1/principals/teammate");
    assert!(stderr(&output).contains("outcome of the last request is unknown"));
    assert_eq!(
        output_json(&output)?,
        json!({
            "dry_run": false, "operations": [],
            "failure": {"stage": "principal", "resource": "teammate", "outcome_unknown": true},
        })
    );
    Ok(())
}

#[test]
fn invalid_parent_kinds_and_admin_grants_fail_before_any_writes() -> TestResult {
    let harness = Harness::new()?;
    let manifest = harness.directory.join("apply.yaml");
    for (content, external, message) in [
        (
            "principals: [{name: helper, kind: service}, {name: worker, kind: agent, owner: helper}]",
            None,
            "owner must be an administrator or member",
        ),
        (
            "principals: [{name: worker, kind: agent, managed_by: helper}]",
            Some(principal(PrincipalId::new_agent(), "helper", "agent")),
            "an agent cannot manage another principal",
        ),
        (
            "principals: [{name: worker, kind: agent, managed_by: helper}]",
            Some(principal(PrincipalId::new_service(), "helper", "service")),
            "requires an orchestrating service manager",
        ),
        (
            "principals: [{name: helper, kind: member}]\ngrants: [{principal: helper, capability: admin, scope: {scope_kind: global}}]",
            None,
            "grants require an administrator principal",
        ),
    ] {
        fs::write(&manifest, content)?;
        let mut replies = vec![Reply::json("200 OK", &admin())?];
        let expected_count = 1 + usize::from(external.is_some());
        if let Some(principal) = external {
            replies.push(Reply::json("200 OK", &principal)?);
        }
        let (output, requests) = harness.run(&["apply", "-f", path_str(&manifest)?], replies)?;
        assert!(!output.status.success());
        assert!(stderr(&output).contains(message), "{}", stderr(&output));
        assert_eq!(requests.len(), expected_count);
        assert!(requests.iter().all(|request| request.method == "GET"));
    }
    Ok(())
}

#[test]
fn pinned_tool_preflight_checks_only_provably_impossible_versions() -> TestResult {
    let harness = Harness::new()?;
    let manifest = harness.directory.join("apply.yaml");
    let existing = tool_detail(
        ToolId::new(),
        "on",
        2,
        &json!({
            "kind": "command", "program": "/bin/echo", "args": [], "cwd": "/tmp", "env": {},
            "target_selector": {"kind": "tag", "tag": "lab"}, "runtime_ms": 1000, "max_output_bytes": 4096,
        }),
    );
    for (declared, missing, version, allowed) in [
        (true, true, 1, true),
        (true, true, 2, false),
        (true, false, 3, true),
        (true, false, 4, false),
        (false, false, 2, true),
        (false, false, 3, false),
    ] {
        let tools = if declared { TAG_TOOL } else { "" };
        fs::write(
            &manifest,
            format!(
                "{tools}\nprofiles:\n  - slug: selected\n    discovery_mode: full\n    bindings:\n      - {{public_name: one, tool: on, tool_version: {version}}}\n      - {{public_name: two, tool: on, tool_version: {version}}}\n",
            ),
        )?;
        let reply = if missing {
            Reply::problem(
                "404 Not Found",
                &ProblemDetails::new(404, "not_found", "Not found", false, TraceId::new()),
            )?
        } else {
            Reply::json("200 OK", &existing)?
        };
        let (output, requests) = harness.run(
            &["apply", "-f", path_str(&manifest)?, "--dry-run"],
            vec![Reply::json("200 OK", &admin())?, reply],
        )?;
        assert_eq!(output.status.success(), allowed, "{}", stderr(&output));
        if !allowed {
            assert!(stderr(&output).contains("exceeds the possible current version"));
        }
        assert_eq!(requests.len(), 2);
        assert!(requests.iter().all(|request| request.method == "GET"));
        assert_eq!(requests[1].url.path(), "/v1/tools/on");
    }
    Ok(())
}

#[test]
fn orchestrator_account_sections_fail_before_creating_an_agent() -> TestResult {
    let harness = Harness::new()?;
    let mut service = who(
        "orchestrator",
        PrincipalId::new_for_kind(efferian_protocol::PrincipalKind::Service),
        "service",
        json!([]),
    );
    service["principal"]["is_orchestrator"] = json!(true);
    for section in [
        "accounts: [{slug: cred, secret: {kind: secret_kv, entries: {KEY: 'env:UNUSED'}}}]",
        "account_bindings: [{principal: me, upstream: remote, account: cred}]",
    ] {
        let manifest = format!("principals: [{{name: worker}}]\n{section}");
        for args in [
            vec!["apply", "-f", "-"],
            vec!["apply", "-f", "-", "--dry-run"],
        ] {
            let (output, requests) = harness.run_with_input(
                &args,
                vec![Reply::json("200 OK", &service)?],
                manifest.as_bytes(),
            )?;
            assert!(!output.status.success());
            assert!(stderr(&output).contains("require an administrator or member"));
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].url.path(), "/v1/me");
        }
    }
    Ok(())
}

#[test]
fn reserved_mcp_headers_fail_preflight_only_for_upstream_resources() -> TestResult {
    let harness = Harness::new()?;
    let manifest = harness.directory.join("apply.yaml");
    efferian_platform::PrivateFs::write_private_file_atomic(
        &harness.directory,
        "auth",
        b"example",
    )?;
    let account = "accounts:\n  - slug: auth\n    visibility: shared\n    secret: {kind: http_auth, auth: {kind: header, name: Accept, value: 'file:auth'}}\n";
    let upstream = "upstreams:\n  - slug: remote\n    url: 'https://example.org/mcp'\n";
    for (resource, input) in [
        (
            "remote",
            format!("{upstream}    headers: {{Accept: application/json}}"),
        ),
        ("auth", format!("{upstream}{account}    upstream: remote")),
    ] {
        fs::write(
            &manifest,
            format!("principals: [{{name: teammate, kind: member}}]\n{input}"),
        )?;
        for dry_run in [true, false] {
            let mut args = vec!["apply", "-f", path_str(&manifest)?];
            if dry_run {
                args.push("--dry-run");
            }
            let (output, requests) = harness.run(&args, vec![Reply::json("200 OK", &admin())?])?;
            let error = stderr(&output);
            assert!(!output.status.success());
            assert!(
                error.contains(resource) && error.contains("reserved MCP header"),
                "{error}"
            );
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].method, "GET");
            assert_eq!(requests[0].url.path(), "/v1/me");
        }
    }
    fs::write(&manifest, account)?;
    let (output, _) = harness.run(
        &["apply", "-f", path_str(&manifest)?, "--dry-run"],
        vec![Reply::json("200 OK", &admin())?],
    )?;
    assert!(output.status.success(), "{}", stderr(&output));
    Ok(())
}

#[test]
fn shared_invocation_account_checks_upstream_headers_before_writes() -> TestResult {
    let harness = Harness::new()?;
    let manifest = harness.directory.join("apply.yaml");
    efferian_platform::PrivateFs::write_private_file_atomic(
        &harness.directory,
        "auth",
        b"fixture",
    )?;
    fs::write(
        &manifest,
        r#"
upstreams:
  - {slug: remote, url: 'https://example.org/mcp', headers: {X-Credential: placeholder}}
accounts:
  - slug: auth
    upstream: remote
    visibility: shared
    secret: {kind: http_auth, auth: {kind: header, name: x-credential, value: 'file:auth'}}
tools:
  - slug: echo
    spec: {kind: upstream_ref, upstream: remote, upstream_tool_name: echo, account_mode: shared_account, shared_account: auth, runtime_ms: 1000}
"#,
    )?;
    let (output, requests) = harness.run(
        &["apply", "-f", path_str(&manifest)?],
        vec![Reply::json("200 OK", &admin())?],
    )?;
    assert!(!output.status.success());
    assert!(stderr(&output).contains("collides with the authentication header"));
    assert_eq!(requests.len(), 1);
    Ok(())
}

#[test]
fn secret_kv_rejects_oversize_input_before_reading_further_references() -> TestResult {
    let harness = Harness::new()?;
    let file = harness.directory.join("apply.yaml");
    efferian_platform::PrivateFs::write_private_file_atomic(
        &harness.directory,
        "large",
        &vec![b'a'; 128 * 1024],
    )?;
    for (entries, error) in [
        (
            (0..=efferian_protocol::MAX_SECRET_KV_ENTRIES)
                .map(|i| format!("K{i}: 'file:missing'"))
                .collect::<Vec<_>>()
                .join(", "),
            "secret entries count",
        ),
        (
            "A: 'file:large', B: 'file:large', C: 'file:missing'".to_owned(),
            "serialized request exceeds 256 KiB",
        ),
    ] {
        fs::write(
            &file,
            format!(
                "accounts: [{{slug: one, secret: {{kind: secret_kv, entries: {{{entries}}}}}}}]"
            ),
        )?;
        let (output, requests) = harness.run(
            &["apply", "-f", path_str(&file)?],
            vec![Reply::json("200 OK", &admin())?],
        )?;
        assert!(!output.status.success());
        assert!(stderr(&output).contains(error), "{}", stderr(&output));
        assert_eq!(requests.len(), 1);
    }
    Ok(())
}

#[test]
fn implicit_discovery_checks_the_manifest_callers_bound_secret_header() -> TestResult {
    let harness = Harness::new()?;
    let manifest = harness.directory.join("apply.yaml");
    efferian_platform::PrivateFs::write_private_file_atomic(
        &harness.directory,
        "auth",
        b"fixture",
    )?;
    fs::write(
        &manifest,
        r#"
upstreams:
  - slug: remote
    url: https://example.org/mcp
    headers: {X-Credential: placeholder}
accounts:
  - slug: remote-auth
    upstream: remote
    secret:
      kind: http_auth
      auth: {kind: header, name: x-credential, value: 'file:auth'}
account_bindings:
  - {principal: me, upstream: remote, account: remote-auth}
"#,
    )?;
    let (output, requests) = harness.run(
        &["apply", "-f", path_str(&manifest)?],
        vec![Reply::json("200 OK", &admin())?],
    )?;
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("collides with the authentication header"),
        "{}",
        stderr(&output)
    );
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url.path(), "/v1/me");
    Ok(())
}

#[test]
fn account_preflight_counts_escaped_json_bytes_without_sending_secrets() -> TestResult {
    let harness = Harness::new()?;
    let manifest = harness.directory.join("apply.yaml");
    fs::write(
        &manifest,
        r#"
principals: [{name: teammate, kind: member}]
accounts:
  - slug: big
    secret: {kind: secret_kv, entries: {FIRST: 'file:first', SECOND: 'file:second'}}
"#,
    )?;
    for (byte, allowed) in [(b'a', true), (b'\\', false)] {
        let value = vec![byte; 64 * 1024];
        for name in ["first", "second"] {
            efferian_platform::PrivateFs::write_private_file_atomic(
                &harness.directory,
                name,
                &value,
            )?;
        }
        let mut args = vec!["apply", "-f", path_str(&manifest)?];
        if allowed {
            args.push("--dry-run");
        }
        let (output, requests) = harness.run(&args, vec![Reply::json("200 OK", &admin())?])?;
        assert_eq!(output.status.success(), allowed, "{}", stderr(&output));
        if !allowed {
            assert!(stderr(&output).contains("serialized request exceeds 256 KiB"));
        }
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].url.path(), "/v1/me");
    }
    Ok(())
}

const API_BODY_LIMIT: usize = 256 * 1024;
const LARGE_PROFILE_BINDINGS: usize = 1000;

fn large_profile_request(tool_id: ToolId) -> ProfilePut {
    ProfilePut {
        discovery_mode: DiscoveryMode::Full,
        bindings: (0..LARGE_PROFILE_BINDINGS)
            .map(|index| ProfileToolBinding {
                public_name: format!("echo-{index}"),
                description_override: Some(String::new()),
                tool_id,
                tool_version: 1,
                fixed_node_id: None,
                curated_featured: false,
                execution_mode: ExecutionMode::Auto,
                inline_wait_ms: None,
            })
            .collect(),
    }
}

fn large_profile_yaml(request: &ProfilePut) -> TestResult<String> {
    let mut yaml =
        "profiles:\n  - slug: wide-profile\n    discovery_mode: full\n    bindings:\n".to_owned();
    for binding in &request.bindings {
        writeln!(
            yaml,
            "      - {{public_name: {}, tool: on, description_override: {}}}",
            binding.public_name,
            binding.description_override.as_deref().unwrap_or_default()
        )?;
    }
    Ok(yaml)
}

#[test]
fn profile_and_upstream_wire_bodies_are_bounded_before_any_write() -> TestResult {
    let harness = Harness::new()?;
    let manifest = harness.directory.join("apply.yaml");
    let mut request = large_profile_request(ToolId::new());
    for binding in &mut request.bindings {
        binding.description_override = Some("d".repeat(145));
    }
    assert!(serde_json::to_vec(&request)?.len() > API_BODY_LIMIT);

    let profile = format!("{TAG_TOOL}\n{}", large_profile_yaml(&request)?);
    let upstream = format!(
        "upstreams:\n  - slug: wide-upstream\n    url: |-\n      https://example.org/{}\n",
        "\"".repeat(140_000)
    );
    for (slug, body) in [("wide-profile", profile), ("wide-upstream", upstream)] {
        let input = format!("principals: [{{name: teammate, kind: member}}]\n{body}");
        assert!(input.len() < API_BODY_LIMIT);
        fs::write(&manifest, input)?;
        for dry_run in [true, false] {
            let mut args = vec!["apply", "-f", path_str(&manifest)?];
            if dry_run {
                args.push("--dry-run");
            }
            let (output, requests) = harness.run(&args, vec![Reply::json("200 OK", &admin())?])?;
            assert!(!output.status.success());
            let error = stderr(&output);
            assert!(
                error.contains(slug) && error.contains("serialized request exceeds 256 KiB"),
                "{error}"
            );
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].method, "GET");
            assert_eq!(requests[0].url.path(), "/v1/me");
        }
    }
    Ok(())
}

#[test]
fn profile_size_uses_known_versions_and_rechecks_a_local_version_after_upsert() -> TestResult {
    let harness = Harness::new()?;
    let manifest = harness.directory.join("apply.yaml");
    let tool_id = ToolId::new();
    let mut request = large_profile_request(tool_id);
    let base = serde_json::to_vec(&request)?.len();
    let description_bytes = API_BODY_LIMIT - base - 500;
    for (index, binding) in request.bindings.iter_mut().enumerate() {
        let length = description_bytes / LARGE_PROFILE_BINDINGS
            + usize::from(index < description_bytes % LARGE_PROFILE_BINDINGS);
        binding.description_override = Some("d".repeat(length));
    }
    assert_eq!(serde_json::to_vec(&request)?.len(), API_BODY_LIMIT - 500);
    let profile = large_profile_yaml(&request)?;
    let local_manifest = format!("{TAG_TOOL}\n{profile}");
    assert!(local_manifest.len() < API_BODY_LIMIT);
    fs::write(&manifest, &local_manifest)?;

    let (dry_run, requests) = harness.run(
        &["apply", "-f", path_str(&manifest)?, "--dry-run"],
        vec![
            Reply::json("200 OK", &admin())?,
            Reply::problem(
                "404 Not Found",
                &ProblemDetails::new(404, "not_found", "Not found", false, TraceId::new()),
            )?,
        ],
    )?;
    assert!(dry_run.status.success(), "{}", stderr(&dry_run));
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].url.path(), "/v1/me");
    assert_eq!(requests[1].method, "GET");
    assert_eq!(requests[1].url.path(), "/v1/tools/on");

    let tool = tool_detail(
        tool_id,
        "on",
        10,
        &json!({
            "kind": "command", "program": "/bin/echo", "args": [], "cwd": "/tmp", "env": {},
            "target_selector": {"kind": "tag", "tag": "lab"}, "runtime_ms": 1000, "max_output_bytes": 4096,
        }),
    );
    fs::write(
        &manifest,
        format!("principals: [{{name: teammate, kind: member}}]\n{local_manifest}"),
    )?;
    for dry_run in [true, false] {
        let mut args = vec!["apply", "-f", path_str(&manifest)?];
        if dry_run {
            args.push("--dry-run");
        }
        let (existing, requests) = harness.run(
            &args,
            vec![
                Reply::json("200 OK", &admin())?,
                Reply::json("200 OK", &tool)?,
            ],
        )?;
        assert!(!existing.status.success());
        assert!(stderr(&existing).contains("serialized request exceeds 256 KiB"));
        assert_eq!(requests.len(), 2);
        assert!(requests.iter().all(|request| request.method == "GET"));
        assert_eq!(requests[1].url.path(), "/v1/tools/on");
    }

    fs::write(&manifest, local_manifest)?;
    let mut prior_tool = tool.clone();
    prior_tool["current_version"] = json!(9);
    let (apply, requests) = harness.run(
        &["apply", "-f", path_str(&manifest)?, "-o", "json"],
        vec![
            Reply::json("200 OK", &admin())?,
            Reply::json("200 OK", &prior_tool)?,
            Reply::json("200 OK", &json!({"outcome": "updated", "tool": tool}))?,
        ],
    )?;
    assert!(!apply.status.success());
    assert!(stderr(&apply).contains("serialized request exceeds 256 KiB"));
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[1].method, "GET");
    assert_eq!(requests[1].url.path(), "/v1/tools/on");
    assert_eq!(requests[2].method, "PUT");
    assert_eq!(requests[2].url.path(), "/v1/tools/on");
    assert_eq!(
        output_json(&apply)?,
        json!({
            "dry_run": false,
            "operations": [{"stage": "tool", "resource": "on", "outcome": "updated"}],
            "failure": {"stage": "profile", "resource": "wide-profile", "code": "body_too_large", "outcome_unknown": false},
        })
    );

    fs::write(&manifest, profile)?;
    let (external, requests) = harness.run(
        &["apply", "-f", path_str(&manifest)?, "--dry-run"],
        vec![
            Reply::json("200 OK", &admin())?,
            Reply::json("200 OK", &tool)?,
        ],
    )?;
    assert!(!external.status.success());
    assert!(stderr(&external).contains("serialized request exceeds 256 KiB"));
    assert_eq!(requests.len(), 2);
    assert!(requests.iter().all(|request| request.method == "GET"));
    assert_eq!(requests[1].url.path(), "/v1/tools/on");
    Ok(())
}
