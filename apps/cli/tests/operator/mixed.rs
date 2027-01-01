use efferian_protocol::{
    DiscoveredUpstreamTool, EgressPolicy, ToolDefinition, UpstreamId, sha256_hex,
};

use super::*;

#[derive(Clone, Copy)]
struct Service {
    id: UpstreamId,
    account: AccountId,
    account_target: UpstreamId,
    node: NodeId,
    change_output: bool,
    bad_digest: bool,
}

impl Service {
    fn new(node: NodeId) -> Self {
        let id = UpstreamId::new();
        Self {
            id,
            account: AccountId::new(),
            account_target: id,
            node,
            change_output: false,
            bad_digest: false,
        }
    }

    fn tool(&self, name: &str) -> TestResult<DiscoveredUpstreamTool> {
        Ok(serde_json::from_value(json!({
            "name":name,
            "description":"provider-marker",
            "input_schema":{"type":"object"},
            "output_schema":{"type":"object","title":if self.change_output && name == "status" {"new"} else {"old"}},
            "annotations":{"readOnlyHint":true, "extra":"catalog-marker"}
        }))?)
    }

    fn plan(self, f: &Files) -> TestResult<(Output, Vec<Request>)> {
        f.run(
            &[
                "plan",
                "-f",
                &f.path("inputs/deploy.yaml"),
                "--out",
                &f.path("review/plan.json"),
                "-o",
                "json",
            ],
            move |r| self.reply(r),
        )
    }

    fn reply(self, request: &Request) -> TestResult<Reply> {
        match request.url.path() {
            "/v1/upstreams/build-server" => {
                let jobs = self.tool("jobs")?;
                let status = self.tool("status")?;
                return Reply::json(
                    "200 OK",
                    &json!({
                        "upstream":{
                            "slug":"build-server", "upstream_id":self.id, "config_version":1,
                            "registration_mode":"streamable_http", "context_approved":false, "available":true,
                            "address":"https://build.example.test/mcp", "destination_digest":"1".repeat(64)
                        },
                        "discovered_at_ms":42,
                        "tools":[
                            {"tool":jobs,"contract_digest":jobs.contract_digest()?},
                            {"tool":status,"contract_digest":status.contract_digest()?}
                        ]
                    }),
                );
            }
            "/v1/accounts/report-reader" => {
                return Reply::json(
                    "200 OK",
                    &json!({
                        "slug":"report-reader", "account_id":self.account, "target":{"kind":"upstream","upstream_id":self.account_target},
                        "kind":"http_auth", "secret_version":2, "available":true,
                    }),
                );
            }
            "/v1/tools/summary/plan" => return plan_reply(request, &[self.node], None),
            "/v1/tools/summary" => return put_reply(request, ToolId::new(), "created"),
            _ => {}
        }
        let name = slug(request)?;
        let body = request.json()?;
        let candidate = &body["candidate"];
        assert_eq!(candidate["kind"], "upstream");
        assert!(candidate.get("example").is_none());
        assert!(candidate.get("pinned_node_ids").is_none());
        assert!(candidate["definition"].get("input_schema").is_none());
        let definition: ToolDefinition = serde_json::from_value(candidate["definition"].clone())?;
        let tool = self.tool(name)?;
        assert_eq!(candidate["contract_digest"], tool.contract_digest()?);
        let frozen = definition
            .freeze_revision(
                Some((self.id, &tool)),
                300_000,
                300_000,
                &EgressPolicy::default(),
            )
            .map_err(|issue| issue.error)?;
        let digest = if self.bad_digest {
            "0".repeat(64)
        } else {
            sha256_hex(&frozen.canonical_bytes()?)
        };
        let mut pins = json!({"kind":"upstream", "upstream_id":self.id, "contract_digest":tool.contract_digest()?});
        if name == "jobs" {
            let pin = json!({"account_id":self.account,"kind":"http_auth","secret_version":2});
            assert_eq!(candidate["account"], pin);
            assert_eq!(definition.spec.account_id(), Some(self.account));
            pins["account"] = pin;
        } else {
            assert!(candidate.get("account").is_none());
            assert!(definition.spec.account_id().is_none());
        }
        if request.method == "PUT" {
            assert_eq!(body["proposed_version"], 1);
            assert_eq!(body["pins"], pins);
            return Reply::json(
                "201 Created",
                &json!({
                    "slug":name, "outcome":"created", "tool_id":ToolId::new(), "tool_version":1,
                    "pins":pins, "definition_digest":digest
                }),
            );
        }
        Reply::json(
            "200 OK",
            &json!({
                "slug":name, "expected":{"kind":"absent"}, "change":"created", "proposed_version":1,
                "pins":pins, "definition_digest":digest, "runtime_ms":1000,
                "summary":{"kind":"upstream","tool_name":name, "context_approved":false,
                           "account_mode":candidate["definition"]["spec"]["account_mode"]},
            }),
        )
    }
}

fn mixed() -> TestResult<Files> {
    let f = Files::new(&["jobs", "summary", "status"])?;
    let mut deployment = f.read("inputs/deploy.yaml")?;
    deployment["bindings"]["ci"] = json!("build-server");
    f.write("inputs/deploy.yaml", &deployment)?;
    f.write(
        "inputs/jobs.yaml",
        &json!({
            "name":"jobs", "runtime_ms":1000, "account":"reader", "description":"Pinned",
            "upstream_ref":{"upstream":"ci","tool_name":"jobs","account_mode":"shared_account"}
        }),
    )?;
    f.write(
        "inputs/status.yaml",
        &json!({
            "name":"status", "runtime_ms":1000,
            "upstream_ref":{"upstream":"ci","tool_name":"status","account_mode":"caller_bound"}
        }),
    )?;
    Ok(f)
}

pub(super) fn staged() -> TestResult<(Files, Value)> {
    let f = mixed()?;
    let service = Service::new(f.node);
    let (output, _) = service.plan(&f)?;
    require_success(&output)?;
    let (output, _) = f.stage(move |r| service.reply(r))?;
    require_success(&output)?;
    let prepared = f.verify_report(&output, "staged/ready.json")?;
    Ok((f, prepared))
}

#[test]
fn mixed_snapshot_is_checked_once_per_service_and_staged_in_declaration_order() -> TestResult {
    let f = mixed()?;
    let service = Service::new(f.node);
    for invalid in [
        Service {
            account_target: UpstreamId::new(),
            ..service
        },
        Service {
            bad_digest: true,
            ..service
        },
    ] {
        let (output, _) = invalid.plan(&f)?;
        assert!(!output.status.success());
        assert!(!Path::new(&f.path("review/plan.json")).exists());
    }
    let (output, requests) = service.plan(&f)?;
    require_success(&output)?;
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.url.path().starts_with("/v1/upstreams/"))
            .count(),
        1
    );
    let plan = f.verify_report(&output, "review/plan.json")?;
    assert_eq!(plan["entries"][0]["context_approved"], false);
    assert_eq!(plan["entries"][0]["summary"]["upstream"], "build-server");
    assert!(stderr(&output).contains("Publication is blocked"));
    assert!(stderr(&output).contains("no hidden shared context between calls"));
    assert!(stderr(&output).contains("false"));
    assert!(!plan.to_string().contains("-marker"));
    // A changed output schema at the end of the deployment invalidates the
    // whole preflight. The earlier, unrelated entries have not been staged.
    let changed = Service {
        change_output: true,
        ..service
    };
    let (output, requests) = f.stage(move |r| changed.reply(r))?;
    assert!(!output.status.success());
    assert!(stderr(&output).contains("status"));
    assert!(requests.iter().all(|r| r.method != "PUT"));
    let (output, requests) = f.stage(move |r| service.reply(r))?;
    require_success(&output)?;
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.url.path().starts_with("/v1/upstreams/"))
            .count(),
        1
    );
    let writes = requests
        .iter()
        .filter(|r| r.method == "PUT")
        .map(slug)
        .collect::<TestResult<Vec<_>>>()?;
    assert_eq!(writes, ["jobs", "summary", "status"]);
    let doc = f.verify_report(&output, "staged/ready.json")?;
    assert!(!doc.to_string().contains("-marker"));
    assert_eq!(doc["entries"][0]["pins"]["account"]["secret_version"], 2);
    assert_eq!(doc["entries"][1]["pins"]["kind"], "managed");
    for index in [0, 2] {
        assert_eq!(doc["entries"][index]["pins"]["kind"], "upstream");
        assert!(doc["entries"][index].get("example_digest").is_none());
        assert!(
            doc["entries"][index]["summary"]
                .get("max_output_bytes")
                .is_none()
        );
    }
    // A managed test only needs its own live pins. No external catalog or
    // shared-account metadata is read for either of the other entries.
    let (output, requests) = f.test(f.node, |r| {
        execution(
            r,
            ExecutionId::new(),
            "succeeded",
            "available",
            Some(json!({"kind":"json_value_and_stderr","value":{},"stderr":""})),
        )
    })?;
    require_success(&output)?;
    assert_eq!(
        requests.iter().map(|r| r.url.path()).collect::<Vec<_>>(),
        ["/v1/info", "/v1/me", "/v1/tools/summary/test"]
    );
    let (output, requests) = f.run(
        &[
            "test",
            "-f",
            &f.path("staged/ready.json"),
            "--tool",
            "jobs",
            "--node",
            &f.node.to_string(),
        ],
        |_| Err("unexpected request".into()),
    )?;
    assert!(!output.status.success());
    assert!(stderr(&output).contains("managed operation"));
    assert!(requests.is_empty());
    for (field, replacement) in [
        ("/entries/2/pins/upstream_id", json!(UpstreamId::new())),
        ("/entries/2/summary/tool_name", json!("jobs")),
        ("/entries/0/pins/account/kind", json!("ssh_key")),
        ("/entries/0/pins/contract_digest", json!("INVALID")),
        (
            "/entries/2/pins/contract_digest",
            doc["entries"][0]["pins"]["contract_digest"].clone(),
        ),
        (
            "/entries/2/definition_digest",
            doc["entries"][0]["definition_digest"].clone(),
        ),
        ("/entries/1/definition_digest", json!("f".repeat(64))),
        ("/entries/2/pins", doc["entries"][1]["pins"].clone()),
    ] {
        let mut bad = doc.clone();
        *bad.pointer_mut(field).ok_or("missing field")? = replacement;
        bad.as_object_mut()
            .ok_or("object")?
            .remove("prepared_digest");
        bad["prepared_digest"] = json!(canonical_json_sha256(&bad)?);
        f.write("staged/ready.json", &bad)?;
        let (output, requests) = f.test(f.node, |_| Err("unexpected request".into()))?;
        assert!(!output.status.success(), "{field}");
        assert!(requests.is_empty());
    }
    Ok(())
}

#[test]
fn pure_upstream_deployment_without_node_ids_and_two_upstreams_mixed_work_end_to_end() -> TestResult
{
    use efferian_protocol::{EditionId, GrantId, ProfileId};

    // 1. Pure-upstream deployment with NO `node_ids`: check -> plan -> stage ->
    //    test (rejected locally) -> profile plan -> publish with Target::Upstream impact.
    let f = Files::new(&[])?;
    let service = Service::new(f.node);
    f.write(
        "inputs/deploy.yaml",
        &json!({
            "operations": ["status.yaml"],
            "bindings": {"ci": "build-server"},
        }),
    )?;
    f.write(
        "inputs/status.yaml",
        &json!({
            "name": "status",
            "runtime_ms": 1000,
            "upstream_ref": {"upstream": "ci", "tool_name": "status", "account_mode": "none"},
        }),
    )?;
    let (check_out, check_reqs) = f.hub.run(
        &["check", "-f", &f.path("inputs/deploy.yaml"), "-o", "json"],
        vec![],
    )?;
    require_success(&check_out)?;
    assert!(check_reqs.is_empty());
    let (plan_out, _) = service.plan(&f)?;
    require_success(&plan_out)?;
    let (stage_out, _) = f.stage(move |r| service.reply(r))?;
    require_success(&stage_out)?;
    let prepared = f.verify_report(&stage_out, "staged/ready.json")?;
    let (test_out, test_reqs) = f.run(
        &[
            "test",
            "-f",
            &f.path("staged/ready.json"),
            "--tool",
            "status",
            "--node",
            &f.node.to_string(),
        ],
        |_| Err("unexpected request".into()),
    )?;
    assert!(!test_out.status.success());
    assert!(test_reqs.is_empty());

    let entry = &prepared["entries"][0];
    let pins = &entry["pins"];
    fs::write(
        f.path("inputs/profile.yaml"),
        "slug: ci-only\ndiscovery_mode: full\nbindings:\n  - {tool: status, public_name: check_status}\n",
    )?;
    let binding = json!({
        "public_name": "check_status", "curated_featured": false, "execution_mode": "auto",
        "inline_wait_ms": 15000, "tool_id": entry["tool_id"], "tool_version": 1,
        "definition_digest": entry["definition_digest"],
    });
    let profile_id = ProfileId::new();
    let old_edition = EditionId::new();
    let upstream_impact = json!([{
        "target": {"kind": "upstream", "upstream_id": service.id},
        "before": [], "after": ["check_status"], "changed": [],
        "grants": [{
            "grant_id": GrantId::new(),
            "principal_id": f.hub.principal_id,
            "capability": "invoke",
            "selector": {"kind": "follow"},
            "stays_active": true,
        }],
    }]);
    let profile_plan = json!({
        "publication": {
            "slug": "ci-only", "hub_id": f.hub.hub_id, "history_id": f.hub.history_id,
            "expected": {"kind": "existing", "profile_id": profile_id, "edition_id": old_edition},
            "access_revision": 3, "discovery_mode": "full", "ordered_bindings": [binding],
            "dependencies": {
                "static_accounts": [],
                "selected_upstreams": [{"upstream_id": service.id, "contract_digest": pins["contract_digest"]}],
            },
        },
        "outcome": "updated",
        "diff": {
            "previous_mode": null, "disabled_at_ms": 100,
            "bindings": [{"public_name": "check_status", "before": null,
                "after": {"position": 1, "binding": binding, "account": null}}],
            "revisions": [{
                "tool_id": entry["tool_id"], "tool_version": 1,
                "definition_digest": entry["definition_digest"],
                "input_schema_sha256": canonical_json_sha256(&json!({"type":"object"}))?,
                "node_ids": [], "runtime_ms": 1000, "max_output_bytes": null, "account_id": null,
                "field_digests": {
                    "description": canonical_json_sha256(&json!("provider-marker"))?,
                    "annotations": canonical_json_sha256(&json!({"read_only_hint": true}))?,
                },
                "details": {
                    "kind": "upstream_ref", "upstream_id": service.id,
                    "address": "https://build.example.test/mcp",
                    "destination_digest": "1".repeat(64), "tool_name": "status",
                    "contract_digest": pins["contract_digest"], "account_mode": "none",
                    "output_schema_sha256": canonical_json_sha256(&json!({"type":"object","title":"old"}))?,
                },
            }],
        },
        "impact": upstream_impact,
    });
    let (plan_prof, _) = f.hub.run(
        &[
            "profile",
            "plan",
            "-f",
            &f.path("staged/ready.json"),
            "--profile",
            &f.path("inputs/profile.yaml"),
            "--out",
            &f.path("review/ci-only.json"),
            "-o",
            "json",
        ],
        vec![f.hub.info()?, Reply::json("200 OK", &profile_plan)?],
    )?;
    require_success(&plan_prof)?;
    let pub_resp = json!({
        "hub_id": f.hub.hub_id, "history_id": f.hub.history_id, "slug": "ci-only",
        "profile_id": profile_id, "edition_id": EditionId::new(), "version": 2,
        "access_revision": 3, "outcome": "updated", "impact": upstream_impact,
    });
    let (pub_out, _) = f.hub.run(
        &[
            "publish",
            "-f",
            &f.path("staged/ready.json"),
            "--plan",
            &f.path("review/ci-only.json"),
            "-o",
            "json",
        ],
        vec![f.hub.info()?, Reply::json("201 Created", &pub_resp)?],
    )?;
    require_success(&pub_out)?;
    assert_eq!(
        output_json(&pub_out)?["impact"][0]["target"]["kind"],
        "upstream"
    );

    // 2. Mixed deployment with TWO distinct upstreams (alpha + beta) + managed summary.
    let f2 = Files::new(&["summary"])?;
    let alpha = Service::new(f2.node);
    let beta = Service::new(f2.node);
    let mut dep = f2.read("inputs/deploy.yaml")?;
    dep["operations"] = json!(["alpha.yaml", "summary.yaml", "beta.yaml"]);
    dep["bindings"]["up_a"] = json!("svc-alpha");
    dep["bindings"]["up_b"] = json!("svc-beta");
    f2.write("inputs/deploy.yaml", &dep)?;
    f2.write(
        "inputs/alpha.yaml",
        &json!({
            "name": "alpha", "runtime_ms": 1000,
            "upstream_ref": {"upstream": "up_a", "tool_name": "status", "account_mode": "none"},
        }),
    )?;
    f2.write(
        "inputs/beta.yaml",
        &json!({
            "name": "beta", "runtime_ms": 1000,
            "upstream_ref": {"upstream": "up_b", "tool_name": "status", "account_mode": "none"},
        }),
    )?;
    let two_handler = move |r: &Request| -> TestResult<Reply> {
        match r.url.path() {
            "/v1/upstreams/svc-alpha" => {
                let tool = alpha.tool("status")?;
                Reply::json(
                    "200 OK",
                    &json!({
                        "upstream": {
                            "slug": "svc-alpha", "upstream_id": alpha.id, "config_version": 1,
                            "registration_mode": "streamable_http", "context_approved": false,
                            "available": true, "address": "https://alpha.example.test/mcp",
                            "destination_digest": "1".repeat(64)
                        },
                        "discovered_at_ms": 42,
                        "tools": [{"tool": tool, "contract_digest": tool.contract_digest()?}]
                    }),
                )
            }
            "/v1/upstreams/svc-beta" => {
                let tool = beta.tool("status")?;
                Reply::json(
                    "200 OK",
                    &json!({
                        "upstream": {
                            "slug": "svc-beta", "upstream_id": beta.id, "config_version": 1,
                            "registration_mode": "streamable_http", "context_approved": true,
                            "available": true, "address": "https://beta.example.test/mcp",
                            "destination_digest": "2".repeat(64)
                        },
                        "discovered_at_ms": 42,
                        "tools": [{"tool": tool, "contract_digest": tool.contract_digest()?}]
                    }),
                )
            }
            "/v1/tools/alpha/plan" | "/v1/tools/alpha" => {
                let tool = alpha.tool("status")?;
                let body = r.json()?;
                let def: ToolDefinition =
                    serde_json::from_value(body["candidate"]["definition"].clone())?;
                let frozen = def
                    .freeze_revision(
                        Some((alpha.id, &tool)),
                        300_000,
                        300_000,
                        &EgressPolicy::default(),
                    )
                    .map_err(|issue| issue.error)?;
                let digest = sha256_hex(&frozen.canonical_bytes()?);
                let pins = json!({"kind":"upstream","upstream_id":alpha.id,"contract_digest":tool.contract_digest()?});
                if r.method == "PUT" {
                    Reply::json(
                        "201 Created",
                        &json!({"slug":"alpha","outcome":"created","tool_id":ToolId::new(),"tool_version":1,"pins":pins,"definition_digest":digest}),
                    )
                } else {
                    Reply::json(
                        "200 OK",
                        &json!({"slug":"alpha","expected":{"kind":"absent"},"change":"created","proposed_version":1,"pins":pins,"definition_digest":digest,"runtime_ms":1000,"summary":{"kind":"upstream","tool_name":"status","context_approved":false,"account_mode":"none"}}),
                    )
                }
            }
            "/v1/tools/beta/plan" | "/v1/tools/beta" => {
                let tool = beta.tool("status")?;
                let body = r.json()?;
                let def: ToolDefinition =
                    serde_json::from_value(body["candidate"]["definition"].clone())?;
                let frozen = def
                    .freeze_revision(
                        Some((beta.id, &tool)),
                        300_000,
                        300_000,
                        &EgressPolicy::default(),
                    )
                    .map_err(|issue| issue.error)?;
                let digest = sha256_hex(&frozen.canonical_bytes()?);
                let pins = json!({"kind":"upstream","upstream_id":beta.id,"contract_digest":tool.contract_digest()?});
                if r.method == "PUT" {
                    Reply::json(
                        "201 Created",
                        &json!({"slug":"beta","outcome":"created","tool_id":ToolId::new(),"tool_version":1,"pins":pins,"definition_digest":digest}),
                    )
                } else {
                    Reply::json(
                        "200 OK",
                        &json!({"slug":"beta","expected":{"kind":"absent"},"change":"created","proposed_version":1,"pins":pins,"definition_digest":digest,"runtime_ms":1000,"summary":{"kind":"upstream","tool_name":"status","context_approved":true,"account_mode":"none"}}),
                    )
                }
            }
            _ => alpha.reply(r),
        }
    };
    let (p2, reqs) = f2.run(
        &[
            "plan",
            "-f",
            &f2.path("inputs/deploy.yaml"),
            "--out",
            &f2.path("review/plan.json"),
            "-o",
            "json",
        ],
        two_handler,
    )?;
    require_success(&p2)?;
    assert_eq!(
        reqs.iter()
            .filter(|r| r.url.path().starts_with("/v1/upstreams/"))
            .count(),
        2
    );
    let (s2, _) = f2.stage(two_handler)?;
    require_success(&s2)?;
    let prep2 = f2.verify_report(&s2, "staged/ready.json")?;
    assert_eq!(prep2["entries"][0]["pins"]["upstream_id"], json!(alpha.id));
    assert_eq!(prep2["entries"][1]["pins"]["kind"], "managed");
    assert_eq!(prep2["entries"][2]["pins"]["upstream_id"], json!(beta.id));

    // 3. Duplicate upstream_id across two upstream slugs and upstream/shared-account
    //    lookup errors include slug context without leaking 400 detail/path.
    let dup_id = alpha.id;
    let dup_tool = alpha.tool("status")?;
    let dup_digest = dup_tool.contract_digest()?;
    let (dup_out, _) = f2.run(
        &[
            "plan",
            "-f",
            &f2.path("inputs/deploy.yaml"),
            "--out",
            &f2.path("review/dup.json"),
        ],
        move |r: &Request| match r.url.path() {
            "/v1/upstreams/svc-alpha" | "/v1/upstreams/svc-beta" => Reply::json(
                "200 OK",
                &json!({
                    "upstream": {
                        "slug": r.url.path().trim_start_matches("/v1/upstreams/"),
                        "upstream_id": dup_id, "config_version": 1,
                        "registration_mode": "streamable_http", "context_approved": true,
                        "available": true, "address": "https://dup.example.test/mcp",
                        "destination_digest": "3".repeat(64)
                    },
                    "discovered_at_ms": 42,
                    "tools": [{"tool": dup_tool, "contract_digest": dup_digest}]
                }),
            ),
            "/v1/tools/alpha/plan" => {
                let body = r.json()?;
                let def: ToolDefinition =
                    serde_json::from_value(body["candidate"]["definition"].clone())?;
                let frozen = def
                    .freeze_revision(
                        Some((dup_id, &dup_tool)),
                        300_000,
                        300_000,
                        &EgressPolicy::default(),
                    )
                    .map_err(|issue| issue.error)?;
                let digest = sha256_hex(&frozen.canonical_bytes()?);
                let pins = json!({"kind":"upstream","upstream_id":dup_id,"contract_digest":dup_digest});
                Reply::json(
                    "200 OK",
                    &json!({"slug":"alpha","expected":{"kind":"absent"},"change":"created","proposed_version":1,"pins":pins,"definition_digest":digest,"runtime_ms":1000,"summary":{"kind":"upstream","tool_name":"status","context_approved":true,"account_mode":"none"}}),
                )
            }
            _ => alpha.reply(r),
        },
    )?;
    assert!(!dup_out.status.success());
    let dup_err = String::from_utf8_lossy(&dup_out.stderr);
    assert!(
        dup_err.contains("upstream svc-beta:") && dup_err.contains("duplicate upstream_id"),
        "{dup_err}"
    );

    let (up_err_out, _) = f2.run(
        &[
            "plan",
            "-f",
            &f2.path("inputs/deploy.yaml"),
            "--out",
            &f2.path("review/up-err.json"),
        ],
        move |r: &Request| match r.url.path() {
            "/v1/tools/summary/plan" => alpha.reply(r),
            "/v1/upstreams/svc-alpha" => {
                let problem: efferian_protocol::ProblemDetails = serde_json::from_value(json!({
                    "type": "urn:efferian:problem:invalid_input",
                    "title": "Bad Request",
                    "status": 400,
                    "code": "invalid_input",
                    "detail": "hidden-upstream-detail",
                    "extensions": {"path": "/hidden-upstream-path"},
                    "retryable": false,
                    "trace_id": efferian_protocol::TraceId::new(),
                }))?;
                Reply::problem("400 Bad Request", &problem)
            }
            _ => Err(format!("unexpected request: {}", r.url.path()).into()),
        },
    )?;
    assert!(!up_err_out.status.success());
    let up_err = String::from_utf8_lossy(&up_err_out.stderr);
    assert!(up_err.contains("upstream svc-alpha:"), "{up_err}");
    assert!(!up_err.contains("hidden-upstream-detail"), "{up_err}");
    assert!(!up_err.contains("hidden-upstream-path"), "{up_err}");

    let f3 = Files::new(&["summary"])?;
    let mut dep3 = f3.read("inputs/deploy.yaml")?;
    dep3["bindings"]["acct"] = json!("shared-acct-slug");
    f3.write("inputs/deploy.yaml", &dep3)?;
    let mut sum3 = f3.read("inputs/summary.yaml")?;
    sum3["account"] = json!("acct");
    sum3["env"] = json!({"TOK": {"kind": "secret", "key": "k"}});
    f3.write("inputs/summary.yaml", &sum3)?;
    let (acc_err_out, _) = f3.run(
        &[
            "plan",
            "-f",
            &f3.path("inputs/deploy.yaml"),
            "--out",
            &f3.path("review/acc-err.json"),
        ],
        |r: &Request| match r.url.path() {
            "/v1/accounts/shared-acct-slug" => {
                let problem: efferian_protocol::ProblemDetails = serde_json::from_value(json!({
                    "type": "urn:efferian:problem:invalid_input",
                    "title": "Bad Request",
                    "status": 400,
                    "code": "invalid_input",
                    "detail": "hidden-account-detail",
                    "extensions": {"path": "/hidden-account-path"},
                    "retryable": false,
                    "trace_id": efferian_protocol::TraceId::new(),
                }))?;
                Reply::problem("400 Bad Request", &problem)
            }
            _ => Err(format!("unexpected request: {}", r.url.path()).into()),
        },
    )?;
    assert!(!acc_err_out.status.success());
    let acc_err = String::from_utf8_lossy(&acc_err_out.stderr);
    assert!(
        acc_err.contains("shared account shared-acct-slug:"),
        "{acc_err}"
    );
    assert!(!acc_err.contains("hidden-account-detail"), "{acc_err}");
    assert!(!acc_err.contains("hidden-account-path"), "{acc_err}");
    Ok(())
}
