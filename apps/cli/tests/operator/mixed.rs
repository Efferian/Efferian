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
