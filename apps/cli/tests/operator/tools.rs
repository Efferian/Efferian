#[path = "mixed.rs"]
mod mixed;
#[path = "profiles.rs"]
mod profiles;

use std::{os::unix::fs::PermissionsExt, process::Stdio};

use efferian_protocol::{
    AccountId, ExecutionId, HistoryId, MAX_API_BODY_BYTES, RequestId, ToolId, canonical_json_sha256,
};

use super::*;

const CODE: &str = "print('private-program-marker')\r\n";
const INPUT: &str = "private-example-marker";

struct Files {
    hub: Harness,
    node: NodeId,
}

impl Files {
    fn new(slugs: &[&str]) -> TestResult<Self> {
        let f = Self {
            hub: Harness::new()?,
            node: NodeId::new(),
        };
        for name in ["inputs", "review", "staged"] {
            fs::create_dir(f.hub.directory.join(name))?;
        }
        let operations: Vec<_> = slugs.iter().map(|slug| format!("{slug}.yaml")).collect();
        f.write("inputs/deploy.yaml", &json!({
            "operations": operations, "node_ids": [f.node],
            "bindings": {"work":"/srv/worker", "python":"/bin/python3", "reader":"report-reader"},
        }))?;
        for slug in slugs {
            f.write(
                &format!("inputs/{slug}.yaml"),
                &json!({
                    "name":slug, "description":"Summary", "input":"schema.json",
                    "example":format!("{slug}.json"), "runtime_ms":1000, "max_output_bytes":4096,
                    "script":{"interpreter":"python","file":"script.py","cwd":"work","io":"json"}
                }),
            )?;
            f.write(
                &format!("inputs/{slug}.json"),
                &json!({"object":{"value":INPUT}}),
            )?;
        }
        fs::write(f.path("inputs/script.py"), CODE)?;
        f.write("inputs/schema.json", &json!({"type":"object"}))?;
        Ok(f)
    }

    fn path(&self, name: &str) -> String {
        self.hub.directory.join(name).display().to_string()
    }

    fn write(&self, name: &str, value: &Value) -> TestResult {
        fs::write(self.path(name), serde_json::to_vec(value)?)?;
        Ok(())
    }

    fn read(&self, name: &str) -> TestResult<Value> {
        Ok(serde_json::from_slice(&fs::read(self.path(name))?)?)
    }

    fn run(
        &self,
        args: &[&str],
        mut handler: impl FnMut(&Request) -> TestResult<Reply> + Send + 'static,
    ) -> TestResult<(Output, Vec<Request>)> {
        let hub = self.hub.hub_id;
        let history = self.hub.history_id;
        let admin = identity(PrincipalKind::Admin, self.hub.principal_id, "admin");
        self.hub.respond(args, &[], Stdio::piped(), move |request| {
            match request.url.path() {
                "/v1/info" => Reply::info(hub, history),
                "/v1/me" => Reply::json("200 OK", &admin),
                _ => handler(request),
            }
        })
    }

    fn plan(&self) -> TestResult<Value> {
        let node = self.node;
        let (output, requests) = self.run(
            &[
                "plan",
                "-f",
                &self.path("inputs/deploy.yaml"),
                "--out",
                &self.path("review/plan.json"),
                "-o",
                "json",
            ],
            move |request| plan_reply(request, &[node], None),
        )?;
        require_success(&output)?;
        assert_eq!(requests[0].url.path(), "/v1/info");
        assert!(
            requests
                .iter()
                .skip(1)
                .all(|r| r.url.path().ends_with("/plan"))
        );
        self.verify_report(&output, "review/plan.json")
    }

    fn stage(
        &self,
        handler: impl FnMut(&Request) -> TestResult<Reply> + Send + 'static,
    ) -> TestResult<(Output, Vec<Request>)> {
        self.run(
            &[
                "stage",
                "-f",
                &self.path("inputs/deploy.yaml"),
                "--plan",
                &self.path("review/plan.json"),
                "--out",
                &self.path("staged/ready.json"),
                "-o",
                "json",
            ],
            handler,
        )
    }

    fn prepare(&self) -> TestResult<Value> {
        self.plan()?;
        let node = self.node;
        let (output, _) = self.stage(move |request| {
            if request.method == "PUT" {
                put_reply(request, ToolId::new(), "created")
            } else {
                plan_reply(request, &[node], None)
            }
        })?;
        require_success(&output)?;
        self.verify_report(&output, "staged/ready.json")
    }

    fn verify_report(&self, output: &Output, name: &str) -> TestResult<Value> {
        let document = self.read(name)?;
        assert_eq!(output_json(output)?, document);
        assert_eq!(mode(Path::new(&self.path(name)))?, 0o600);
        assert_eq!(document["deployment"], "../inputs/deploy.yaml");
        assert_eq!(document["contract_version"], 2);
        assert_eq!(document["hub_id"], json!(self.hub.hub_id));
        assert_eq!(document["history_id"], json!(self.hub.history_id));
        if document["kind"] == "prepared" {
            let mut unsigned = document.clone();
            unsigned
                .as_object_mut()
                .ok_or("prepared object")?
                .remove("prepared_digest");
            assert_eq!(
                document["prepared_digest"],
                canonical_json_sha256(&unsigned)?
            );
        } else {
            assert!(document.get("prepared_digest").is_none());
        }
        assert!(!document.to_string().contains("private-"));
        assert!(!stderr(output).contains("private-"));
        Ok(document)
    }

    fn test(
        &self,
        node: NodeId,
        handler: impl FnMut(&Request) -> TestResult<Reply> + Send + 'static,
    ) -> TestResult<(Output, Vec<Request>)> {
        self.run(
            &[
                "test",
                "-f",
                &self.path("staged/ready.json"),
                "--tool",
                "summary",
                "--node",
                &node.to_string(),
                "-o",
                "json",
            ],
            handler,
        )
    }
}

fn slug(request: &Request) -> TestResult<&str> {
    request
        .url
        .path()
        .strip_prefix("/v1/tools/")
        .map(|s| s.trim_end_matches("/plan").trim_end_matches("/test"))
        .ok_or_else(|| "expected a tool operation".into())
}

fn plan_value(request: &Request, nodes: &[NodeId], existing: Option<ToolId>) -> TestResult<Value> {
    let candidate = &request.json()?["candidate"];
    assert_eq!(candidate["kind"], "managed");
    let mut definition = candidate["definition"].clone();
    definition["spec"]["target_selector"] = json!({"kind":"fixed","node_ids":nodes});
    let expected = match existing {
        None => json!({"kind":"absent"}),
        Some(id) => json!({"kind":"existing","tool_id":id,"last_version":1}),
    };
    let mut pins = json!({"kind":"managed","node_ids":nodes});
    if let Some(account) = candidate.get("account") {
        pins["account"] = account.clone();
    }
    let budget = match definition["spec"]["kind"].as_str() {
        Some("http") => json!({"stdout_bytes":4096,"stderr_bytes":0}),
        Some("ssh") => json!({"stdout_bytes":2048,"stderr_bytes":2048}),
        _ => json!({"stdout_bytes":3072,"stderr_bytes":1024}),
    };
    Ok(json!({
        "slug":slug(request)?, "expected":expected, "pins":pins,
        "change": if existing.is_some() {"unchanged"} else {"created"},
        "proposed_version":1, "definition_digest":canonical_json_sha256(&definition)?,
        "runtime_ms":1000, "summary":{"kind":"managed", "max_output_bytes":4096, "output_budget":budget},
    }))
}

fn plan_reply(request: &Request, nodes: &[NodeId], existing: Option<ToolId>) -> TestResult<Reply> {
    Reply::json("200 OK", &plan_value(request, nodes, existing)?)
}

fn put_reply(request: &Request, tool_id: ToolId, outcome: &str) -> TestResult<Reply> {
    let body = request.json()?;
    let mut definition = body["candidate"]["definition"].clone();
    definition["spec"]["target_selector"] =
        json!({"kind":"fixed","node_ids":body["pins"]["node_ids"]});
    Reply::json(
        if outcome == "created" {
            "201 Created"
        } else {
            "200 OK"
        },
        &json!({
            "outcome":outcome,"slug":slug(request)?,"tool_id":tool_id,"tool_version":1,
            "definition_digest":canonical_json_sha256(&definition)?, "pins":body["pins"],
        }),
    )
}

#[test]
fn plan_requires_a_string_action_kind_before_staging() -> TestResult {
    let f = Files::new(&["summary"])?;
    let mut plan = f.plan()?;
    let kind = &mut plan["entries"][0]["summary"]["action"]["kind"];
    assert_eq!(*kind, "script");
    *kind = json!(1);
    f.write("review/plan.json", &plan)?;
    let (output, requests) = f.stage(|_| Err("unexpected request".into()))?;
    assert!(!output.status.success());
    assert!(requests.is_empty());
    assert!(!Path::new(&f.path("staged/ready.json")).exists());
    Ok(())
}

#[test]
fn prepared_requires_a_string_action_kind_before_testing() -> TestResult {
    let f = Files::new(&["summary"])?;
    let mut prepared = f.prepare()?;
    // Keep the original digest. A numeric variant index would otherwise
    // serialize back to the same string when the digest is checked.
    prepared["entries"][0]["summary"]["action"]["kind"] = json!(1);
    f.write("staged/ready.json", &prepared)?;
    let (output, requests) = f.test(f.node, |_| Err("unexpected request".into()))?;
    assert!(!output.status.success());
    assert!(requests.is_empty());
    Ok(())
}

#[test]
fn plan_and_prepared_preserve_the_exact_review_fingerprint() -> TestResult {
    let f = Files::new(&["summary"])?;
    let prepared = f.prepare()?;
    let plan = f.read("review/plan.json")?;
    let digest = &plan["entries"][0]["review_digest"];
    assert!(efferian_protocol::is_sha256_hex(
        digest.as_str().ok_or("missing digest")?
    ));
    assert_eq!(digest, &prepared["entries"][0]["review_digest"]);

    fs::remove_file(f.path("staged/ready.json"))?;
    let node = f.node;
    for missing in [false, true] {
        let mut bad_plan = plan.clone();
        let mut bad_prepared = prepared.clone();
        for doc in [&mut bad_plan, &mut bad_prepared] {
            let entry = &mut doc["entries"][0];
            if missing {
                entry
                    .as_object_mut()
                    .ok_or("entry")?
                    .remove("review_digest");
            } else {
                entry["review_digest"] = json!("0".repeat(64));
            }
        }
        f.write("review/plan.json", &bad_plan)?;
        let (output, requests) = f.stage(move |req| plan_reply(req, &[node], None))?;
        assert!(!output.status.success());
        assert!(requests.iter().all(|r| r.method != "PUT"));
        assert_eq!(requests.is_empty(), missing);

        // A new whole-file digest cannot substitute different managed metadata.
        bad_prepared
            .as_object_mut()
            .ok_or("prepared")?
            .remove("prepared_digest");
        bad_prepared["prepared_digest"] = json!(canonical_json_sha256(&bad_prepared)?);
        f.write("staged/ready.json", &bad_prepared)?;
        let (output, requests) = f.test(f.node, |_| Err("unexpected request".into()))?;
        assert!(!output.status.success());
        assert!(requests.is_empty());
        fs::remove_file(f.path("staged/ready.json"))?;
    }
    Ok(())
}

#[test]
fn retry_after_a_lost_stage_response_keeps_the_reviewed_base_and_input_snapshot() -> TestResult {
    let f = Files::new(&["summary", "second"])?;
    let plan = f.plan()?;
    assert_eq!(plan["kind"], "plan");
    assert_eq!(plan["entries"][0]["proposed_version"], 1);
    assert_eq!(plan["entries"][0]["summary"]["stdout_bytes"], 3072);
    assert_eq!(
        plan["entries"][0]["summary"]["action"]["code_sha256"],
        efferian_protocol::sha256_hex(CODE.as_bytes())
    );
    let node = f.node;
    let first = ToolId::new();
    let second = ToolId::new();
    let code = f.path("inputs/script.py");
    let (output, requests) =
        f.stage(
            move |request| match (request.method.as_str(), slug(request)?) {
                ("POST", "summary") => {
                    let code = code.clone();
                    Ok(plan_reply(request, &[node], None)?
                        .before_write(move || fs::write(code, "changed during planning")))
                }
                ("POST", "second") => plan_reply(request, &[node], None),
                ("PUT", "summary") => put_reply(request, first, "created"),
                ("PUT", "second") => Ok(put_reply(request, second, "created")?.interrupted()),
                _ => Err("unexpected route".into()),
            },
        )?;
    assert!(!output.status.success());
    assert!(stderr(&output).contains(&first.to_string()));
    assert!(stderr(&output).contains("position 2 (second)"));
    assert!(!stderr(&output).contains("private-"));
    assert_eq!(fs::read_dir(f.path("staged"))?.count(), 0);
    assert_eq!(
        requests
            .iter()
            .map(|r| r.method.as_str())
            .collect::<Vec<_>>(),
        ["GET", "POST", "POST", "PUT", "PUT"]
    );
    for r in &requests[1..] {
        assert_eq!(r.json()?["candidate"]["definition"]["spec"]["code"], CODE);
    }

    let (output, requests) = f.stage(|_| Err("unexpected route".into()))?;
    assert!(!output.status.success());
    assert!(requests.is_empty());
    assert!(stderr(&output).contains("deployment changed"));
    fs::write(f.path("inputs/script.py"), CODE)?;
    let (output, requests) = f.stage(move |request| {
        let id = if slug(request)? == "summary" {
            first
        } else {
            second
        };
        if request.method == "PUT" {
            put_reply(request, id, "unchanged")
        } else {
            plan_reply(request, &[node], Some(id))
        }
    })?;
    require_success(&output)?;
    let prepared = f.verify_report(&output, "staged/ready.json")?;
    assert_eq!(prepared["kind"], "prepared");
    assert_eq!(prepared["entries"][0]["tool_id"], json!(first));
    assert_eq!(prepared["entries"][1]["tool_id"], json!(second));
    assert_eq!(prepared["entries"][1]["tool_version"], 1);
    assert!(prepared["entries"][1].get("expected").is_none());
    assert_eq!(requests.len(), 5);
    for r in &requests[3..] {
        assert_eq!(r.json()?["expected"], json!({"kind":"absent"}));
        assert_eq!(
            r.json()?["pins"],
            json!({"kind":"managed","node_ids":[node]})
        );
        assert_eq!(r.json()?["proposed_version"], 1);
    }
    let (output, requests) = f.stage(|_| Err("unexpected route".into()))?;
    assert!(!output.status.success());
    assert!(requests.is_empty());
    assert!(stderr(&output).contains("already exists"));
    assert_eq!(f.read("staged/ready.json")?, prepared);
    Ok(())
}

#[test]
fn test_rejects_mixed_inputs_pins_and_history_before_any_post() -> TestResult {
    let f = Files::new(&["summary", "other"])?;
    let document = f.prepare()?;
    let (output, requests) = f.test(NodeId::new(), |_| Err("unexpected route".into()))?;
    assert!(!output.status.success());
    assert!(requests.is_empty());
    let other = Files::new(&["summary"])?;
    fs::write(other.path("inputs/script.py"), "different program")?;
    let foreign = other.prepare()?;
    for (pointer, replacement) in [
        ("/kind", json!("plan")),
        ("/kind", json!({"prepared":null})),
        ("/contract_version", json!(1)),
        ("/hub_id", json!(HubId::new())),
        ("/history_id", json!(HistoryId::new())),
        ("/entries/0", foreign["entries"][0].clone()),
        ("/entries/0/pins/node_ids", json!([f.node, NodeId::new()])),
        ("/entries/0/tool_version", json!(0)),
        ("/entries/1/tool_version", json!(2)),
        ("/entries/1/tool_id", json!(ToolId::new())),
        ("/entries/0/definition_digest", json!("a".repeat(64))),
        ("/entries/1/slug", json!("summary")),
        ("/entries/1/example_digest", json!("b".repeat(64))),
        ("/entries/0/summary/action/cwd", json!("/srv/other")),
        ("/entries", json!([document["entries"][0]])),
        (
            "/entries",
            json!([document["entries"][1], document["entries"][0]]),
        ),
    ] {
        let mut bad = document.clone();
        *bad.pointer_mut(pointer).ok_or("missing field")? = replacement;
        f.write("staged/ready.json", &bad)?;
        let (output, requests) = f.test(f.node, |_| Err("unexpected route".into()))?;
        assert!(!output.status.success(), "{pointer}");
        assert!(requests.is_empty(), "{pointer}");
        assert!(!stderr(&output).contains(INPUT));
    }
    let mut missing = document.clone();
    missing
        .as_object_mut()
        .ok_or("prepared object")?
        .remove("prepared_digest");
    f.write("staged/ready.json", &missing)?;
    let (output, requests) = f.test(f.node, |_| Err("unexpected route".into()))?;
    assert!(!output.status.success());
    assert!(requests.is_empty());
    for (field, value) in [("account", Value::Null), ("other", json!(1))] {
        let mut bad = document.clone();
        bad["entries"][0][field] = value;
        f.write("staged/ready.json", &bad)?;
        let (output, requests) = f.test(f.node, |_| Err("unexpected route".into()))?;
        assert!(!output.status.success());
        assert!(requests.is_empty());
    }
    f.write("staged/ready.json", &document)?;
    let changed_nodes = serde_json::to_string(&json!({
        "operations": ["summary.yaml", "other.yaml"],
        "node_ids": [NodeId::new()],
        "bindings": {"work":"/srv/worker", "python":"/bin/python3", "reader":"report-reader"},
    }))?;
    let removed_operation = serde_json::to_string(&json!({
        "operations": ["other.yaml"],
        "node_ids": [f.node],
        "bindings": {"work":"/srv/worker", "python":"/bin/python3", "reader":"report-reader"},
    }))?;
    for (path, replacement) in [
        ("inputs/script.py", "updated code".to_owned()),
        ("inputs/summary.json", "{}".to_owned()),
        ("inputs/other.json", "{}".to_owned()),
        ("inputs/deploy.yaml", changed_nodes),
        ("inputs/deploy.yaml", removed_operation),
    ] {
        let original = fs::read(f.path(path))?;
        fs::write(f.path(path), replacement)?;
        let (output, requests) = f.test(f.node, |_| Err("unexpected route".into()))?;
        assert!(!output.status.success(), "{path}");
        assert!(
            stderr(&output).contains("deployment changed. Run plan and stage again"),
            "{path}: {}",
            stderr(&output)
        );
        assert!(requests.is_empty());
        fs::write(f.path(path), original)?;
    }
    Ok(())
}

#[test]
fn shared_account_commands_require_explicit_scope_and_never_echo_supplied_material() -> TestResult {
    let f = Files::new(&["summary"])?;
    let account_id = AccountId::new();
    let secret = json!({"kind":"secret_kv","entries":{"token":"confidential-account-value"}});
    f.write("key.json", &secret)?;
    fs::set_permissions(f.path("key.json"), fs::Permissions::from_mode(0o600))?;
    let source = format!("file:{}", f.path("key.json"));
    let base = [
        "account",
        "put",
        "reader",
        "--secret-from",
        &source,
        "-o",
        "json",
    ];
    let id = account_id.to_string();
    for invalid in [
        vec![],
        vec!["--shared", "--account-id", id.as_str()],
        vec!["--shared", "--secret-version", "1"],
    ] {
        let (output, requests) = f.hub.run(&[base.as_slice(), &invalid].concat(), vec![])?;
        assert!(!output.status.success());
        assert!(requests.is_empty());
    }
    for (flags, kind, expected) in [
        (vec!["--shared"], "created", json!({"kind":"absent"})),
        (
            vec![
                "--shared",
                "--account-id",
                id.as_str(),
                "--secret-version",
                "1",
            ],
            "unchanged",
            json!({"kind":"existing","account_id":account_id,"secret_version":1}),
        ),
    ] {
        let account = json!({
            "slug":"reader", "account_id":account_id, "kind":"secret_kv", "secret_version":1,
            "target":{"kind":"managed"},"available":true,
        });
        let (output, requests) = f.hub.run(
            &[base.as_slice(), &flags].concat(),
            vec![
                f.hub.info()?,
                Reply::json(
                    if kind == "created" {
                        "201 Created"
                    } else {
                        "200 OK"
                    },
                    &json!({"outcome":kind,"account":account}),
                )?,
            ],
        )?;
        require_success(&output)?;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[1].query()["visibility"], "shared");
        assert_eq!(
            requests[1].json()?,
            json!({"expected":expected,"target":{"kind":"managed"},"secret":secret})
        );
        assert_eq!(output_json(&output)?["account"], account);
        assert!(!stderr(&output).contains("confidential-account-value"));
    }
    for bytes in [
        r#"{"kind":"secret_kv","entries":{"a":"confidential-account-value","a":"same"}}"#
            .to_owned(),
        r#"{"kind":"secret_kv","entries":{"a":"confidential-account-value"},"extra":2}"#.to_owned(),
        format!("{secret}{}", " ".repeat(MAX_API_BODY_BYTES)),
    ] {
        fs::write(f.path("key.json"), bytes)?;
        let (output, requests) = f
            .hub
            .run(&[base.as_slice(), &["--shared"]].concat(), vec![])?;
        assert!(!output.status.success());
        assert!(requests.is_empty());
        assert!(!stderr(&output).contains("confidential-account-value"));
        assert!(output.stdout.is_empty());
    }

    // Secret files with group/world permissions or extra hard links must be rejected locally.
    f.write("key.json", &secret)?;
    fs::set_permissions(f.path("key.json"), fs::Permissions::from_mode(0o644))?;
    let (output, requests) = f
        .hub
        .run(&[base.as_slice(), &["--shared"]].concat(), vec![])?;
    assert!(!output.status.success());
    assert!(requests.is_empty());
    fs::set_permissions(f.path("key.json"), fs::Permissions::from_mode(0o600))?;
    let hardlink = f.path("key.hardlink.json");
    fs::hard_link(f.path("key.json"), &hardlink)?;
    let (output, requests) = f
        .hub
        .run(&[base.as_slice(), &["--shared"]].concat(), vec![])?;
    assert!(!output.status.success());
    assert!(requests.is_empty());
    fs::remove_file(&hardlink)?;

    // `account put` must never echo arbitrary server-supplied `detail`/`path` on 400.
    let mut bad_problem =
        ProblemDetails::new(400, "invalid_input", "Bad Request", false, TraceId::new())
            .with_detail("reflected confidential-account-value");
    bad_problem
        .extensions
        .insert("path".into(), json!("/secret/confidential-account-value"));
    let (output, requests) = f.hub.run(
        &[base.as_slice(), &["--shared"]].concat(),
        vec![
            f.hub.info()?,
            Reply::problem("400 Bad Request", &bad_problem)?,
        ],
    )?;
    assert!(!output.status.success());
    assert_eq!(requests.len(), 2);
    let err = stderr(&output);
    assert!(err.contains("invalid_input"), "{err}");
    assert!(!err.contains("confidential-account-value"), "{err}");
    Ok(())
}

#[test]
fn a_new_account_revision_cannot_rebind_a_prepared_test() -> TestResult {
    let f = Files::new(&["summary", "other"])?;
    for path in ["inputs/summary.yaml", "inputs/other.yaml"] {
        let mut op = f.read(path)?;
        op["account"] = json!("reader");
        op["env"] = json!({"REPORT_TOKEN":{"kind":"secret","key":"token"}});
        f.write(path, &op)?;
    }
    let id = AccountId::new();
    let node = f.node;
    let metadata = |account_id: AccountId, version: u64| {
        Reply::json(
            "200 OK",
            &json!({
                "slug":"report-reader", "account_id":account_id, "kind":"secret_kv",
                "secret_version":version, "target":{"kind":"managed"},"available":true,
            }),
        )
    };
    let handler = move |request: &Request| match request.url.path() {
        "/v1/accounts/report-reader" => metadata(id, 1),
        "/v1/tools/summary/plan" | "/v1/tools/other/plan" => plan_reply(request, &[node], None),
        "/v1/tools/summary" | "/v1/tools/other" => put_reply(request, ToolId::new(), "created"),
        _ => Err("unexpected route".into()),
    };
    let (output, requests) = f.run(
        &[
            "plan",
            "-f",
            &f.path("inputs/deploy.yaml"),
            "--out",
            &f.path("review/plan.json"),
            "-o",
            "json",
        ],
        handler,
    )?;
    require_success(&output)?;
    assert_eq!(requests.len(), 4);
    for request in &requests[2..] {
        let candidate = &request.json()?["candidate"];
        assert_eq!(candidate["account"]["account_id"], json!(id));
        assert_eq!(candidate["definition"]["spec"]["account_id"], json!(id));
    }
    let (output, _) = f.stage(handler)?;
    require_success(&output)?;
    let doc = f.verify_report(&output, "staged/ready.json")?;
    assert_eq!(doc["entries"][0]["pins"]["account"]["secret_version"], 1);
    for (account_id, version) in [(id, 2), (AccountId::new(), 1)] {
        let (output, requests) = f.test(node, move |_| metadata(account_id, version))?;
        assert!(!output.status.success());
        assert!(stderr(&output).contains("prepared account changed"));
        assert_eq!(requests.len(), 2);
        assert!(requests.iter().all(|r| r.method == "GET"));
    }
    // `efferian test` verifies `/v1/info` identity before resolving the shared
    // account so Hub identity mismatches are never misattributed to the account.
    let wrong_hub = efferian_protocol::HubId::new();
    let history = f.hub.history_id;
    let (output, requests) = f.hub.respond(
        &[
            "test",
            "-f",
            &f.path("staged/ready.json"),
            "--tool",
            "summary",
            "--node",
            &node.to_string(),
        ],
        &[],
        Stdio::piped(),
        move |request| match request.url.path() {
            "/v1/info" => Reply::info(wrong_hub, history),
            other => Err(format!("unexpected route after bad info: {other}").into()),
        },
    )?;
    assert!(!output.status.success());
    assert_eq!(requests.len(), 1);
    let err_text = stderr(&output);
    assert!(
        err_text.contains("the Hub ID does not match the pinned identity"),
        "{err_text}"
    );
    assert!(!err_text.contains("shared account"), "{err_text}");
    // Tampering with a non-selected entry's pins.account.kind or mixing
    // secret_version across entries sharing the same account slug fails offline.
    let mut bad_kind = doc.clone();
    bad_kind["entries"][1]["pins"]["account"]["kind"] = json!("http_auth");
    f.write("staged/ready.json", &bad_kind)?;
    let (output, requests) = f.test(node, |_| Err("unexpected route".into()))?;
    assert!(!output.status.success());
    assert!(requests.is_empty());

    let mut mixed_version = doc;
    mixed_version["entries"][1]["pins"]["account"]["secret_version"] = json!(2);
    f.write("staged/ready.json", &mixed_version)?;
    let (output, requests) = f.test(node, |_| Err("unexpected route".into()))?;
    assert!(!output.status.success());
    assert!(requests.is_empty());
    Ok(())
}

#[test]
fn expanded_tag_size_and_late_validation_errors_block_the_entire_batch() -> TestResult {
    let f = Files::new(&["first", "summary"])?;
    let mut deployment = f.read("inputs/deploy.yaml")?;
    deployment
        .as_object_mut()
        .ok_or("deployment")?
        .remove("node_ids");
    f.write("inputs/deploy.yaml", &deployment)?;
    for name in ["first", "summary"] {
        let path = format!("inputs/{name}.yaml");
        let mut op = f.read(&path)?;
        op["selector"] = json!({"kind":"tag","tag":"workers"});
        f.write(&path, &op)?;
    }
    f.write(
        "inputs/summary.json",
        &json!({"input":"x".repeat(MAX_API_BODY_BYTES - 1200)}),
    )?;
    let mut nodes: Vec<_> = (0..64).map(|_| NodeId::new()).collect();
    nodes.sort();
    let expanded = nodes.clone();
    let (output, requests) = f.run(
        &[
            "plan",
            "-f",
            &f.path("inputs/deploy.yaml"),
            "--out",
            &f.path("review/plan.json"),
            "-o",
            "json",
        ],
        move |request| plan_reply(request, &expanded, None),
    )?;
    require_success(&output)?;
    let last = requests.last().ok_or("plan")?.json()?;
    assert!(serde_json::to_vec(&last)?.len() <= MAX_API_BODY_BYTES);
    let put = json!({"candidate":last["candidate"],"expected":{"kind":"absent"},"pins":{"kind":"managed","node_ids":nodes},"proposed_version":1});
    assert!(serde_json::to_vec(&put)?.len() > MAX_API_BODY_BYTES);
    let (output, requests) = f.stage(move |request| plan_reply(request, &nodes, None))?;
    assert!(!output.status.success());
    assert!(stderr(&output).contains("summary: stage request exceeds"));
    assert_eq!(requests.len(), 3);
    assert!(!requests.iter().any(|request| request.method == "PUT"));
    assert_eq!(fs::read_dir(f.path("staged"))?.count(), 0);
    Ok(())
}

fn execution(
    request: &Request,
    id: ExecutionId,
    state: &str,
    access: &str,
    payload: Option<Value>,
) -> TestResult<Reply> {
    let mut body = request.json()?;
    let fields = body.as_object_mut().ok_or("test request")?;
    fields.remove("arguments");
    fields.remove("wait_ms");
    fields.insert("origin_history_id".to_owned(), fields["history_id"].clone());
    let active = state == "accepted";
    fields.extend(serde_json::from_value::<serde_json::Map<String, Value>>(
        json!({
            "execution_id":id, "invoke_kind":"tool_test", "public_name":"summary",
            "runtime_ms":1000, "max_output_bytes":4096,
            "output_budget":{"stdout_bytes":3072,"stderr_bytes":1024},
            "revision":1,"state":state,"access":access,"preview_truncated":false,
            "summary":{"truncated":false,"stdout_truncated":false,"stderr_truncated":false},
        }),
    )?);
    if !active {
        body["summary"]["exit_code"] = json!(0);
        body["summary"]["effect_may_have_occurred"] = json!(true);
        body["effect_may_have_occurred"] = json!(true);
    }
    if state == "failed" {
        body["error_code"] = json!("invalid_output");
        body["summary"]["error_code"] = json!("invalid_output");
    }
    if access == "lost" {
        body["summary"]["loss_reason"] = json!("ram_cap");
        body["summary"]["truncated"] = json!(true);
    }
    if let Some(payload) = payload {
        body["payload"] = payload;
    }
    Reply::json(if active { "202 Accepted" } else { "200 OK" }, &body)
}

#[test]
fn explicit_test_sends_one_exact_example_and_distinguishes_null_from_absence() -> TestResult {
    let f = Files::new(&["summary"])?;
    let document = f.prepare()?;
    let entry = &document["entries"][0];
    let mut ids = std::collections::BTreeSet::new();
    for (state, access, value, succeeds) in [
        ("succeeded", "available", Some(Value::Null), true),
        ("succeeded", "available", Some(json!(false)), true),
        ("succeeded", "available", None, false),
        ("succeeded", "none", None, false),
        ("succeeded", "lost", None, false),
        ("failed", "available", None, false),
        ("accepted", "none", None, false),
    ] {
        let id = ExecutionId::new();
        let mut payload = json!({"kind":"json_value_and_stderr","stderr":""});
        if let Some(value) = value {
            payload["value"] = value;
        }
        let (output, requests) = f.test(f.node, move |request| {
            execution(
                request,
                id,
                state,
                access,
                (access == "available").then(|| payload.clone()),
            )
        })?;
        assert_eq!(output.status.success(), succeeds, "{}", stderr(&output));
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[0].url.path(), "/v1/info");
        assert_eq!(requests[1].url.path(), "/v1/me");
        assert_eq!(requests[2].url.path(), "/v1/tools/summary/test");
        assert_eq!(requests[2].method, "POST");
        let body = requests[2].json()?;
        assert!(ids.insert(serde_json::from_value::<RequestId>(
            body["request_id"].clone()
        )?));
        assert_eq!(body["caller_principal_id"], json!(f.hub.principal_id));
        assert_eq!(body["arguments"], json!({"object":{"value":INPUT}}));
        assert_eq!(body["node_id"], json!(f.node));
        assert_eq!(body["wait_ms"], 15000);
        for key in ["tool_id", "tool_version", "definition_digest"] {
            assert_eq!(body[key], entry[key]);
        }
        assert!(body.get("definition").is_none());
        if state == "succeeded" && access == "available" && !succeeds {
            // An available JSON success without a value violates the SDK contract.
            assert!(output.stdout.is_empty());
            assert!(stderr(&output).contains(body["request_id"].as_str().ok_or("request ID")?));
            assert!(stderr(&output).contains("does not match"));
            continue;
        }
        let reply = output_json(&output)?;
        assert_eq!(reply["execution_id"], json!(id));
        assert_eq!(reply["state"], state);
        assert_eq!(reply["access"], access);
        assert!(!reply.to_string().contains(INPUT));
        if succeeds {
            assert!(reply["payload"].get("value").is_some());
        }
        if state == "accepted" {
            assert!(stderr(&output).contains(&format!("execution get {id} --sensitive")));
            assert!(stderr(&output).contains("using the same --config-dir and --context"));
        }
    }

    let (output, requests) = f.test(f.node, |request| {
        Ok(execution(request, ExecutionId::new(), "accepted", "none", None)?.interrupted())
    })?;
    assert!(!output.status.success());
    assert_eq!(requests.len(), 3);
    assert!(
        stderr(&output).contains(
            requests[2].json()?["request_id"]
                .as_str()
                .ok_or("request ID")?
        )
    );
    assert!(!stderr(&output).contains(INPUT));
    Ok(())
}

#[test]
fn example_test_size_is_checked_before_the_first_write_even_if_every_put_fits() -> TestResult {
    for over in [0, 1] {
        let f = Files::new(&["first", "summary"])?;
        f.write(
            "inputs/deploy.yaml",
            &json!({
                "operations":["first.yaml","summary.yaml"],
                "bindings":{"work":"/srv/worker","python":"/bin/python3","program":"x"}
            }),
        )?;
        for name in ["first", "summary"] {
            let path = format!("inputs/{name}.yaml");
            let mut op = f.read(&path)?;
            op.as_object_mut().ok_or("operation")?.remove("script");
            op["command"] = json!({"program":"program","cwd":"work","io":"json"});
            op["selector"] = json!({"kind":"tag","tag":"workers"});
            f.write(&path, &op)?;
        }
        let size_probe = json!({
            "hub_id":f.hub.hub_id,"history_id":f.hub.history_id,"caller_principal_id":f.hub.principal_id,
            "request_id":RequestId::new(),"tool_id":ToolId::new(),"tool_version":1,
            "definition_digest":"0".repeat(64),"node_id":f.node,"arguments":{"x":""},"wait_ms":15000
        });
        let length = MAX_API_BODY_BYTES - serde_json::to_vec(&size_probe)?.len() + over;
        f.write("inputs/summary.json", &json!({"x":"x".repeat(length)}))?;
        f.plan()?;
        let node = f.node;
        let (output, requests) = f.stage(move |request| {
            if request.method == "PUT" {
                put_reply(request, ToolId::new(), "created")
            } else {
                plan_reply(request, &[node], None)
            }
        })?;
        let last = requests[2].json()?;
        let put = json!({"candidate":last["candidate"],"expected":{"kind":"absent"},"pins":{"kind":"managed","node_ids":[node]},"proposed_version":1});
        assert!(serde_json::to_vec(&put)?.len() <= MAX_API_BODY_BYTES);
        if over == 0 {
            require_success(&output)?;
            assert_eq!(requests.iter().filter(|r| r.method == "PUT").count(), 2);
        } else {
            assert!(!output.status.success());
            assert!(
                stderr(&output).contains("summary: test request exceeds"),
                "{}",
                stderr(&output)
            );
            assert_eq!(requests.len(), 3);
            assert!(!requests.iter().any(|request| request.method == "PUT"));
            assert_eq!(fs::read_dir(f.path("staged"))?.count(), 0);
        }
    }
    Ok(())
}

#[test]
fn an_existing_tool_cannot_be_substituted_during_stage_or_while_replanning() -> TestResult {
    let f = Files::new(&["summary"])?;
    let node = f.node;
    let original = ToolId::new();
    let (output, _) = f.run(
        &[
            "plan",
            "-f",
            &f.path("inputs/deploy.yaml"),
            "--out",
            &f.path("review/plan.json"),
            "-o",
            "json",
        ],
        move |request| plan_reply(request, &[node], Some(original)),
    )?;
    require_success(&output)?;
    for (substitute_in_plan, corrupt_digest) in [(true, false), (false, true), (false, false)] {
        let (output, requests) = f.stage(move |request| {
            if request.method == "PUT" {
                put_reply(request, ToolId::new(), "unchanged")
            } else {
                let id = if substitute_in_plan {
                    ToolId::new()
                } else {
                    original
                };
                let mut plan = plan_value(request, &[node], Some(id))?;
                if corrupt_digest {
                    plan["definition_digest"] = json!("f".repeat(64));
                }
                Reply::json("200 OK", &plan)
            }
        })?;
        assert!(!output.status.success());
        let reached_put = requests.iter().any(|r| r.method == "PUT");
        assert_eq!(reached_put, !(substitute_in_plan || corrupt_digest));
        assert_eq!(fs::read_dir(f.path("staged"))?.count(), 0);
    }
    Ok(())
}

#[test]
fn publication_does_not_replace_an_output_created_during_the_last_put() -> TestResult {
    let f = Files::new(&["summary"])?;
    f.plan()?;
    let node = f.node;
    let id = ToolId::new();
    let destination = f.path("staged/ready.json");
    let (output, _) = f.stage(move |request| {
        if request.method == "PUT" {
            let path = destination.clone();
            Ok(put_reply(request, id, "created")?
                .before_write(move || fs::write(path, "other file")))
        } else {
            plan_reply(request, &[node], None)
        }
    })?;
    assert!(!output.status.success());
    assert!(stderr(&output).contains(&id.to_string()));
    assert_eq!(
        fs::read_to_string(f.path("staged/ready.json"))?,
        "other file"
    );
    assert_eq!(fs::read_dir(f.path("staged"))?.count(), 1);

    // Trailing slash on --out and unreadable (0o300) parent directory must fail
    // during reservation before contacting or mutating the Hub.
    let bad_out = format!("{}/", f.path("staged/trailing.json"));
    let (output, requests) = f.run(
        &[
            "stage",
            "-f",
            &f.path("inputs/deploy.yaml"),
            "--plan",
            &f.path("review/plan.json"),
            "--out",
            &bad_out,
        ],
        |_| Err("unexpected request".into()),
    )?;
    assert!(!output.status.success());
    assert!(requests.is_empty());

    let dropbox = f.hub.directory.join("dropbox");
    fs::create_dir(&dropbox)?;
    fs::set_permissions(&dropbox, fs::Permissions::from_mode(0o300))?;
    let dropbox_out = dropbox.join("ready.json").display().to_string();
    let stage_res = f.run(
        &[
            "stage",
            "-f",
            &f.path("inputs/deploy.yaml"),
            "--plan",
            &f.path("review/plan.json"),
            "--out",
            &dropbox_out,
        ],
        |_| Err("unexpected request".into()),
    );
    let _ = fs::set_permissions(&dropbox, fs::Permissions::from_mode(0o700));
    let (output, requests) = stage_res?;
    assert!(!output.status.success());
    assert!(requests.is_empty());
    assert_eq!(fs::read_dir(&dropbox)?.count(), 0);
    Ok(())
}

#[test]
fn execution_get_reports_failed_tests_without_treating_the_read_as_a_failure() -> TestResult {
    let h = Harness::new()?;
    let id = ExecutionId::new();
    let mut detail = json!({
        "hub_id":h.hub_id,"history_id":h.history_id,"origin_history_id":h.history_id,
        "caller_principal_id":h.principal_id,"request_id":RequestId::new(),"execution_id":id,
        "invoke_kind":"tool_test","tool_id":ToolId::new(),"tool_version":1,
        "definition_digest":"0".repeat(64),"public_name":"summary","node_id":NodeId::new(),
        "runtime_ms":1000,"max_output_bytes":4096,
        "output_budget":{"stdout_bytes":3072,"stderr_bytes":1024},
        "revision":2,"state":"failed","error_code":"invalid_output",
        "effect_may_have_occurred":true,"access":"withheld","preview_truncated":false,
        "summary":{"truncated":false,"stdout_truncated":false,"stderr_truncated":false,
            "exit_code":0,"error_code":"invalid_output","effect_may_have_occurred":true},
    });
    let text_id = id.to_string();
    for sensitive in [false, true] {
        let mut args = vec!["execution", "get", text_id.as_str(), "-o", "json"];
        if sensitive {
            args.push("--sensitive");
            detail["access"] = json!("available");
            detail["payload"] = json!({"kind":"json_value_and_stderr","stderr":"diagnostic"});
        }
        let (output, requests) = h.run(&args, vec![h.info()?, Reply::json("200 OK", &detail)?])?;
        require_success(&output)?;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[1].method, "GET");
        assert_eq!(requests[1].query()["sensitive"], sensitive.to_string());
        assert_eq!(output_json(&output)?, detail);
    }
    Ok(())
}

#[test]
fn plan_and_prepared_artifacts_reject_versions_exceeding_int64_offline() -> TestResult {
    let f = Files::new(&["first", "second"])?;
    f.plan()?;
    let over_i64 = (i64::MAX as u64) + 1;

    // 1. Corrupt proposed_version > i64::MAX in either entry of plan.json ->
    //    `stage` fails offline before any HTTP call.
    for entry_idx in [0usize, 1usize] {
        let mut bad_plan = f.read("review/plan.json")?;
        bad_plan["entries"][entry_idx]["proposed_version"] = json!(over_i64);
        let rel = format!("review/bad-plan-{entry_idx}.json");
        f.write(&rel, &bad_plan)?;
        let (output, requests) = f.run(
            &[
                "stage",
                "-f",
                &f.path("inputs/deploy.yaml"),
                "--plan",
                &f.path(&rel),
                "--out",
                &f.path("staged/ready.json"),
            ],
            |_| Err("unexpected request".into()),
        )?;
        assert!(!output.status.success());
        assert!(
            stderr(&output).contains("invalid plan or prepared file"),
            "{}",
            stderr(&output)
        );
        assert!(requests.is_empty());
    }

    // 2. Stage cleanly, then corrupt tool_version > i64::MAX in selected and
    //    non-selected entries of prepared.json -> `test` fails offline before
    //    any HTTP call.
    let node = f.node;
    let (output, _) = f.stage(move |request| {
        if request.method == "PUT" {
            put_reply(request, ToolId::new(), "created")
        } else {
            plan_reply(request, &[node], None)
        }
    })?;
    require_success(&output)?;

    let node_arg = node.to_string();
    for entry_idx in [0usize, 1usize] {
        let mut bad_prepared = f.read("staged/ready.json")?;
        bad_prepared["entries"][entry_idx]["tool_version"] = json!(over_i64);
        let rel = format!("staged/bad-{entry_idx}.json");
        f.write(&rel, &bad_prepared)?;
        let (output, requests) = f.run(
            &[
                "test",
                "-f",
                &f.path(&rel),
                "--tool",
                "first",
                "--node",
                &node_arg,
            ],
            |_| Err("unexpected request".into()),
        )?;
        assert!(!output.status.success());
        assert!(
            stderr(&output).contains("invalid plan or prepared file"),
            "{}",
            stderr(&output)
        );
        assert!(requests.is_empty());
    }
    Ok(())
}

#[test]
fn stage_conflict_guidance_and_unverified_info_error_suppression() -> TestResult {
    let f = Files::new(&["first"])?;
    f.plan()?;

    // 1. Pre-plan 409 `revision_conflict` during `stage` recommends running
    //    `plan` again and suppresses spoofed detail/path.
    let (output, _) = f.stage(|request| {
        if request.url.path().ends_with("/plan") {
            let mut problem =
                ProblemDetails::new(409, "revision_conflict", "Conflict", false, TraceId::new())
                    .with_detail("SPOOFED_PREPLAN_409_DETAIL");
            problem
                .extensions
                .insert("path".into(), json!("/spoofed_preplan"));
            Reply::problem("409 Conflict", &problem)
        } else {
            Err("unexpected non-plan request".into())
        }
    })?;
    assert!(!output.status.success());
    let err = stderr(&output);
    assert!(
        err.contains("Run plan again and review the changes."),
        "{err}"
    );
    assert!(!err.contains("SPOOFED_PREPLAN_409_DETAIL"), "{err}");
    assert!(!err.contains("/spoofed_preplan"), "{err}");

    // 2. PUT 409 `revision_conflict` during `stage` recommends running `plan`
    //    again and suppresses spoofed detail/path.
    let node = f.node;
    let (output, _) = f.stage(move |request| {
        if request.method == "PUT" {
            let mut problem =
                ProblemDetails::new(409, "revision_conflict", "Conflict", false, TraceId::new())
                    .with_detail("SPOOFED_PUT_409_DETAIL");
            problem
                .extensions
                .insert("path".into(), json!("/spoofed_put"));
            Reply::problem("409 Conflict", &problem)
        } else {
            plan_reply(request, &[node], None)
        }
    })?;
    assert!(!output.status.success());
    let err = stderr(&output);
    assert!(
        err.contains("Run plan again and review the changes."),
        "{err}"
    );
    assert!(!err.contains("SPOOFED_PUT_409_DETAIL"), "{err}");
    assert!(!err.contains("/spoofed_put"), "{err}");

    // 2b. Retryable PUT errors (e.g. 503 storage_pressure) guide operators to
    //     retry with the original plan; non-retryable PUT errors (e.g. 403)
    //     must omit that guidance.
    let (output, _) = f.stage(move |request| {
        if request.method == "PUT" {
            let problem = ProblemDetails::new(
                503,
                "storage_pressure",
                "Service Unavailable",
                true,
                TraceId::new(),
            );
            Reply::problem("503 Service Unavailable", &problem)
        } else {
            plan_reply(request, &[node], None)
        }
    })?;
    assert!(!output.status.success());
    let err = stderr(&output);
    assert!(err.contains("Retry with the original plan."), "{err}");

    let (output, _) = f.stage(move |request| {
        if request.method == "PUT" {
            let problem = ProblemDetails::new(403, "forbidden", "Forbidden", false, TraceId::new());
            Reply::problem("403 Forbidden", &problem)
        } else {
            plan_reply(request, &[node], None)
        }
    })?;
    assert!(!output.status.success());
    let err = stderr(&output);
    assert!(!err.contains("Retry with the original plan."), "{err}");

    // 3. Unverified `/v1/info` returning 400 `invalid_input` during `plan`,
    //    `stage`, `test`, and `account put` must never surface server-controlled
    //    `detail` or `extensions.path`.
    let (staged_out, _) = f.stage(move |request| match request.method.as_str() {
        "POST" => plan_reply(request, &[node], None),
        "PUT" => put_reply(request, ToolId::new(), "created"),
        _ => Err("unexpected stage request".into()),
    })?;
    require_success(&staged_out)?;
    let secret_path = f.path("unverified-account.json");
    fs::write(&secret_path, r#"{"kind":"secret_kv","entries":{"a":"b"}}"#)?;
    fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o600))?;
    let secret_arg = format!("file:{secret_path}");
    let node_arg = node.to_string();
    let unverified_cases: [Vec<String>; 4] = [
        vec![
            "plan".into(),
            "-f".into(),
            f.path("inputs/deploy.yaml"),
            "--out".into(),
            f.path("review/unverified.json"),
        ],
        vec![
            "stage".into(),
            "-f".into(),
            f.path("inputs/deploy.yaml"),
            "--plan".into(),
            f.path("review/plan.json"),
            "--out".into(),
            f.path("staged/unverified.json"),
        ],
        vec![
            "test".into(),
            "-f".into(),
            f.path("staged/ready.json"),
            "--tool".into(),
            "first".into(),
            "--node".into(),
            node_arg,
        ],
        vec![
            "account".into(),
            "put".into(),
            "reader".into(),
            "--shared".into(),
            "--secret-from".into(),
            secret_arg,
        ],
    ];
    for args in &unverified_cases {
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let (output, requests) = f.hub.respond(&arg_refs, &[], Stdio::piped(), |request| {
            assert_eq!(request.url.path(), "/v1/info");
            let mut problem =
                ProblemDetails::new(400, "invalid_input", "Bad Request", false, TraceId::new())
                    .with_detail("SPOOFED_INFO_DETAIL");
            problem
                .extensions
                .insert("path".into(), json!("/spoofed_info"));
            Reply::problem("400 Bad Request", &problem)
        })?;
        assert!(!output.status.success());
        assert_eq!(requests.len(), 1);
        let err = stderr(&output);
        assert!(err.contains("invalid_input"), "{err}");
        assert!(!err.contains("SPOOFED_INFO_DETAIL"), "{err}");
        assert!(!err.contains("/spoofed_info"), "{err}");
    }

    // 4. `efferian test` must keep the unknown-outcome retry warning on
    //    post-admission ProblemDetails (`401`, `403`, `404`, `409 history_changed`,
    //    `500`, `503 overloaded`/`admission_closed`) and omit it only on
    //    definitely pre-admission rejections (`400`, `409 revision_conflict`,
    //    `503 node_offline`).
    let node_str = node.to_string();
    let ready_file = f.path("staged/ready.json");
    for (status_line, status_code, error_code, expect_unknown_hint) in [
        ("401 Unauthorized", 401, "unauthenticated", true),
        ("403 Forbidden", 403, "forbidden", true),
        ("404 Not Found", 404, "not_found", true),
        ("409 Conflict", 409, "history_changed", true),
        ("500 Internal Server Error", 500, "internal_error", true),
        ("503 Service Unavailable", 503, "overloaded", true),
        ("503 Service Unavailable", 503, "admission_closed", true),
        ("400 Bad Request", 400, "invalid_arguments", false),
        ("409 Conflict", 409, "revision_conflict", false),
        ("503 Service Unavailable", 503, "node_offline", false),
    ] {
        let (output, _) = f.run(
            &[
                "test",
                "-f",
                &ready_file,
                "--tool",
                "first",
                "--node",
                &node_str,
            ],
            move |_| {
                let problem = ProblemDetails::new(
                    status_code,
                    error_code,
                    status_line,
                    false,
                    TraceId::new(),
                );
                Reply::problem(status_line, &problem)
            },
        )?;
        assert!(!output.status.success());
        let err = stderr(&output);
        assert_eq!(
            err.contains("The outcome may be unknown. Do not retry automatically."),
            expect_unknown_hint,
            "status={status_code} code={error_code}: {err}"
        );
    }

    // 5. Successful `200`/`202` responses whose `hub_id`, `history_id`, or
    //    execution limits disagree with the pinned request must also preserve
    //    the request ID and the unknown-outcome retry warning.
    let prepared = f.read("staged/ready.json")?;
    let entry = &prepared["entries"][0];
    let tool_id = entry["tool_id"]
        .as_str()
        .ok_or("missing tool_id")?
        .to_owned();
    let digest = entry["definition_digest"]
        .as_str()
        .ok_or("missing definition_digest")?
        .to_owned();
    let hub_id = f.hub.hub_id;
    let history_id = f.hub.history_id;
    let caller_id = f.hub.principal_id;
    let base_detail = move |state: &str, h: HubId, hist: HistoryId, runtime_ms: u64| {
        json!({
            "hub_id": h,
            "history_id": hist,
            "origin_history_id": hist,
            "caller_principal_id": caller_id,
            "request_id": RequestId::new(),
            "execution_id": ExecutionId::new(),
            "invoke_kind": "tool_test",
            "tool_id": tool_id,
            "tool_version": 1,
            "definition_digest": digest,
            "public_name": "first",
            "node_id": node,
            "runtime_ms": runtime_ms,
            "max_output_bytes": 4096,
            "output_budget": {"stdout_bytes": 3072, "stderr_bytes": 1024},
            "revision": 1,
            "state": state,
            "summary": {
                "truncated": false,
                "stdout_truncated": false,
                "stderr_truncated": false
            },
            "access": "none",
            "preview_truncated": false
        })
    };
    for (status_line, body, expected_reason) in [
        (
            "202 Accepted",
            base_detail("running", HubId::new(), history_id, 1000),
            "the Hub ID does not match the pinned identity",
        ),
        (
            "200 OK",
            base_detail("succeeded", hub_id, HistoryId::new(), 1000),
            "the Hub history does not match the pinned history",
        ),
        (
            "202 Accepted",
            base_detail("running", hub_id, history_id, 9999),
            "returned inconsistent limits",
        ),
    ] {
        let (output, requests) = f.run(
            &[
                "test",
                "-f",
                &ready_file,
                "--tool",
                "first",
                "--node",
                &node_str,
            ],
            move |request| {
                let mut reply_body = body.clone();
                let req: Value = serde_json::from_slice(&request.body)?;
                reply_body["request_id"] = req["request_id"].clone();
                Reply::json(status_line, &reply_body)
            },
        )?;
        assert!(!output.status.success());
        assert!(output.stdout.is_empty(), "expected empty stdout");
        let post_req = requests
            .iter()
            .find(|r| r.method == "POST")
            .ok_or("missing POST test request")?;
        let sent: Value = serde_json::from_slice(&post_req.body)?;
        let req_id = sent["request_id"].as_str().ok_or("missing request_id")?;
        let err = stderr(&output);
        assert!(err.contains(req_id), "{err}");
        assert!(err.contains(expected_reason), "{err}");
        assert!(
            err.contains("The outcome may be unknown. Do not retry automatically."),
            "{err}"
        );
    }

    // Explicit `state: unknown` from Hub must warn operators about possible
    // external effects and preserve both execution ID and request ID.
    let unknown_exec = ExecutionId::new();
    let mut unknown_body = base_detail("unknown", hub_id, history_id, 1000);
    unknown_body["execution_id"] = json!(unknown_exec);
    unknown_body["effect_may_have_occurred"] = json!(true);
    unknown_body["summary"]["effect_may_have_occurred"] = json!(true);
    let (output, requests) = f.run(
        &[
            "test",
            "-f",
            &ready_file,
            "--tool",
            "first",
            "--node",
            &node_str,
        ],
        move |request| {
            let mut reply_body = unknown_body.clone();
            let req: Value = serde_json::from_slice(&request.body)?;
            reply_body["request_id"] = req["request_id"].clone();
            Reply::json("200 OK", &reply_body)
        },
    )?;
    assert!(!output.status.success());
    let post_req = requests
        .iter()
        .find(|r| r.method == "POST")
        .ok_or("missing POST test request")?;
    let sent: Value = serde_json::from_slice(&post_req.body)?;
    let req_id = sent["request_id"].as_str().ok_or("missing request_id")?;
    let err = stderr(&output);
    assert!(err.contains(&unknown_exec.to_string()), "{err}");
    assert!(err.contains(req_id), "{err}");
    assert!(err.contains("unknown outcome"), "{err}");
    assert!(err.contains("Do not retry automatically."), "{err}");

    // Contradictory `state: succeeded` responses with non-zero exit_code or
    // error_code must be rejected by the SDK (`ResponseMismatch`) and exit non-zero.
    for (patch_key, patch_val) in [
        ("exit_code", json!(9)),
        ("error_code", json!("invalid_output")),
    ] {
        let mut bad_body = base_detail("succeeded", hub_id, history_id, 1000);
        bad_body["effect_may_have_occurred"] = json!(true);
        bad_body["summary"]["effect_may_have_occurred"] = json!(true);
        bad_body["summary"][patch_key] = patch_val.clone();
        if patch_key == "error_code" {
            bad_body["error_code"] = patch_val;
        }
        let (output, _) = f.run(
            &[
                "test",
                "-f",
                &ready_file,
                "--tool",
                "first",
                "--node",
                &node_str,
            ],
            move |request| {
                let mut reply_body = bad_body.clone();
                let req: Value = serde_json::from_slice(&request.body)?;
                reply_body["request_id"] = req["request_id"].clone();
                Reply::json("200 OK", &reply_body)
            },
        )?;
        assert!(
            !output.status.success(),
            "contradictory succeeded response ({patch_key}) must not succeed"
        );
        let err = stderr(&output);
        assert!(err.contains("Do not retry automatically."), "{err}");
    }

    // Account rotation responses with mismatched outcome/secret_version must be
    // rejected by the SDK (`ResponseMismatch`).
    let acct_id = AccountId::new();
    let acct_id_str = acct_id.to_string();
    let rot_secret = json!({"kind": "secret_kv", "entries": {"token": "x"}});
    f.write("rot.json", &rot_secret)?;
    fs::set_permissions(f.path("rot.json"), fs::Permissions::from_mode(0o600))?;
    let rot_source = format!("file:{}", f.path("rot.json"));
    for (outcome, returned_version) in [("updated", 6u64), ("unchanged", 9u64), ("created", 1u64)] {
        let body = json!({
            "outcome": outcome,
            "account": {
                "slug": "rot",
                "account_id": acct_id,
                "kind": "secret_kv",
                "secret_version": returned_version,
                "target": {"kind":"managed"}, "available": true
            }
        });
        let status = if outcome == "created" {
            "201 Created"
        } else {
            "200 OK"
        };
        let (output, _) = f.run(
            &[
                "account",
                "put",
                "rot",
                "--shared",
                "--account-id",
                &acct_id_str,
                "--secret-version",
                "7",
                "--secret-from",
                &rot_source,
            ],
            move |_| Reply::json(status, &body),
        )?;
        assert!(
            !output.status.success(),
            "mismatched account rotation ({outcome}/{returned_version}) must fail"
        );
    }

    // Duplicate `tool_id` returned by Hub during multi-operation `stage` must
    // print previously saved entries on stderr, fail cleanly, and not publish `--out`.
    let dup = Files::new(&["alpha", "beta"])?;
    let dup_node = dup.node;
    let (output, _) = dup.run(
        &[
            "plan",
            "-f",
            &dup.path("inputs/deploy.yaml"),
            "--out",
            &dup.path("review/plan.json"),
            "-o",
            "json",
        ],
        move |request| plan_reply(request, &[dup_node], None),
    )?;
    require_success(&output)?;
    let shared_tool_id = ToolId::new();
    let (output, _) = dup.stage(move |request| match request.method.as_str() {
        "POST" => plan_reply(request, &[dup_node], None),
        "PUT" => put_reply(request, shared_tool_id, "created"),
        _ => Err("unexpected method".into()),
    })?;
    assert!(!output.status.success());
    let err = stderr(&output);
    assert!(err.contains("duplicate tool_id"), "{err}");
    assert!(err.contains("alpha"), "{err}");
    assert_eq!(fs::read_dir(dup.path("staged"))?.count(), 0);

    // Pre-plan duplicate `Existing { tool_id }` must fail in `plan` before staging.
    let existing_tool_id = ToolId::new();
    let (output, _) = dup.run(
        &[
            "plan",
            "-f",
            &dup.path("inputs/deploy.yaml"),
            "--out",
            &dup.path("review/dup-existing-plan.json"),
            "-o",
            "json",
        ],
        move |request| plan_reply(request, &[dup_node], Some(existing_tool_id)),
    )?;
    assert!(!output.status.success());
    assert!(stderr(&output).contains("duplicate tool_id"));

    // Two distinct shared account slugs resolving to the same `account_id` must
    // be rejected during `plan` before writing an inconsistent artifact.
    let acct_dup = Files::new(&["alpha", "beta"])?;
    let mut deploy = acct_dup.read("inputs/deploy.yaml")?;
    deploy["bindings"]["acct_a"] = json!("slug-a");
    deploy["bindings"]["acct_b"] = json!("slug-b");
    acct_dup.write("inputs/deploy.yaml", &deploy)?;
    for (op_name, alias) in [("alpha", "acct_a"), ("beta", "acct_b")] {
        let p = format!("inputs/{op_name}.yaml");
        let mut op = acct_dup.read(&p)?;
        op["account"] = json!(alias);
        op["env"] = json!({"TOK": {"kind": "secret", "key": "token"}});
        acct_dup.write(&p, &op)?;
    }
    let colliding_account_id = AccountId::new();
    let acct_node = acct_dup.node;
    let (output, _) = acct_dup.run(
        &[
            "plan",
            "-f",
            &acct_dup.path("inputs/deploy.yaml"),
            "--out",
            &acct_dup.path("review/dup-acct-plan.json"),
            "-o",
            "json",
        ],
        move |request| match request.url.path() {
            "/v1/accounts/slug-a" => Reply::json(
                "200 OK",
                &json!({
                    "slug": "slug-a",
                    "account_id": colliding_account_id,
                    "kind": "secret_kv",
                    "secret_version": 1,
                    "target": {"kind":"managed"}, "available": true,
                }),
            ),
            "/v1/accounts/slug-b" => Reply::json(
                "200 OK",
                &json!({
                    "slug": "slug-b",
                    "account_id": colliding_account_id,
                    "kind": "secret_kv",
                    "secret_version": 1,
                    "target": {"kind":"managed"}, "available": true,
                }),
            ),
            _ => plan_reply(request, &[acct_node], None),
        },
    )?;
    assert!(!output.status.success());
    assert!(stderr(&output).contains("duplicate account_id"));

    // Succeeded `tool_test` responses missing exit/HTTP confirmation or carrying
    // the wrong confirmation kind (`exit_code` on an HTTP tool with `access: none`)
    // must be rejected by `efferian test`.
    let http_files = Files::new(&["probe"])?;
    let mut http_deploy = http_files.read("inputs/deploy.yaml")?;
    http_deploy["bindings"]["api"] = json!("https://api.example.test");
    http_files.write("inputs/deploy.yaml", &http_deploy)?;
    let mut http_op = http_files.read("inputs/probe.yaml")?;
    http_op
        .as_object_mut()
        .ok_or("missing object")?
        .remove("script");
    http_op["http"] = json!({
        "method": "GET",
        "base_url": "api",
        "path_segments": []
    });
    http_files.write("inputs/probe.yaml", &http_op)?;
    let http_node = http_files.node;
    let http_tool_id = ToolId::new();
    let (plan_out, _) = http_files.run(
        &[
            "plan",
            "-f",
            &http_files.path("inputs/deploy.yaml"),
            "--out",
            &http_files.path("review/plan.json"),
            "-o",
            "json",
        ],
        move |request| plan_reply(request, &[http_node], None),
    )?;
    require_success(&plan_out)?;
    let (staged_out, _) = http_files.stage(move |request| match request.method.as_str() {
        "POST" => plan_reply(request, &[http_node], None),
        "PUT" => put_reply(request, http_tool_id, "created"),
        _ => Err("unexpected method".into()),
    })?;
    require_success(&staged_out)?;
    for (label, expected_err, summary_patch) in [
        (
            "http_none_with_exit_code",
            "has no usable result",
            json!({"exit_code": 0, "effect_may_have_occurred": true, "truncated": false, "stdout_truncated": false, "stderr_truncated": false}),
        ),
        (
            "http_none_without_confirmation",
            "the Hub response does not match the request",
            json!({"effect_may_have_occurred": true, "truncated": false, "stdout_truncated": false, "stderr_truncated": false}),
        ),
    ] {
        let patch = summary_patch.clone();
        let (out, _) = http_files.run(
            &[
                "test",
                "-f",
                &http_files.path("staged/ready.json"),
                "--tool",
                "probe",
                "--node",
                &http_node.to_string(),
                "-o",
                "json",
            ],
            move |request| {
                let body: Value = serde_json::from_slice(&request.body)?;
                let detail = json!({
                    "hub_id": body["hub_id"],
                    "history_id": body["history_id"],
                    "origin_history_id": body["history_id"],
                    "caller_principal_id": body["caller_principal_id"],
                    "request_id": body["request_id"],
                    "execution_id": ExecutionId::new(),
                    "invoke_kind": "tool_test",
                    "tool_id": body["tool_id"],
                    "tool_version": body["tool_version"],
                    "definition_digest": body["definition_digest"],
                    "public_name": "probe",
                    "node_id": body["node_id"],
                    "runtime_ms": 1000,
                    "max_output_bytes": 4096,
                    "output_budget": {"stdout_bytes": 4096, "stderr_bytes": 0},
                    "revision": 1,
                    "state": "succeeded",
                    "effect_may_have_occurred": true,
                    "summary": patch,
                    "access": "none",
                    "preview_truncated": false
                });
                Reply::json("200 OK", &detail)
            },
        )?;
        assert!(
            !out.status.success(),
            "expected CLI test rejection for {label}"
        );
        assert!(
            stderr(&out).contains(expected_err),
            "expected {expected_err:?} for {label}, got: {}",
            stderr(&out)
        );
    }
    Ok(())
}

#[test]
fn unchanged_stage_never_accepts_the_same_definition_at_a_new_version() -> TestResult {
    let f = Files::new(&["summary"])?;
    let node = f.node;
    let id = ToolId::new();
    let (output, _) = f.run(
        &[
            "plan",
            "-f",
            &f.path("inputs/deploy.yaml"),
            "--out",
            &f.path("review/plan.json"),
        ],
        move |request| plan_reply(request, &[node], Some(id)),
    )?;
    require_success(&output)?;
    for during_inspection in [true, false] {
        let (output, requests) = f.stage(move |request| {
            if request.method == "PUT" {
                let body = request.json()?;
                assert_eq!(body["proposed_version"], 1);
                let mut definition = body["candidate"]["definition"].clone();
                definition["spec"]["target_selector"] = json!({"kind":"fixed","node_ids":[node]});
                return Reply::json("200 OK", &json!({
                    "slug":"summary", "outcome":"unchanged", "tool_id":id, "tool_version":2,
                    "definition_digest":canonical_json_sha256(&definition)?, "pins":body["pins"],
                }));
            }
            let mut current = plan_value(request, &[node], Some(id))?;
            if during_inspection {
                current["expected"]["last_version"] = json!(2);
                current["proposed_version"] = json!(2);
            }
            Reply::json("200 OK", &current)
        })?;
        assert!(!output.status.success());
        assert_eq!(
            requests.iter().any(|r| r.method == "PUT"),
            !during_inspection
        );
        assert!(fs::read_dir(f.path("staged"))?.next().is_none());
    }
    Ok(())
}

#[test]
fn plan_epipe_leaves_no_plan_file_and_stage_epipe_reports_saved_prepared_digest() -> TestResult {
    use std::os::{fd::OwnedFd, unix::net::UnixStream};

    let f = Files::new(&["summary"])?;
    let node = f.node;
    let hub_id = f.hub.hub_id;
    let history_id = f.hub.history_id;
    let (writer, reader) = UnixStream::pair()?;
    drop(reader);
    let (output, requests) = f.hub.respond(
        &[
            "plan",
            "-f",
            &f.path("inputs/deploy.yaml"),
            "--out",
            &f.path("review/plan.json"),
            "-o",
            "json",
        ],
        &[],
        Stdio::from(OwnedFd::from(writer)),
        move |request| match request.url.path() {
            "/v1/info" => Reply::info(hub_id, history_id),
            _ => plan_reply(request, &[node], None),
        },
    )?;
    assert!(!output.status.success());
    assert_eq!(requests.len(), 2);
    assert!(
        !Path::new(&f.path("review/plan.json")).exists(),
        "plan file must not be published when stdout fails"
    );

    // Succeed plan normally, then trigger EPIPE on stage stdout: prepared file
    // is already durably published and stderr must report both path and digest.
    f.plan()?;
    let (writer, reader) = UnixStream::pair()?;
    drop(reader);
    let (output, _) = f.hub.respond(
        &[
            "stage",
            "-f",
            &f.path("inputs/deploy.yaml"),
            "--plan",
            &f.path("review/plan.json"),
            "--out",
            &f.path("staged/ready.json"),
            "-o",
            "json",
        ],
        &[],
        Stdio::from(OwnedFd::from(writer)),
        move |request| match request.url.path() {
            "/v1/info" => Reply::info(hub_id, history_id),
            _ if request.method == "PUT" => put_reply(request, ToolId::new(), "created"),
            _ => plan_reply(request, &[node], None),
        },
    )?;
    assert!(!output.status.success());
    let prepared = f.read("staged/ready.json")?;
    let digest = prepared["prepared_digest"]
        .as_str()
        .ok_or("missing prepared_digest")?;
    let err = stderr(&output);
    assert!(err.contains("staged/ready.json"), "{err}");
    assert!(err.contains(digest), "{err}");

    // Trigger EPIPE on `efferian test` stdout after execution finishes: stderr
    // must report execution_id, request_id, wire state, recovery command, and
    // no-retry guidance without leaking the execution payload.
    let exec_id = ExecutionId::new();
    let admin = identity(PrincipalKind::Admin, f.hub.principal_id, "admin");
    let secret_payload = json!({
        "kind": "json_value_and_stderr",
        "value": {"secret": "private-test-output-marker"},
        "stderr": "private-test-stderr-marker",
    });
    let (writer, reader) = UnixStream::pair()?;
    drop(reader);
    let (output, requests) = f.hub.respond(
        &[
            "test",
            "-f",
            &f.path("staged/ready.json"),
            "--tool",
            "summary",
            "--node",
            &node.to_string(),
            "-o",
            "json",
        ],
        &[],
        Stdio::from(OwnedFd::from(writer)),
        move |request| match request.url.path() {
            "/v1/info" => Reply::info(hub_id, history_id),
            "/v1/me" => Reply::json("200 OK", &admin),
            _ => execution(
                request,
                exec_id,
                "succeeded",
                "available",
                Some(secret_payload.clone()),
            ),
        },
    )?;
    assert!(!output.status.success());
    let test_req = requests
        .iter()
        .find(|r| r.url.path().ends_with("/test"))
        .ok_or("missing /test request")?
        .json()?;
    let request_id = test_req["request_id"]
        .as_str()
        .ok_or("missing request_id")?;
    let err = stderr(&output);
    assert!(err.contains(&exec_id.to_string()), "{err}");
    assert!(err.contains(request_id), "{err}");
    assert!(err.contains("state succeeded"), "{err}");
    assert!(
        err.contains(&format!("efferian execution get {exec_id} --sensitive")),
        "{err}"
    );
    assert!(err.contains("Do not retry automatically."), "{err}");
    assert!(!err.contains("private-test-"), "{err}");
    Ok(())
}

#[test]
fn test_and_execution_get_escape_c1_and_bidi_controls_in_text_and_json() -> TestResult {
    let f = Files::new(&["summary"])?;
    f.prepare()?;
    let nasty = "safe-\u{009b}31m-\u{009d}0;title\u{0007}-\u{202e}evil";
    let exec_id = ExecutionId::new();
    let payload = json!({
        "kind": "json_value_and_stderr",
        "value": {"note": nasty},
        "stderr": nasty,
    });
    for mode in ["text", "json"] {
        let p = payload.clone();
        let (output, _) = f.run(
            &[
                "test",
                "-f",
                &f.path("staged/ready.json"),
                "--tool",
                "summary",
                "--node",
                &f.node.to_string(),
                "-o",
                mode,
            ],
            move |r| execution(r, exec_id, "succeeded", "available", Some(p.clone())),
        )?;
        require_success(&output)?;
        let out = std::str::from_utf8(&output.stdout)?;
        assert!(
            !out.contains(['\u{009b}', '\u{009d}', '\u{0007}', '\u{202e}']),
            "raw terminal control leaked in test -o {mode}: {out:?}"
        );
        if mode == "json" {
            let parsed: Value = serde_json::from_str(out)?;
            assert_eq!(parsed["payload"]["value"]["note"], nasty);
            assert_eq!(parsed["payload"]["stderr"], nasty);
        }

        let exec_detail = json!({
            "hub_id": f.hub.hub_id,
            "history_id": f.hub.history_id,
            "origin_history_id": f.hub.history_id,
            "caller_principal_id": f.hub.principal_id,
            "request_id": RequestId::new(),
            "execution_id": exec_id,
            "invoke_kind": "tool_test",
            "tool_id": ToolId::new(),
            "tool_version": 1,
            "definition_digest": "a".repeat(64),
            "public_name": "summary",
            "node_id": f.node,
            "runtime_ms": 1000,
            "max_output_bytes": 4096,
            "output_budget": {"stdout_bytes": 3072, "stderr_bytes": 1024},
            "revision": 1,
            "state": "succeeded",
            "effect_may_have_occurred": true,
            "summary": {"exit_code": 0, "effect_may_have_occurred": true, "duration_ms": 5, "truncated": false, "stdout_truncated": false, "stderr_truncated": false},
            "access": "available",
            "preview_truncated": false,
            "payload": payload.clone(),
        });
        let (get_out, _) = f.hub.run(
            &[
                "execution",
                "get",
                &exec_id.to_string(),
                "--sensitive",
                "-o",
                mode,
            ],
            vec![f.hub.info()?, Reply::json("200 OK", &exec_detail)?],
        )?;
        require_success(&get_out)?;
        let out = std::str::from_utf8(&get_out.stdout)?;
        assert!(
            !out.contains(['\u{009b}', '\u{009d}', '\u{0007}', '\u{202e}']),
            "raw terminal control leaked in execution get -o {mode}: {out:?}"
        );
        if mode == "json" {
            let parsed: Value = serde_json::from_str(out)?;
            assert_eq!(parsed["payload"]["value"]["note"], nasty);
        }
    }
    Ok(())
}
