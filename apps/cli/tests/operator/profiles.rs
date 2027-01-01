use std::os::{fd::OwnedFd, unix::net::UnixStream};

use efferian_protocol::{
    EditionId, GrantId, MAX_PROFILE_BINDINGS, PrincipalId, ProfileId, sha256_hex,
};

use super::*;

const PREPARED: &str = "staged/ready.json";
const PROFILE: &str = "inputs/reports.yaml";
const RELEASE: &str = "review/release.json";
const YAML: &str = "slug: reports
discovery_mode: curated
bindings:
  - {tool: summary, public_name: daily, curated_featured: true}
  - {tool: summary, public_name: jobs, execution_mode: async, description_override: ' All jobs '}
";

fn review(f: &Files, entry: &Value) -> TestResult<Value> {
    let daily = json!({
        "public_name":"daily","curated_featured":true,"execution_mode":"auto","inline_wait_ms":15000,
        "tool_id":entry["tool_id"],"tool_version":entry["tool_version"],
        "definition_digest":entry["definition_digest"],
    });
    let changes = |binding: &Value, position| {
        json!({
            "public_name":binding["public_name"],"before":null,
            "after":{"position":position,"binding":binding,"account":null}
        })
    };
    let mut jobs = daily.clone();
    jobs.as_object_mut()
        .ok_or("missing binding")?
        .remove("inline_wait_ms");
    jobs["public_name"] = json!("jobs");
    jobs["description_override"] = json!(" All jobs ");
    jobs["curated_featured"] = json!(false);
    jobs["execution_mode"] = json!("async");
    Ok(json!({
        "publication":{
            "slug":"reports","hub_id":f.hub.hub_id,"history_id":f.hub.history_id,
            "profile":{"kind":"create_if_absent"},"base":{"kind":"absent"},"access_revision":7,
            "discovery_mode":"curated","ordered_bindings":[daily,jobs],
            "dependencies":{"static_accounts":[],"selected_upstreams":[]},
        },
        "outcome":"created",
        "diff":{
            "previous_mode":null,"disabled_at_ms":null,"bindings":[changes(&daily,1),changes(&jobs,2)],
            "revisions":[{
                "tool_id":entry["tool_id"],"tool_version":entry["tool_version"],
                "definition_digest":entry["definition_digest"],
                "input_schema_sha256":canonical_json_sha256(&json!({"type":"object"}))?,
                "node_ids":[f.node],"runtime_ms":1000,"max_output_bytes":4096,
                "account_id":null,"field_digests":{
                    "description":canonical_json_sha256(&json!("Summary"))?,
                    "annotations":canonical_json_sha256(&Value::Null)?,
                    "args":canonical_json_sha256(&json!([]))?,
                    "env":canonical_json_sha256(&json!({}))?
                },
                "details":{"kind":"script","interpreter":"/bin/python3","cwd":"/srv/worker",
                    "io":"json","code_sha256":sha256_hex(CODE.as_bytes())},
            }],
        },
        "impact":[],
    }))
}

impl Files {
    fn profile_plan(
        &self,
        replies: Vec<Reply>,
        stdout: Stdio,
        output: &str,
    ) -> TestResult<(Output, Vec<Request>)> {
        self.hub.run_with_io(
            &[
                "profile",
                "plan",
                "-f",
                &self.path(PREPARED),
                "--profile",
                &self.path(PROFILE),
                "--out",
                &self.path(RELEASE),
                "-o",
                output,
            ],
            replies,
            &[],
            stdout,
        )
    }

    fn publish(&self, replies: Vec<Reply>) -> TestResult<(Output, Vec<Request>)> {
        self.hub.run(
            &[
                "publish",
                "-f",
                &self.path(PREPARED),
                "--plan",
                &self.path(RELEASE),
                "-o",
                "json",
            ],
            replies,
        )
    }

    fn reviewed(&self) -> TestResult<Value> {
        let prepared = self.prepare()?;
        fs::write(self.path(PROFILE), YAML)?;
        let plan = review(self, &prepared["entries"][1])?;
        let (output, requests) = self.profile_plan(
            vec![self.hub.info()?, Reply::json("200 OK", &plan)?],
            Stdio::piped(),
            "json",
        )?;
        require_success(&output)?;
        check_preflight(&self.hub, &requests);
        assert_eq!(requests[1].url.path(), "/v1/profiles/reports/plan");
        let publication = &plan["publication"];
        assert_eq!(
            requests[1].json()?,
            json!({
                "discovery_mode":"curated","ordered_bindings":publication["ordered_bindings"],
                "dependencies":publication["dependencies"],
            })
        );
        let release = self.read(RELEASE)?;
        assert_eq!(mode(Path::new(&self.path(RELEASE)))?, 0o600);
        assert_eq!(release["kind"], "publication_plan");
        assert_eq!(release["contract_version"], 2);
        assert_eq!(release["prepared"], "../staged/ready.json");
        assert_eq!(release["profile"], "../inputs/reports.yaml");
        assert_eq!(release["prepared_digest"], prepared["prepared_digest"]);
        assert_eq!(release["profile_digest"], sha256_hex(YAML.as_bytes()));
        assert_eq!(release["publication"], *publication);
        assert_eq!(
            release["publication_digest"],
            canonical_json_sha256(publication)?
        );
        assert!(release.get("diff").is_none());
        assert!(release.get("impact").is_none());
        assert!(!release.to_string().contains("private-"));
        let mut expected = plan;
        expected["publication_digest"] = release["publication_digest"].clone();
        assert_eq!(output_json(&output)?, expected);
        Ok(release)
    }
}

fn reject_review(f: &Files, report: &Value, field: &str) -> TestResult<Value> {
    let (output, requests) = f.profile_plan(
        vec![f.hub.info()?, Reply::json("200 OK", report)?],
        Stdio::piped(),
        "json",
    )?;
    check_preflight(&f.hub, &requests);
    assert!(
        !output.status.success(),
        "accepted a substitution in {field}"
    );
    assert!(stderr(&output).contains("prepared"), "{}", stderr(&output));
    assert!(output.stdout.is_empty());
    assert!(!Path::new(&f.path(RELEASE)).exists());
    requests[1].json()
}

// All substitutions are individually well-formed. The checked local source
// is the only evidence that the Hub described a different revision.
fn check_review(f: &Files, report: &Value, substitutions: &[(&str, Value)]) -> TestResult {
    for (field, value) in substitutions {
        let mut forged = report.clone();
        *forged["diff"]["revisions"][0]
            .pointer_mut(field)
            .ok_or("missing field")? = value.clone();
        reject_review(f, &forged, field)?;
    }
    let (output, requests) = f.profile_plan(
        vec![f.hub.info()?, Reply::json("200 OK", report)?],
        Stdio::piped(),
        "text",
    )?;
    require_success(&output)?;
    check_preflight(&f.hub, &requests);
    Ok(())
}

#[test]
fn profile_review_checks_script_and_limits_even_when_pins_and_digests_match() -> TestResult {
    let f = Files::new(&["other", "summary"])?;
    let prepared = f.prepare()?;
    fs::write(f.path(PROFILE), YAML)?;
    let report = review(&f, &prepared["entries"][1])?;
    check_review(
        &f,
        &report,
        &[
            ("/input_schema_sha256", json!("1".repeat(64))),
            ("/field_digests/description", json!("2".repeat(64))),
            ("/field_digests/annotations", json!("3".repeat(64))),
            ("/field_digests/args", json!("4".repeat(64))),
            ("/field_digests/env", json!("5".repeat(64))),
            ("/details/code_sha256", json!(sha256_hex(b"another script"))),
            ("/details/interpreter", json!("/bin/python")),
            ("/details/cwd", json!("/tmp")),
            ("/details/io", json!("text")),
            ("/runtime_ms", json!(2000)),
            ("/max_output_bytes", json!(1024)),
            ("/node_ids", json!([NodeId::new()])),
            (
                "/details",
                json!({"kind":"command","program":"/bin/python3","cwd":"/srv/worker","io":"json"}),
            ),
        ],
    )
}

#[test]
fn profile_review_checks_the_actual_command_http_and_ssh_destinations() -> TestResult {
    for (kind, source, details, changes) in [
        (
            "command",
            json!({"program":"python","io":"json","cwd":"work"}),
            json!({"kind":"command","program":"/bin/python3","io":"json","cwd":"/srv/worker"}),
            vec![
                ("/details/program", json!("/bin/echo")),
                ("/details/cwd", json!("/tmp")),
                ("/details/io", json!("text")),
            ],
        ),
        (
            "http",
            json!({"method":"GET","base_url":"api","path_segments":[]}),
            json!({"kind":"http","method":"GET","base_url":"https://example.test/api","path_segments":[]}),
            vec![
                (
                    "/details/path_segments",
                    json!([{"kind":"literal", "value":"other"}]),
                ),
                ("/details/base_url", json!("https://other.test/api")),
                ("/details/method", json!("DELETE")),
                ("/field_digests/headers", json!("0".repeat(64))),
                ("/field_digests/query", json!("1".repeat(64))),
                ("/field_digests/body", json!("2".repeat(64))),
            ],
        ),
        (
            "ssh",
            json!({"host":"server","user":"login","port":22,"command":"echo","known_hosts_file":"known","identity_file":"key"}),
            json!({"kind":"ssh","host":"server.test","user":"worker","port":22,"known_hosts_file":"/etc/known_hosts","identity_file":"/etc/id"}),
            vec![
                ("/details/host", json!("backup.test")),
                ("/details/user", json!("another")),
                ("/details/port", json!(2222)),
                ("/details/known_hosts_file", json!("/etc/other")),
                ("/details/identity_file", json!("/etc/id2")),
                ("/field_digests/command", json!("0".repeat(64))),
            ],
        ),
    ] {
        let f = Files::new(&["summary"])?;
        let mut deployment = f.read("inputs/deploy.yaml")?;
        deployment["bindings"] = json!({
            "python":"/bin/python3","work":"/srv/worker","api":"https://example.test/api",
            "server":"server.test","login":"worker","known":"/etc/known_hosts","key":"/etc/id"
        });
        f.write("inputs/deploy.yaml", &deployment)?;
        let mut operation = f.read("inputs/summary.yaml")?;
        operation
            .as_object_mut()
            .ok_or("missing operation")?
            .remove("script");
        operation[kind] = source;
        f.write("inputs/summary.yaml", &operation)?;
        let prepared = f.prepare()?;
        fs::write(f.path(PROFILE), YAML)?;
        let mut report = review(&f, &prepared["entries"][0])?;
        let revision = &mut report["diff"]["revisions"][0];
        revision["details"] = details;
        let fields = revision["field_digests"]
            .as_object_mut()
            .ok_or("missing fields")?;
        if kind == "ssh" {
            fields.remove("env");
            fields.insert(
                "command".into(),
                json!(canonical_json_sha256(&json!("echo"))?),
            );
        } else if kind == "http" {
            fields.remove("env");
            fields.remove("args");
            fields.insert("headers".into(), json!(canonical_json_sha256(&json!({}))?));
            fields.insert("query".into(), json!(canonical_json_sha256(&json!({}))?));
            fields.insert("body".into(), json!(canonical_json_sha256(&Value::Null)?));
        }
        check_review(&f, &report, &changes)?;
    }
    Ok(())
}

fn status_report(f: &Files, prepared: &Value) -> TestResult<Value> {
    let entry = &prepared["entries"][2];
    let pins = &entry["pins"];
    let mut report = review(f, entry)?;
    report["publication"]["dependencies"]["selected_upstreams"] = json!([{
        "upstream_id":pins["upstream_id"], "contract_digest":pins["contract_digest"]
    }]);
    let revision = &mut report["diff"]["revisions"][0];
    revision["node_ids"] = json!([]);
    revision["max_output_bytes"] = Value::Null;
    revision["field_digests"] = json!({
        "description":canonical_json_sha256(&json!("provider-marker"))?,
        "annotations":canonical_json_sha256(&json!({"read_only_hint": true}))?
    });
    revision["details"] = json!({
        "kind":"upstream_ref","upstream_id":pins["upstream_id"],"contract_digest":pins["contract_digest"],
        "account_mode":"caller_bound","tool_name":"status","address":"https://build.example.test/mcp",
        "destination_digest":"1".repeat(64),
        "output_schema_sha256":canonical_json_sha256(&json!({"type":"object","title":"old"}))?
    });
    Ok(report)
}

#[test]
fn profile_review_checks_the_staged_upstream_method_and_mode_without_discovery() -> TestResult {
    let (f, prepared) = mixed::staged()?;
    fs::write(
        f.path(PROFILE),
        YAML.replace("tool: summary", "tool: status"),
    )?;
    let report = status_report(&f, &prepared)?;
    check_review(
        &f,
        &report,
        &[
            ("/details/tool_name", json!("jobs")),
            ("/details/account_mode", json!("none")),
            (
                "/details/address",
                json!("https://build.example.test/other"),
            ),
            ("/details/destination_digest", json!("a".repeat(64))),
            ("/details/output_schema_sha256", json!("b".repeat(64))),
            ("/runtime_ms", json!(2000)),
        ],
    )
}

fn status_removal() -> TestResult<(Files, Value)> {
    let (f, prepared) = mixed::staged()?;
    fs::write(f.path(PROFILE), YAML)?;
    let status = status_report(&f, &prepared)?;
    let mut report = review(&f, &prepared["entries"][1])?;
    report["outcome"] = json!("updated");
    report["publication"]["profile"] = json!({"kind":"existing","profile_id":ProfileId::new()});
    report["publication"]["base"] = json!({"kind":"edition","edition_id":EditionId::new()});
    report["diff"]["previous_mode"] = json!("curated");
    report["diff"]["bindings"][0]["before"] = status["diff"]["bindings"][0]["after"].clone();
    report["diff"]["revisions"] = json!([
        status["diff"]["revisions"][0],
        report["diff"]["revisions"][0]
    ]);
    Ok((f, report))
}

#[test]
fn a_removed_revision_can_still_have_a_local_source() -> TestResult {
    let (f, report) = status_removal()?;

    // Both references agree with each other, but not with the staged ID and version.
    let mut wrong = report.clone();
    wrong["diff"]["revisions"][0]["definition_digest"] = json!("a".repeat(64));
    wrong["diff"]["bindings"][0]["before"]["binding"]["definition_digest"] = json!("a".repeat(64));
    let body = reject_review(&f, &wrong, "definition digest")?;
    assert_eq!(body["dependencies"]["selected_upstreams"], json!([]));
    check_review(
        &f,
        &report,
        &[(
            "/details/address",
            json!("https://build.example.test/other"),
        )],
    )
}

#[test]
fn old_versions_are_checked_against_known_definitions() -> TestResult {
    let (f, mut report) = status_removal()?;
    report["diff"]["bindings"][0]["before"]["binding"]["tool_version"] = json!(3);
    report["diff"]["revisions"][0]["tool_version"] = json!(3);
    check_review(&f, &report, &[("/runtime_ms", json!(2000))])?;

    // A genuinely different old definition need not be in the local deployment.
    let (f, report) = unknown_status_version()?;
    check_review(&f, &report, &[])
}

fn unknown_status_version() -> TestResult<(Files, Value)> {
    let (f, mut report) = status_removal()?;
    for item in ["/diff/bindings/0/before/binding", "/diff/revisions/0"] {
        let binding = report.pointer_mut(item).ok_or("missing prior reference")?;
        binding["tool_version"] = json!(3);
        binding["definition_digest"] = json!("d".repeat(64));
    }
    report["diff"]["revisions"][0]["runtime_ms"] = json!(2000);
    Ok((f, report))
}

#[test]
fn old_versions_keep_the_tool_kind_even_when_another_definition_matches() -> TestResult {
    let (f, mut report) = unknown_status_version()?;
    let mut script = report["diff"]["revisions"][1].clone();
    script["tool_id"] = report["diff"]["revisions"][0]["tool_id"].clone();
    script["tool_version"] = json!(3);
    report["diff"]["bindings"][0]["before"]["binding"]["definition_digest"] =
        script["definition_digest"].clone();
    report["diff"]["revisions"][0] = script;
    reject_review(&f, &report, "tool kind")?;
    Ok(())
}

#[test]
fn old_versions_keep_known_account_destinations_across_rotations() -> TestResult {
    let (f, mut report) = unknown_status_version()?;
    // The local pin for jobs is at version 2. A previous version for the
    // same upstream is fine even when jobs is absent from both editions.
    let id = f.read(PREPARED)?["entries"][0]["pins"]["account"]["account_id"].clone();
    report["diff"]["bindings"][0]["before"]["account"] =
        json!({"account_id":id, "secret_version":1});
    let old = &mut report["diff"]["revisions"][0];
    old["account_id"] = id;
    old["details"]["account_mode"] = json!("shared_account");
    check_review(
        &f,
        &report,
        &[(
            "/details/upstream_id",
            json!(efferian_protocol::UpstreamId::new()),
        )],
    )
}

#[test]
fn old_versions_keep_the_method_bound_to_a_known_contract() -> TestResult {
    let (f, report) = unknown_status_version()?;
    check_review(&f, &report, &[("/details/tool_name", json!("jobs"))])
}

#[test]
fn publish_checks_the_reported_coverage_against_the_staged_nodes() -> TestResult {
    let f = Files::new(&["summary"])?;
    let prepared = f.prepare()?;
    fs::write(f.path(PROFILE), YAML)?;
    let plan = review(&f, &prepared["entries"][0])?;
    let (output, _) = f.profile_plan(
        vec![f.hub.info()?, Reply::json("200 OK", &plan)?],
        Stdio::piped(),
        "json",
    )?;
    require_success(&output)?;
    let other = NodeId::new();
    let group = |node, names| {
        json!({
            "target":{"kind":"node","node_id":node},
            "before":names, "after":names, "changed":[],
            "grants":[{"grant_id":GrantId::new(),"principal_id":PrincipalId::new_user(),
                "capability":"discover", "selector":{"kind":"follow"},"stays_active":true}]
        })
    };
    let both = json!(["daily", "jobs"]);
    for (node, names, matches) in [
        (other, both.clone(), false),
        (f.node, json!([]), false),
        (other, json!([]), true),
        (f.node, both, true),
    ] {
        let result = json!({
            "slug":"reports","profile_id":ProfileId::new(),"edition_id":EditionId::new(),
            "hub_id":f.hub.hub_id,"history_id":f.hub.history_id,"version":1,"access_revision":7,
            "outcome":"unchanged","impact":[group(node, names)],
        });
        let (output, requests) = f.publish(vec![f.hub.info()?, Reply::json("200 OK", &result)?])?;
        check_preflight(&f.hub, &requests);
        assert_eq!(output.status.success(), matches, "{}", stderr(&output));
        if !matches {
            assert!(output.stdout.is_empty());
            assert!(stderr(&output).contains("Retry only with the same"));
        }
    }
    Ok(())
}

#[test]
fn an_uncertain_publication_retries_only_the_reviewed_request_without_a_fresh_plan() -> TestResult {
    let f = Files::new(&["other", "summary"])?;
    let release = f.reviewed()?;
    let digest = release["publication_digest"]
        .as_str()
        .ok_or("missing digest")?;
    let mut result = json!({
        "slug":"reports","profile_id":ProfileId::new(),"edition_id":EditionId::new(),
        "hub_id":f.hub.hub_id,"history_id":f.hub.history_id,"version":1,"access_revision":7,
        "outcome":"created","impact":[],
    });
    // Replace the file during the preflight. The CLI must submit the single
    // snapshot it verified before starting the first request.
    let path = f.path(RELEASE);
    let (output, requests) = f.publish(vec![
        f.hub.info()?.before_write(move || fs::write(path, "{}")),
        Reply::json("201 Created", &result)?.interrupted(),
    ])?;
    assert!(!output.status.success());
    assert!(stderr(&output).contains("Retry only with the same"));
    assert!(stderr(&output).contains(digest));
    check_preflight(&f.hub, &requests);
    assert_eq!(requests[1].url.path(), "/v1/profiles/reports/publish");
    assert_eq!(requests[1].json()?, release["publication"]);

    f.write(RELEASE, &release)?;
    result["outcome"] = json!("unchanged");
    let (output, retried) = f.publish(vec![f.hub.info()?, Reply::json("200 OK", &result)?])?;
    require_success(&output)?;
    check_preflight(&f.hub, &retried);
    assert_eq!(requests[1].body, retried[1].body);
    result["publication_digest"] = json!(digest);
    assert_eq!(output_json(&output)?, result);

    let conflict = ProblemDetails::new(409, "revision_conflict", "Conflict", false, TraceId::new());
    let (output, requests) = f.publish(vec![
        f.hub.info()?,
        Reply::problem("409 Conflict", &conflict)?,
    ])?;
    assert!(!output.status.success());
    assert!(stderr(&output).contains("Review a new profile plan"));
    check_preflight(&f.hub, &requests);
    assert_eq!(f.read(RELEASE)?, release);
    Ok(())
}

#[test]
fn publish_checks_the_inputs_and_the_reviewed_composition_before_any_hub_request() -> TestResult {
    let f = Files::new(&["other", "summary"])?;
    let release = f.reviewed()?;
    let denied = || -> TestResult {
        let (output, requests) = f.publish(vec![])?;
        assert!(!output.status.success());
        assert!(requests.is_empty(), "{}", stderr(&output));
        assert!(!stderr(&output).contains("private-"));
        assert!(output.stdout.is_empty());
        Ok(())
    };
    for (pointer, value) in [
        ("/kind", json!("plan")),
        ("/contract_version", json!(1)),
        ("/prepared", json!("../review/plan.json")),
        ("/profile", json!(f.path(PROFILE))),
        ("/profile_digest", json!("0".repeat(64))),
        ("/prepared_digest", json!("0".repeat(64))),
        ("/publication/hub_id", json!(HubId::new())),
        ("/publication/history_id", json!(HistoryId::new())),
        ("/publication/access_revision", json!(8)),
        ("/publication_digest", json!("0".repeat(64))),
    ] {
        let mut bad = release.clone();
        *bad.pointer_mut(pointer).ok_or("missing field")? = value;
        f.write(RELEASE, &bad)?;
        denied()?;
    }
    let mut bad = release.clone();
    bad["publication"]["ordered_bindings"]
        .as_array_mut()
        .ok_or("missing bindings")?
        .reverse();
    bad["publication_digest"] = json!(canonical_json_sha256(&bad["publication"])?);
    f.write(RELEASE, &bad)?;
    denied()?;
    let mut bad = release.clone();
    bad["publication"]["ordered_bindings"][0]["description_override"] = Value::Null;
    f.write(RELEASE, &bad)?;
    denied()?;
    let repeated = release
        .to_string()
        .replacen('{', "{\"kind\":\"publication_plan\",", 1);
    fs::write(f.path(RELEASE), repeated)?;
    denied()?;
    f.write(RELEASE, &release)?;

    let prepared = f.read(PREPARED)?;
    let mut bad = prepared.clone();
    bad["entries"][0]["tool_version"] = json!(2);
    f.write(PREPARED, &bad)?;
    denied()?;
    bad.as_object_mut()
        .ok_or("missing prepared")?
        .remove("prepared_digest");
    bad["prepared_digest"] = json!(canonical_json_sha256(&bad)?);
    f.write(PREPARED, &bad)?;
    denied()?;
    f.write(PREPARED, &prepared)?;
    fs::write(f.path(PROFILE), format!("{YAML}# edited\n"))?;
    denied()?;
    fs::write(f.path(PROFILE), YAML)?;
    fs::write(f.path("inputs/other.json"), "{}")?;
    denied()?;
    Ok(())
}

#[test]
fn profile_plan_requires_bounded_named_bindings_and_successful_review_output() -> TestResult {
    let f = Files::new(&["other", "summary"])?;
    let prepared = f.prepare()?;
    for bindings in [
        "[]",
        "[{tool: missing, public_name: daily}]",
        "[{tool: summary, public_name: efferian_invoke}]",
        "[{tool: summary, public_name: daily, public_name: jobs}]",
        "[{tool: summary, public_name: daily}, {tool: summary, public_name: daily}]",
        "[{tool: summary, public_name: daily, execution_mode: async, inline_wait_ms: 0}]",
        "[{tool: summary, public_name: daily, inline_wait_ms: null}]",
        "[{tool: summary, public_name: daily, inline_wait_ms: 123.0}]",
        "[{tool: summary, public_name: daily, description_override: ' '}]",
        "[{tool: summary, public_name: daily, version: 1}]",
        "[[summary, daily, description, true, auto, 1]]",
    ] {
        fs::write(
            f.path(PROFILE),
            format!("slug: reports\ndiscovery_mode: full\nbindings: {bindings}\n",),
        )?;
        let (output, requests) = f.profile_plan(vec![], Stdio::piped(), "text")?;
        assert!(!output.status.success(), "{bindings}");
        assert!(requests.is_empty(), "{bindings}");
        assert!(!Path::new(&f.path(RELEASE)).exists());
    }
    fs::write(
        f.path(PROFILE),
        format!("{YAML}#{}", "a".repeat(MAX_API_BODY_BYTES)),
    )?;
    let (output, requests) = f.profile_plan(vec![], Stdio::piped(), "json")?;
    assert!(!output.status.success());
    assert!(requests.is_empty());
    assert!(stderr(&output).contains("262144"));

    fs::write(f.path(PROFILE), YAML)?;
    let response = review(&f, &prepared["entries"][1])?;

    let replies =
        || -> TestResult<_> { Ok(vec![f.hub.info()?, Reply::json("200 OK", &response)?]) };
    let (writer, reader) = UnixStream::pair()?;
    drop(reader);
    let (output, requests) =
        f.profile_plan(replies()?, Stdio::from(OwnedFd::from(writer)), "text")?;
    assert!(!output.status.success());
    check_preflight(&f.hub, &requests);
    assert!(!Path::new(&f.path(RELEASE)).exists());
    let (output, _) = f.profile_plan(replies()?, Stdio::piped(), "text")?;
    require_success(&output)?;
    let text = std::str::from_utf8(&output.stdout)?;
    for expected in [
        "publication_digest",
        "impact_scope",
        "daily",
        "jobs",
        "diff",
        "impact",
        "code_sha256",
    ] {
        assert!(text.contains(expected), "{expected}");
    }
    let bytes = fs::read(f.path(RELEASE))?;
    let (output, requests) = f.profile_plan(vec![], Stdio::piped(), "json")?;
    assert!(!output.status.success());
    assert!(requests.is_empty());
    assert_eq!(fs::read(f.path(RELEASE))?, bytes);
    Ok(())
}

#[test]
fn profile_plan_checks_the_binding_count_and_the_expanded_request_size_independently() -> TestResult
{
    use std::fmt::Write;

    let f = Files::new(&["summary"])?;
    f.prepare()?;
    let write_profile = |count, prefix: &str| -> TestResult {
        let mut yaml = String::from("slug: reports\ndiscovery_mode: full\nbindings:\n");
        for i in 0..count {
            writeln!(yaml, "  - {{tool: summary, public_name: {prefix}{i}}}")?;
        }
        assert!(yaml.len() < MAX_API_BODY_BYTES);
        fs::write(f.path(PROFILE), yaml)?;
        Ok(())
    };
    write_profile(MAX_PROFILE_BINDINGS, "n")?;
    let conflict = ProblemDetails::new(409, "revision_conflict", "Conflict", false, TraceId::new());
    let (output, requests) = f.profile_plan(
        vec![f.hub.info()?, Reply::problem("409 Conflict", &conflict)?],
        Stdio::piped(),
        "json",
    )?;
    assert!(!output.status.success());
    assert_eq!(requests.len(), 2, "{}", stderr(&output));
    let body = requests[1].json()?;
    assert_eq!(
        body["ordered_bindings"]
            .as_array()
            .ok_or("missing bindings")?
            .len(),
        MAX_PROFILE_BINDINGS
    );
    assert!(requests[1].body.len() <= MAX_API_BODY_BYTES);
    for (count, prefix, expected) in [
        (MAX_PROFILE_BINDINGS + 1, "n", "profile bindings"),
        (
            MAX_PROFILE_BINDINGS,
            "a-longer-public-name",
            "request exceeds",
        ),
    ] {
        write_profile(count, prefix)?;
        let (output, requests) = f.profile_plan(vec![], Stdio::piped(), "text")?;
        assert!(!output.status.success());
        assert!(requests.is_empty());
        assert!(stderr(&output).contains(expected), "{}", stderr(&output));
        assert!(!Path::new(&f.path(RELEASE)).exists());
    }
    Ok(())
}

#[test]
fn read_and_disable_use_typed_ids_without_falling_back_to_current_or_numeric_versions() -> TestResult
{
    let hub = Harness::new()?;
    let profile = ProfileId::new();
    let edition = EditionId::new();
    let profile_arg = profile.to_string();
    let edition_arg = edition.to_string();
    let state = json!({
        "hub_id":hub.hub_id,"history_id":hub.history_id,"slug":"reports","profile_id":profile,
        "active_edition_id":null,"disabled_at_ms":42,"access_revision":8,
        "last_edition_id":edition,"last_version":1,
        "edition":{
            "profile_id":profile,"edition_id":edition,"history_id":hub.history_id,
            "version":1,"published_by":hub.principal_id,"published_at_ms":20,
            "archive_expires_at_ms":2592000042i64,"discovery_mode":"full",
            "ordered_bindings":[{
                "public_name":"jobs","curated_featured":false,"execution_mode":"auto",
                "inline_wait_ms":15000,"tool_id":ToolId::new(),"tool_version":1,
                "definition_digest":"d".repeat(64),
            }],
            "dependencies":{"selected_upstreams":[],"static_accounts":[]},
        }
    });
    let args = [
        "profile",
        "disable",
        "reports",
        "--profile-id",
        &profile_arg,
        "--edition-id",
        &edition_arg,
        "--access-revision",
        "7",
        "-o",
        "json",
    ];
    let result = json!({
        "slug":"reports","hub_id":hub.hub_id,"history_id":hub.history_id,"profile_id":profile,
        "edition_id":edition,"access_revision":8,"disabled_at_ms":42,
    });
    let (output, requests) = hub.run(&args, vec![hub.info()?, Reply::json("200 OK", &result)?])?;
    require_success(&output)?;
    check_preflight(&hub, &requests);
    assert_eq!(requests[1].url.path(), "/v1/profiles/reports/disable");
    assert_eq!(
        requests[1].json()?,
        json!({
            "profile_id":profile,"edition_id":edition,"access_revision":7,
        })
    );
    assert_eq!(output_json(&output)?, result);

    let (output, requests) = hub.run(
        &[
            "profile",
            "get",
            "reports",
            "--edition-id",
            &edition_arg,
            "-o",
            "json",
        ],
        vec![hub.info()?, Reply::json("200 OK", &state)?],
    )?;
    require_success(&output)?;
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1].query()["edition_id"], edition_arg);
    assert_eq!(output_json(&output)?, state);

    for bad in [
        args[..7].to_vec(),
        vec!["profile", "get", "reports", "--edition-id", "1"],
        vec!["profile", "get", "reports", "--version", "1"],
        vec!["publish", "reports"],
        vec!["publish", "-f", "prepared.json"],
    ] {
        let (output, requests) = hub.run(&bad, vec![])?;
        assert!(!output.status.success());
        assert!(requests.is_empty());
    }
    Ok(())
}
