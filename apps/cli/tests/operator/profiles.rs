use std::os::{fd::OwnedFd, unix::net::UnixStream};

use efferian_protocol::{EditionId, MAX_PROFILE_BINDINGS, ProfileId, sha256_hex};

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
            "expected":{"kind":"absent"},"access_revision":7,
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
    // Non-empty node_ids on an upstream revision is rejected at the SDK contract layer
    // before CLI prepared-source comparison, leaving no output or release file.
    let mut with_node = report.clone();
    with_node["diff"]["revisions"][0]["node_ids"] = json!([NodeId::new()]);
    let (output, requests) = f.profile_plan(
        vec![f.hub.info()?, Reply::json("200 OK", &with_node)?],
        Stdio::piped(),
        "json",
    )?;
    check_preflight(&f.hub, &requests);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("profile plan revisions"),
        "{}",
        stderr(&output)
    );
    assert!(output.stdout.is_empty());
    assert!(!Path::new(&f.path(RELEASE)).exists());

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
    report["publication"]["expected"] = json!({
        "kind":"existing","profile_id":ProfileId::new(),"edition_id":EditionId::new()
    });
    report["diff"]["previous_mode"] = json!("curated");
    report["diff"]["bindings"][0]["before"] = status["diff"]["bindings"][0]["after"].clone();
    report["diff"]["revisions"] = json!([
        status["diff"]["revisions"][0],
        report["diff"]["revisions"][0]
    ]);
    Ok((f, report))
}

#[test]
fn removed_historical_revisions_do_not_require_local_source_while_selected_revisions_are_checked()
-> TestResult {
    let (f, mut report) = status_removal()?;
    for item in ["/diff/bindings/0/before/binding", "/diff/revisions/0"] {
        let binding = report.pointer_mut(item).ok_or("missing prior reference")?;
        binding["tool_version"] = json!(3);
        binding["definition_digest"] = json!("d".repeat(64));
    }
    report["diff"]["revisions"][0]["runtime_ms"] = json!(2000);
    // Selected revision at index 1 is still strictly checked against the prepared entry.
    let mut forged = report.clone();
    forged["diff"]["revisions"][1]["runtime_ms"] = json!(2000);
    let body = reject_review(&f, &forged, "selected runtime_ms")?;
    assert_eq!(body["dependencies"]["selected_upstreams"], json!([]));

    let (output, requests) = f.profile_plan(
        vec![f.hub.info()?, Reply::json("200 OK", &report)?],
        Stdio::piped(),
        "text",
    )?;
    require_success(&output)?;
    check_preflight(&f.hub, &requests);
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

    let pressure = ProblemDetails::new(
        503,
        "storage_pressure",
        "Service Unavailable",
        true,
        TraceId::new(),
    );
    let (output, requests) = f.publish(vec![
        f.hub.info()?,
        Reply::problem("503 Service Unavailable", &pressure)?,
    ])?;
    assert!(!output.status.success());
    assert!(stderr(&output).contains("Retry with the same plan after storage pressure clears."));
    check_preflight(&f.hub, &requests);

    // EPIPE while printing a confirmed publish must still report the edition ID
    // and publication digest on stderr so operators do not lose confirmation.
    let mut epipe_result = result.clone();
    epipe_result
        .as_object_mut()
        .ok_or("missing object")?
        .remove("publication_digest");
    let confirmed_edition = epipe_result["edition_id"]
        .as_str()
        .ok_or("missing edition_id")?
        .to_owned();
    let (writer, reader) = UnixStream::pair()?;
    drop(reader);
    let (output, requests) = f.hub.run_with_io(
        &[
            "publish",
            "-f",
            &f.path(PREPARED),
            "--plan",
            &f.path(RELEASE),
            "-o",
            "json",
        ],
        vec![f.hub.info()?, Reply::json("200 OK", &epipe_result)?],
        &[],
        Stdio::from(OwnedFd::from(writer)),
    )?;
    assert!(!output.status.success());
    assert!(stderr(&output).contains(&confirmed_edition));
    assert!(stderr(&output).contains(digest));
    check_preflight(&f.hub, &requests);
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
    for (bindings, expected_path) in [
        ("[]", None),
        ("[{tool: missing, public_name: daily}]", None),
        (
            "[{tool: summary, public_name: efferian_invoke}]",
            Some("/bindings/0/public_name:"),
        ),
        (
            "[{tool: summary, public_name: daily, public_name: jobs}]",
            None,
        ),
        (
            "[{tool: summary, public_name: daily}, {tool: summary, public_name: daily}]",
            Some("/bindings/1/public_name:"),
        ),
        (
            "[{tool: summary, public_name: daily, execution_mode: async, inline_wait_ms: 0}]",
            Some("/bindings/0/inline_wait_ms:"),
        ),
        (
            "[{tool: summary, public_name: daily, inline_wait_ms: null}]",
            None,
        ),
        (
            "[{tool: summary, public_name: daily, inline_wait_ms: 123.0}]",
            None,
        ),
        (
            "[{tool: summary, public_name: daily, description_override: ' '}]",
            Some("/bindings/0/description_override:"),
        ),
        ("[{tool: summary, public_name: daily, version: 1}]", None),
        ("[[summary, daily, description, true, auto, 1]]", None),
    ] {
        fs::write(
            f.path(PROFILE),
            format!("slug: reports\ndiscovery_mode: full\nbindings: {bindings}\n",),
        )?;
        let (output, requests) = f.profile_plan(vec![], Stdio::piped(), "text")?;
        assert!(!output.status.success(), "{bindings}");
        assert!(requests.is_empty(), "{bindings}");
        assert!(!Path::new(&f.path(RELEASE)).exists());
        let err = stderr(&output);
        assert!(!err.contains("/ordered_bindings"), "{bindings}: {err}");
        if let Some(expected_path) = expected_path {
            assert!(err.contains(expected_path), "{bindings}: {err}");
        }
    }

    // CLI stderr escapes C0/C1/DEL/bidi controls: on clap parse errors (exit 2)
    // clap strips C0 ANSI/BEL controls while leaving C1 (`\u{009b}`) and bidi
    // (`\u{202e}`) raw for `write_stderr_safe`; on offline `check -f` and
    // `profile plan` (exit 1) `sanitize_problem_text` + `write_stderr_safe`
    // escape all four controls.
    let bad_arg = "\x1b]0;pwn\x07\u{009b}31m\u{202e}x";
    let clap_out = std::process::Command::new(env!("CARGO_BIN_EXE_efferian"))
        .args(["profile", "get", "reports", "--edition-id", bad_arg])
        .output()?;
    assert_eq!(clap_out.status.code(), Some(2));
    let clap_err = stderr(&clap_out);
    assert!(
        !clap_err
            .chars()
            .any(|ch| ch != '\n' && (ch.is_control() || ch == '\u{202e}')),
        "{clap_err:?}"
    );
    assert!(clap_err.contains("\\u009b"), "{clap_err:?}");
    assert!(clap_err.contains("\\u202e"), "{clap_err:?}");

    let raw_key_yaml = "\"\\u001b]0;pwn\\u0007\\u009b31m\\u202ex\": \"{{x}}\"\n";
    let bad_yaml_path = f.path("bad-controls.yaml");
    fs::write(&bad_yaml_path, raw_key_yaml)?;
    let check_out = std::process::Command::new(env!("CARGO_BIN_EXE_efferian"))
        .args(["check", "-f", &bad_yaml_path])
        .output()?;
    assert_eq!(check_out.status.code(), Some(1));
    let check_err = stderr(&check_out);
    assert!(
        check_err.contains("templates are not supported"),
        "{check_err:?}"
    );
    for expected in ["\\u{1b}", "\\u{7}", "\\u{9b}", "\\u{202e}"] {
        assert!(check_err.contains(expected), "{check_err:?}");
    }
    assert!(
        !check_err
            .chars()
            .any(|ch| ch != '\n' && (ch.is_control() || ch == '\u{202e}')),
        "{check_err:?}"
    );

    fs::write(f.path(PROFILE), raw_key_yaml)?;
    let (plan_err_out, plan_err_reqs) = f.profile_plan(vec![], Stdio::piped(), "text")?;
    assert_eq!(plan_err_out.status.code(), Some(1));
    assert!(plan_err_reqs.is_empty());
    let plan_err = stderr(&plan_err_out);
    assert!(
        plan_err.contains("templates are not supported"),
        "{plan_err:?}"
    );
    for expected in ["\\u{1b}", "\\u{7}", "\\u{9b}", "\\u{202e}"] {
        assert!(plan_err.contains(expected), "{plan_err:?}");
    }
    assert!(
        !plan_err
            .chars()
            .any(|ch| ch != '\n' && (ch.is_control() || ch == '\u{202e}')),
        "{plan_err:?}"
    );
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

    // EPIPE while printing a confirmed disable must still report the profile
    // slug, edition ID, and new access_revision on stderr.
    let (writer, reader) = UnixStream::pair()?;
    drop(reader);
    let (output, requests) = hub.run_with_io(
        &args,
        vec![hub.info()?, Reply::json("200 OK", &result)?],
        &[],
        Stdio::from(OwnedFd::from(writer)),
    )?;
    assert!(!output.status.success());
    let disable_err = stderr(&output);
    assert!(disable_err.contains("confirmed disable"), "{disable_err:?}");
    assert!(disable_err.contains("reports"), "{disable_err:?}");
    assert!(disable_err.contains(&edition_arg), "{disable_err:?}");
    assert!(disable_err.contains("access_revision 8"), "{disable_err:?}");
    check_preflight(&hub, &requests);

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

#[test]
fn profile_plan_and_publish_reject_symlinks_and_surface_400_path_and_detail() -> TestResult {
    use std::os::unix::fs::symlink;

    let f = Files::new(&["other", "summary"])?;
    let _release = f.reviewed()?;

    // Symlinks on -f, --profile, and --plan must fail locally before any Hub request.
    let link_prepared = f.path("staged/link.json");
    let link_profile = f.path("inputs/link.yaml");
    let link_release = f.path("review/link.json");
    symlink(f.path(PREPARED), &link_prepared)?;
    symlink(f.path(PROFILE), &link_profile)?;
    symlink(f.path(RELEASE), &link_release)?;
    for (args, expected_err) in [
        (
            vec![
                "profile",
                "plan",
                "-f",
                &link_prepared,
                "--profile",
                &f.path(PROFILE),
                "--out",
                &f.path("review/out1.json"),
            ],
            "regular file",
        ),
        (
            vec![
                "profile",
                "plan",
                "-f",
                &f.path(PREPARED),
                "--profile",
                &link_profile,
                "--out",
                &f.path("review/out2.json"),
            ],
            "regular file",
        ),
        (
            vec!["publish", "-f", &link_prepared, "--plan", &f.path(RELEASE)],
            "different prepared file",
        ),
        (
            vec!["publish", "-f", &f.path(PREPARED), "--plan", &link_release],
            "regular file",
        ),
    ] {
        let (output, requests) = f.hub.run(&args, vec![])?;
        assert!(!output.status.success(), "{args:?}");
        assert!(requests.is_empty(), "{args:?}");
        assert!(
            stderr(&output).contains(expected_err),
            "expected {expected_err:?} for {args:?}, got {}",
            stderr(&output)
        );
    }

    // Replacing the referenced prepared file itself with a symlink after `profile plan`
    // must be rejected directly by `publish -f` via O_NOFOLLOW ("regular file").
    let backup_prepared = f.path("staged/backup.json");
    fs::rename(f.path(PREPARED), &backup_prepared)?;
    symlink(&backup_prepared, f.path(PREPARED))?;
    let (output, requests) = f.hub.run(
        &[
            "publish",
            "-f",
            &f.path(PREPARED),
            "--plan",
            &f.path(RELEASE),
        ],
        vec![],
    )?;
    assert!(!output.status.success());
    assert!(requests.is_empty());
    assert!(
        stderr(&output).contains("regular file"),
        "{}",
        stderr(&output)
    );
    fs::remove_file(f.path(PREPARED))?;
    fs::rename(&backup_prepared, f.path(PREPARED))?;

    // Invalid profile slug on `profile disable` must fail locally before any Hub request.
    let (output, requests) = f.hub.run(
        &[
            "profile",
            "disable",
            "INVALID!",
            "--profile-id",
            &ProfileId::new().to_string(),
            "--edition-id",
            &EditionId::new().to_string(),
            "--access-revision",
            "0",
        ],
        vec![],
    )?;
    assert!(!output.status.success());
    assert!(requests.is_empty());

    // Server 400 validation path and detail must surface in both `profile plan` and `publish`.
    let mut plan_err =
        ProblemDetails::new(400, "invalid_input", "Bad Request", false, TraceId::new())
            .with_detail("invalid binding name");
    plan_err
        .extensions
        .insert("path".into(), json!("/ordered_bindings/0/public_name"));
    let (output, requests) = f.hub.run(
        &[
            "profile",
            "plan",
            "-f",
            &f.path(PREPARED),
            "--profile",
            &f.path(PROFILE),
            "--out",
            &f.path("review/out3.json"),
        ],
        vec![f.hub.info()?, Reply::problem("400 Bad Request", &plan_err)?],
    )?;
    assert!(!output.status.success());
    assert_eq!(requests.len(), 2);
    assert!(
        stderr(&output).contains("/ordered_bindings/0/public_name: invalid binding name"),
        "{}",
        stderr(&output)
    );

    let mut pub_err =
        ProblemDetails::new(400, "invalid_input", "Bad Request", false, TraceId::new())
            .with_detail("slug does not match route");
    pub_err.extensions.insert("path".into(), json!("/slug"));
    let (output, requests) = f.publish(vec![
        f.hub.info()?,
        Reply::problem("400 Bad Request", &pub_err)?,
    ])?;
    assert!(!output.status.success());
    assert_eq!(requests.len(), 2);
    assert!(
        stderr(&output).contains("/slug: slug does not match route"),
        "{}",
        stderr(&output)
    );
    Ok(())
}
