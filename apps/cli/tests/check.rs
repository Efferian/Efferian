use std::{
    error::Error,
    fs,
    path::PathBuf,
    process::{Command, Output},
};

use efferian_protocol::{NodeId, sha256_hex};
use serde_json::{Value, json};
use uuid::Uuid;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

struct Fixture {
    dir: PathBuf,
    node: NodeId,
}

impl Fixture {
    fn new() -> TestResult<Self> {
        let dir = std::env::temp_dir().join(format!("efferian-check-{}", Uuid::now_v7()));
        fs::create_dir_all(dir.join("ops"))?;
        let fixture = Self {
            dir,
            node: NodeId::new(),
        };
        fixture.deployment("program: echo\n  work: /absent")?;
        fixture.file("ops/input.json", r#"{"type":"object"}"#)?;
        fixture.file("ops/example.json", "{}")?;
        fixture.operation("command: {program: program, cwd: work, io: text}")?;
        Ok(fixture)
    }

    fn file(&self, name: &str, data: impl AsRef<[u8]>) -> TestResult {
        fs::write(self.dir.join(name), data)?;
        Ok(())
    }

    fn deployment(&self, bindings: &str) -> TestResult {
        self.file(
            "deploy.yaml",
            format!(
                "operations: [ops/tool.yaml]\nnode_ids: [{}]\nbindings:\n  {bindings}\n",
                self.node
            ),
        )
    }

    fn operation(&self, fields: &str) -> TestResult {
        self.file("ops/tool.yaml", format!(
            "name: example\ndescription: Check only\ninput: input.json\nexample: example.json\nruntime_ms: 1000\nmax_output_bytes: 4096\n{fields}\n"
        ))
    }

    fn run(&self) -> TestResult<Output> {
        Ok(Command::new(env!("CARGO_BIN_EXE_efferian"))
            .env_clear()
            .args(["check", "-o", "json", "-f"])
            .arg(self.dir.join("deploy.yaml"))
            .output()?)
    }

    fn success(&self) -> TestResult<Value> {
        let output = self.run()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stderr.is_empty());
        Ok(serde_json::from_slice(&output.stdout)?)
    }

    fn error(&self, expected: &str) -> TestResult<String> {
        let output = self.run()?;
        assert!(
            !output.status.success(),
            "accepted invalid input, expected {expected}"
        );
        assert!(output.stdout.is_empty());
        let message = String::from_utf8(output.stderr)?;
        assert!(
            message.contains(expected),
            "expected {expected:?} in {message:?}"
        );
        Ok(message)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn nested_files_and_remote_paths_work_without_configuration_or_execution() -> TestResult {
    let f = Fixture::new()?;
    f.deployment("runtime: /missing/python\n  work: /other/work\n  reader: report-user")?;
    f.operation(
        "script: {file: script.py, interpreter: runtime, cwd: work, io: json}\naccount: reader\nenv: {REPORT_TOKEN: {kind: secret, key: token}}",
    )?;
    let code = "raise Exception('private code')\r\n";
    f.file("ops/script.py", code)?;
    f.file(
        "ops/example.json",
        r#"{"nested":{"list":["private example"]}}"#,
    )?;
    let result = f.success()?;
    let task = &result["operations"][0];
    assert_eq!(task["slug"], "example");
    assert_eq!(task["account"], "report-user");
    assert_eq!(
        task["selector"],
        json!({"kind":"fixed","node_ids":[f.node]})
    );
    assert_eq!(
        task["summary"],
        json!({
            "kind":"managed", "action": {
                "kind":"script","io":"json","cwd":"/other/work","interpreter":"/missing/python",
                "code_sha256":sha256_hex(code.as_bytes()),
            },
            "runtime_ms":1000,"max_output_bytes":4096,"stdout_bytes":3072,"stderr_bytes":1024
        })
    );
    assert!(!result.to_string().contains("private"));
    assert!(!result.to_string().contains("REPORT_TOKEN"));
    assert!(
        result["deferred_checks"]
            .as_array()
            .ok_or("checks")?
            .contains(&json!("shared_account"))
    );
    Ok(())
}

#[test]
fn check_agrees_with_the_hub_on_binding_schema_and_example_paths() -> TestResult {
    let f = Fixture::new()?;
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("../../../tests/tool_validation.json"))?;
    for case in cases {
        let slug = case["name"].as_str().ok_or("missing name")?;
        let mut action = case["spec"].as_object().ok_or("missing spec")?.clone();
        let kind = action.remove("kind").ok_or("no kind")?;
        let mut op = json!({
            "name":slug, "description":"Validation", "input":"input.json", "example":"example.json",
            "runtime_ms":1000, "max_output_bytes":4096,
        });
        if let Some(env) = action.remove("env") {
            op["env"] = env;
        }
        if let Some(code) = action.remove("code") {
            f.file("ops/code.sh", code.as_str().ok_or("bad code")?)?;
            action.insert("file".into(), json!("code.sh"));
        }
        let mut deployment =
            json!({"operations":["ops/tool.yaml"],"node_ids":[f.node],"bindings":{}});
        for key in [
            "program",
            "interpreter",
            "cwd",
            "base_url",
            "host",
            "user",
            "identity_file",
            "known_hosts_file",
        ] {
            if let Some(value) = action.get_mut(key) {
                deployment["bindings"][key] = std::mem::replace(value, json!(key));
            }
        }
        op[kind.as_str().ok_or("bad kind")?] = Value::Object(action);
        f.file("deploy.yaml", serde_json::to_vec(&deployment)?)?;
        f.file("ops/tool.yaml", serde_json::to_vec(&op)?)?;
        f.file("ops/input.json", serde_json::to_vec(&case["schema"])?)?;
        f.file("ops/example.json", serde_json::to_vec(&case["example"])?)?;
        if let Some(path) = case["error"].as_str() {
            assert!(f.error(&format!("{path}:"))?.contains(slug));
        } else {
            assert_eq!(f.success()?["operations"][0]["slug"], slug);
        }
    }
    Ok(())
}

#[test]
fn rejects_ambiguous_yaml_and_displaced_forms() -> TestResult {
    let f = Fixture::new()?;
    let command = "command: {program: program, cwd: work, io: text}";
    for field in [
        "unknown: true",
        "name: example",
        "env: {DUP: {kind: literal, value: abc}, DUP: {kind: literal, value: def}}",
        "annotations: &unused {}",
        "annotations: *missing",
        "annotations: {<<: {title: title}}",
        "annotations: {title: !custom title}",
        "annotations: {title: '${VARIABLE}'}",
        "annotations: {title: '{{ title }}'}",
        "annotations: {other: true}",
        "annotations: null",
        "account: null",
        "selector: null",
        "command: {program: program, cwd: work, io: text}",
        "http: {method: GET, base_url: program, path_segments: []}",
        "env: {ARG: {kind: arg, name: sku}}",
        "env: {VALUE: {kind: secret, key: token}}",
        "---\nname: another",
        "---",
    ] {
        f.operation(&format!("{command}\n{field}"))?;
        f.error("/")?;
    }
    for action in [
        "",
        "command: null",
        "command: [program, text, [], work]",
        "command: {program: program, cwd: work}",
        "command: {program: program, cwd: work, io: json, args: [{kind: literal, value: a}]}",
        "command: {program: program, cwd: work, io: text, args: [{kind: secret, key: token}]}",
        "command: {program: program, cwd: work, io: text, env: {}}",
        "command: {program: /bin/echo, cwd: work, io: text}",
        "command: {program: program, cwd: /work, io: text}",
        "script: {interpreter: program, cwd: work, file: example.json}",
        "upstream_ref: {name: discovery}",
    ] {
        f.operation(action)?;
        f.error("/")?;
    }
    Ok(())
}

#[test]
fn checks_example_values_without_echoing_them() -> TestResult {
    let f = Fixture::new()?;
    f.file(
        "ops/input.json",
        r#"{"type":"object","properties":{"sku":{"type":"string"}},"required":["sku"]}"#,
    )?;
    f.operation(
        "command: {program: program, cwd: work, io: text, args: [{kind: arg, name: sku}]}",
    )?;
    f.file("ops/example.json", br#"{"sku":"private\u0000example"}"#)?;
    assert!(!f.error("/spec/args/0")?.contains("private"));
    f.file("ops/example.json", br#"{"sku":{"hidden":"private"}}"#)?;
    assert!(!f.error("/candidate/example/sku")?.contains("private"));
    f.file(
        "ops/example.json",
        br#"{"sku":"private","nested":{"k":1,"k":2}}"#,
    )?;
    assert!(!f.error("/candidate/example")?.contains("private"));
    f.file(
        "ops/input.json",
        br#"{"type":"object","properties":{"sku":{"type":"integer","type":"string"}}}"#,
    )?;
    f.file("ops/example.json", br#"{"sku":"valid"}"#)?;
    f.error("/candidate/definition/input_schema")?;
    Ok(())
}

#[test]
fn rejects_missing_or_inconsistent_targets_and_duplicate_operations() -> TestResult {
    let f = Fixture::new()?;
    let fields = "command: {program: program, cwd: work, io: text}";
    let bindings = "bindings: {program: echo, work: /absent}";
    f.operation(&format!(
        "{fields}\nselector: {{kind: fixed, node_ids: [{}]}}",
        NodeId::new()
    ))?;
    f.error("/node_ids")?;
    f.file(
        "deploy.yaml",
        format!("operations: [ops/tool.yaml]\n{bindings}"),
    )?;
    f.operation(fields)?;
    f.error("/selector")?;
    f.operation(&format!("{fields}\nselector: {{kind: tag, tag: workers}}"))?;
    assert_eq!(f.success()?["operations"][0]["selector"]["tag"], "workers");
    f.file(
        "deploy.yaml",
        format!("operations: [ops/tool.yaml, ops/tool.yaml]\n{bindings}"),
    )?;
    f.error("/operations/1/name")?;
    f.file(
        "deploy.yaml",
        format!(
            "operations: [ops/tool.yaml]\nnode_ids: [{0}, {0}]\n{bindings}",
            f.node
        ),
    )?;
    f.error("/node_ids")?;
    f.file(
        "deploy.yaml",
        format!("operations: [ops/tool.yaml]\nnode_ids: []\n{bindings}"),
    )?;
    f.error("/node_ids")?;
    Ok(())
}

#[test]
fn limits_files_depth_and_the_encoded_request_independently() -> TestResult {
    let f = Fixture::new()?;
    const LIMIT: usize = 256 * 1024;
    let nested = |n| format!(r#"{{"x":{}0{}}}"#, "[".repeat(n), "]".repeat(n));
    f.file("ops/example.json", nested(63))?;
    f.success()?;
    f.file("ops/example.json", nested(64))?;
    f.error("/candidate/example")?;
    f.file("ops/example.json", format!("{{}}{}", " ".repeat(LIMIT - 2)))?;
    f.success()?;
    f.file("ops/example.json", format!("{{}}{}", " ".repeat(LIMIT - 1)))?;
    f.error("262144")?;
    f.file(
        "ops/example.json",
        serde_json::to_vec(&json!({"v":"a".repeat(LIMIT-16)}))?,
    )?;
    f.error("plan request")?;
    fs::remove_file(f.dir.join("ops/example.json"))?;
    f.error("/candidate/example")?;
    fs::create_dir(f.dir.join("ops/example.json"))?;
    f.error("regular file")?;
    Ok(())
}

fn repeated_operations(f: &Fixture, count: usize, work: &str) -> TestResult {
    let fields = fs::read_to_string(f.dir.join("ops/tool.yaml"))?;
    let mut files = Vec::new();
    for index in 0..count {
        let path = format!("ops/{index}.yaml");
        f.file(
            &path,
            fields.replace("name: example", &format!("name: op{index}")),
        )?;
        files.push(path);
    }
    f.file(
        "deploy.yaml",
        serde_json::to_vec(&json!({
            "operations": files, "bindings": {"program":"echo","work":work}, "node_ids":[f.node]
        }))?,
    )
}

#[test]
fn aggregate_read_limit_charges_every_reference_even_to_the_same_example() -> TestResult {
    let f = Fixture::new()?;
    f.file(
        "ops/example.json",
        format!("{{}}{}", " ".repeat(256 * 1024 - 2)),
    )?;
    repeated_operations(&f, 64, "/work")?;
    assert!(f.error("/candidate/example")?.contains("op63"));
    Ok(())
}

#[test]
fn repeated_binding_expansion_stops_when_the_summaries_alone_exceed_the_file_budget() -> TestResult
{
    let f = Fixture::new()?;
    repeated_operations(&f, 86, &format!("/{}", "x".repeat(192 * 1024)))?;
    assert!(
        f.error("deployment summaries exceed")?
            .contains("/operations/85")
    );
    Ok(())
}

#[test]
fn yaml_depth_counts_container_nodes_and_literal_json_is_preserved() -> TestResult {
    let f = Fixture::new()?;
    f.deployment("api: https://example.com")?;
    let fields = |depth| {
        format!(
            "http:\n  method: POST\n  base_url: api\n  path_segments: []\n  body:\n    kind: literal_json\n    value: {}null{}",
            "[".repeat(depth),
            "]".repeat(depth)
        )
    };
    // `literal_json.value` allows the full 64-container JSON depth, matching the Hub API.
    f.operation(&fields(64))?;
    f.success()?;
    f.operation(&fields(65))?;
    f.error("YAML")?;
    Ok(())
}

#[test]
fn ssh_identity_source_is_exclusive_and_the_account_is_an_unresolved_slug() -> TestResult {
    let f = Fixture::new()?;
    f.deployment("server: example.com\n  login: worker\n  known: /etc/hosts\n  id: /keys/id\n  sshkey: read-only")?;
    let ssh = "ssh:\n  host: server\n  user: login\n  port: 22\n  command: echo\n  known_hosts_file: known";
    f.operation(ssh)?;
    f.error("/spec/identity_file")?;
    f.operation(&format!("{ssh}\n  identity_file: id\naccount: sshkey"))?;
    f.error("/spec/identity_file")?;
    f.operation(&format!(
        "{ssh}\n  identity_file: id\n  args: [{{kind: literal, value: private-argument}}]"
    ))?;
    let output = f.success()?;
    let action = &output["operations"][0]["summary"]["action"];
    assert_eq!(action["identity_file"], "/keys/id");
    assert_eq!(action["host"], "example.com");
    assert_eq!(action["command"], "echo");
    assert!(!output.to_string().contains("private-argument"));
    f.operation(&format!("{ssh}\naccount: sshkey"))?;
    let output = f.success()?;
    assert_eq!(output["operations"][0]["account"], "read-only");
    assert!(
        output["operations"][0]["summary"]["action"]
            .get("identity_file")
            .is_none()
    );
    Ok(())
}

#[test]
fn offline_plan_sizing_includes_the_candidate_envelope_at_the_last_byte() -> TestResult {
    let f = Fixture::new()?;
    let request = json!({
        "candidate":{
            "kind":"managed",
            "definition":{
                "description":"Check only",
                "input_schema":{"type":"object"},
                "spec":{
                    "kind":"command","program":"echo","cwd":"/absent","args":[],
                    "env":{},"io":"text","runtime_ms":1000,"max_output_bytes":4096,
                    "target_selector":{"kind":"fixed","node_ids":[f.node]}
                }
            },
            "example":{"v":""}
        }
    });
    let maximum = 256 * 1024 - serde_json::to_vec(&request)?.len();
    for length in [maximum - 1, maximum, maximum + 1] {
        f.file(
            "ops/example.json",
            serde_json::to_vec(&json!({"v":"x".repeat(length)}))?,
        )?;
        if length > maximum {
            f.error("plan request")?;
        } else {
            f.success()?;
        }
    }
    Ok(())
}

#[test]
fn relative_regular_files_reject_symlinks_absolute_paths_and_keep_parent_reuse() -> TestResult {
    use std::os::unix::fs::symlink;

    let f = Fixture::new()?;
    let outside = f.dir.join("outside.txt");
    fs::write(&outside, "secret-outside")?;
    let abs = outside.display().to_string();

    // Absolute paths are rejected for operations, schema, example and script.
    f.file(
        "deploy.yaml",
        format!(
            "operations: [{abs}]\nnode_ids: [{}]\nbindings:\n  echo: echo\n  work: /absent\n",
            f.node
        ),
    )?;
    f.error("relative file path")?;

    f.deployment("py: /usr/bin/python3\n  work: /absent")?;
    f.operation(&format!(
        "script:\n  file: {abs}\n  interpreter: py\n  cwd: work\n  io: json"
    ))?;
    f.error("relative file path")?;

    // Symlinks are rejected for script, schema, example, operation, deployment
    // and intermediate directory components in relative bundle paths.
    symlink(&outside, f.dir.join("ops/sym.py"))?;
    f.operation("script:\n  file: ./sym.py\n  interpreter: py\n  cwd: work\n  io: json")?;
    f.error("regular file")?;

    let outside_dir = f.dir.join("outside_dir");
    fs::create_dir_all(&outside_dir)?;
    fs::write(outside_dir.join("secret.py"), "print('hi')\n")?;
    fs::write(
        outside_dir.join("ext.yaml"),
        "name: ext\ndescription: Ext\ninput: ./schema.json\nexample: ./example.json\ncommand:\n  program: echo\n  cwd: work\n  io: text\nruntime_ms: 1000\nmax_output_bytes: 1024\n",
    )?;
    fs::write(outside_dir.join("schema.json"), r#"{"type":"object"}"#)?;
    fs::write(outside_dir.join("example.json"), "{}")?;
    symlink(&outside_dir, f.dir.join("ops/link_dir"))?;
    f.operation(
        "script:\n  file: ./link_dir/secret.py\n  interpreter: py\n  cwd: work\n  io: json",
    )?;
    f.error("regular file")?;

    f.file(
        "deploy.yaml",
        format!(
            "operations: [./ops/link_dir/ext.yaml]\nnode_ids: [{}]\nbindings:\n  echo: echo\n  work: /srv\n",
            f.node
        ),
    )?;
    f.error("regular file")?;
    f.deployment("echo: echo\n  py: /usr/bin/python3\n  work: /absent")?;
    f.operation("command:\n  program: echo\n  cwd: work\n  io: text")?;

    let sym_deploy = f.dir.join("sym-deploy.yaml");
    symlink(f.dir.join("deploy.yaml"), &sym_deploy)?;
    let output = Command::new(env!("CARGO_BIN_EXE_efferian"))
        .env_clear()
        .args(["check", "-f"])
        .arg(&sym_deploy)
        .output()?;
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("regular file"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Relative parent reuse (e.g. deploy-a/deploy.yaml -> ../shared/op.yaml) works.
    fs::create_dir_all(f.dir.join("shared"))?;
    fs::create_dir_all(f.dir.join("deploy-a"))?;
    f.file(
        "shared/op.yaml",
        "name: reuse\ndescription: Shared op\ninput: ./schema.json\nexample: ./example.json\ncommand:\n  program: echo\n  cwd: work\n  io: text\nruntime_ms: 1000\nmax_output_bytes: 1024\n",
    )?;
    f.file("shared/schema.json", r#"{"type":"object"}"#)?;
    f.file("shared/example.json", "{}")?;
    f.file(
        "deploy-a/deploy.yaml",
        format!(
            "operations: [../shared/op.yaml]\nnode_ids: [{}]\nbindings:\n  echo: echo\n  work: /srv/a\n",
            f.node
        ),
    )?;
    let output = Command::new(env!("CARGO_BIN_EXE_efferian"))
        .env_clear()
        .args(["check", "-o", "json", "-f"])
        .arg(f.dir.join("deploy-a/deploy.yaml"))
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[test]
fn yaml_rejects_numeric_string_duplicate_keys_null_annotations_and_formats_rfc6901_pointers()
-> TestResult {
    let f = Fixture::new()?;
    // Numeric and quoted string keys that collapse to the same key must fail.
    f.file(
        "deploy.yaml",
        format!(
            "operations: [./ops/tool.yaml]\nnode_ids: [{}]\nbindings:\n  123: /first\n  \"123\": /second\n  echo: echo\n",
            f.node
        ),
    )?;
    f.error("YAML")?;

    // Sequence errors must use RFC 6901 `/0` rather than `/[0]`.
    f.file(
        "deploy.yaml",
        "operations: [./ops/tool.yaml]\nnode_ids: [not-a-node]\nbindings:\n  echo: echo\n  work: /absent\n",
    )?;
    let err = f.error("/node_ids/0")?;
    assert!(!err.contains("/[0]"), "{err}");

    // Explicit null inside annotations must be rejected.
    f.deployment("echo: echo\n  work: /absent")?;
    f.operation("annotations:\n  title: null\ncommand:\n  program: echo\n  cwd: work\n  io: text")?;
    f.error("invalid operation field")?;

    // Missing required field appends the field name to the pointer.
    f.operation("command:\n  program: echo\n  cwd: work")?;
    f.error("/command/io")?;

    // Nested strict_enum! deserialization errors preserve exact paths.
    f.operation(
        "selector:\n  kind: fixed\n  node_ids: [bad-node]\ncommand:\n  program: echo\n  cwd: work\n  io: text",
    )?;
    f.error("/selector/node_ids/0")?;
    f.operation(
        "command:\n  program: echo\n  cwd: work\n  io: text\n  args: [{kind: arg, name: 123}]",
    )?;
    f.error("/command/args/0/name")?;

    // Apostrophe keys in JSON Pointer are preserved verbatim (not escape_debug backslash-escaped).
    f.file(
        "ops/input.json",
        r#"{"type":"object","properties":{"book's key":{"type":"string"}},"required":["book's key"]}"#,
    )?;
    f.file("ops/example.json", r#"{"book's key": 123}"#)?;
    f.operation("command:\n  program: echo\n  cwd: work\n  io: text")?;
    let err = f.error("/candidate/example/book's key")?;
    assert!(!err.contains(r"book\'s key"), "{err}");

    // Lossy YAML numbers and all YAML tags/%TAG directives in literal_json must fail offline check.
    f.file("ops/input.json", r#"{"type":"object"}"#)?;
    f.file("ops/example.json", "{}")?;
    f.deployment("api: https://example.com")?;
    for bad_yaml in [
        "n: 18446744073709551617",
        "n: 1e-500",
        "n: 9007199254740993.0",
        "n: 009007199254740993.0",
        "n: 0x10000000000000000",
        "n: -0x8000000000000001",
        "n: 0o2000000000000000000000",
        "n: -0o1000000000000000000001",
        "n: 0b10000000000000000000000000000000000000000000000000000000000000000",
        "n: -0b1000000000000000000000000000000000000000000000000000000000000001",
        "n: !!float 9007199254740993",
        "n: !!float |\n        1e-500",
        "n: !!float # c\n        \"1e-500\"",
        "n: !<tag:yaml.org,2002:float> \"1e-500\"",
    ] {
        f.operation(&format!(
            "http:\n  method: POST\n  base_url: api\n  path_segments: []\n  body:\n    kind: literal_json\n    value:\n      {bad_yaml}"
        ))?;
        f.error("YAML")?;
    }
    // Leading-zero, underscored, uppercase-radix, and quoted strings remain
    // valid strings without rounding, while in-range lowercase radix ints pass.
    f.operation(
        "http:\n  method: POST\n  base_url: api\n  path_segments: []\n  body:\n    kind: literal_json\n    value:\n      lead: 09007199254740993\n      under: 9007_199254740993.0\n      under_hex: 0x1_0000_0000_0000_0000\n      upper_hex: 0X10000000000000000\n      quoted_hex: \"0x10000000000000000\"\n      u64_hex: 0xffffffffffffffff\n      i64_hex: -0x8000000000000000\n      u64_oct: 0o1777777777777777777777\n      u8_bin: 0b11111111",
    )?;
    f.success()?;

    // Float zeros are rejected on integer operation fields (`max_output_bytes`);
    // `literal_json` zero canonicalization is asserted directly in `source::yaml`.
    for float_zero in ["0.0", "-0.0"] {
        f.file(
            "ops/tool.yaml",
            format!(
                "name: example\ndescription: Check only\ninput: input.json\nexample: example.json\nruntime_ms: 1000\nmax_output_bytes: {float_zero}\nhttp:\n  method: POST\n  base_url: api\n  path_segments: []\n"
            ),
        )?;
        f.error("/max_output_bytes")?;
    }
    // Reject trailing `/.` on `cwd` (Command and Script) matching Node policy.
    for bad_cwd in ["/absent/.", "/absent/./", "/absent/.///"] {
        f.deployment(&format!("echo: echo\n  work: {bad_cwd}"))?;
        f.operation("command:\n  program: echo\n  cwd: work\n  io: text")?;
        f.error("/candidate/definition/spec/cwd:")?;
    }

    // RejectTagMap unknown tag & unknown field paths in CLI YAML.
    f.deployment("echo: echo\n  work: /absent")?;
    f.operation("command:\n  program: echo\n  cwd: work\n  io: text\n  args: [{kind: bogus}]")?;
    f.error("/command/args/0/kind")?;
    f.operation(
        "command:\n  program: echo\n  cwd: work\n  io: text\n  args: [{kind: literal, value: a, extra: 1}]",
    )?;
    f.error("/command/args/0/extra")?;
    f.operation(
        "env:\n  FOO: {kind: literal, value: a, extra: 1}\ncommand:\n  program: echo\n  cwd: work\n  io: text",
    )?;
    f.error("/env/FOO/extra")?;

    // Referenced definitions bad regex (pointer & anchor), legacy `dependencies`,
    // and x-ext invalid meta-schema fail CLI check.
    f.operation("command:\n  program: echo\n  cwd: work\n  io: text")?;
    f.file(
        "ops/input.json",
        r##"{"type":"object","definitions":{"bad":{"type":"string","pattern":"["}},"then":{"$ref":"#/definitions/bad"}}"##,
    )?;
    f.error("/candidate/definition/input_schema/then/$ref:")?;
    f.file(
        "ops/input.json",
        r##"{"type":"object","definitions":{"bad":{"$anchor":"item","type":"string","pattern":"["}},"then":{"$ref":"#item"}}"##,
    )?;
    f.error("/candidate/definition/input_schema/then/$ref:")?;
    f.file(
        "ops/input.json",
        r##"{"type":"object","dependencies":{"a":{"type":"object"}}}"##,
    )?;
    f.error("/candidate/definition/input_schema/dependencies:")?;
    f.file(
        "ops/input.json",
        r##"{"type":"object","x-ext":{"bad":{"required":42}},"$defs":{"u":{"$ref":"#/x-ext/bad"}}}"##,
    )?;
    f.error("/candidate/definition/input_schema/$defs/u/$ref:")?;

    // Strict JSON inner pointers on lossy numbers and duplicate object keys match Hub.
    f.file(
        "ops/input.json",
        r#"{"type":"object","properties":{"a/~":{"multipleOf":0.1234567890123456789}}}"#,
    )?;
    f.error("/candidate/definition/input_schema/properties/a~1~0/multipleOf:")?;
    f.file(
        "ops/input.json",
        r#"{"type":"object","properties":{"a":{"type":"string"},"a":{"type":"number"}}}"#,
    )?;
    f.error("/candidate/definition/input_schema/properties:")?;

    // DFA-explosion (forward & reverse), inline flags, and oversized regexes
    // (pattern and patternProperties) fail CLI check.
    f.file(
        "ops/input.json",
        r#"{"type":"object","properties":{"s":{"type":"string","pattern":"a[ab]{138}c"}}}"#,
    )?;
    f.error("/candidate/definition/input_schema/properties/s/pattern:")?;
    f.file(
        "ops/input.json",
        r#"{"type":"object","properties":{"s":{"type":"string","pattern":"[c-y][ab]{16}a[ab]*ZZZZ"}}}"#,
    )?;
    f.error("/candidate/definition/input_schema/properties/s/pattern:")?;
    f.file(
        "ops/input.json",
        r#"{"type":"object","properties":{"s":{"type":"string","pattern":"c[ab]{14}a[ab]*$"}}}"#,
    )?;
    f.error("/candidate/definition/input_schema/properties/s/pattern:")?;
    f.file(
        "ops/input.json",
        r#"{"type":"object","properties":{"s":{"type":"string","pattern":"(?i:[a-z]+)"}}}"#,
    )?;
    f.error(
        "/candidate/definition/input_schema/properties/s/pattern: invalid input schema pattern",
    )?;
    f.file(
        "ops/input.json",
        r#"{"type":"object","patternProperties":{"a[ab]{8}c":{"type":"string"}}}"#,
    )?;
    f.error("/candidate/definition/input_schema/patternProperties/a[ab]{8}c:")?;
    f.file(
        "ops/input.json",
        format!(
            r#"{{"type":"object","properties":{{"s":{{"type":"string","pattern":"{}"}}}}}}"#,
            r"\\s".repeat(17)
        ),
    )?;
    f.error("/candidate/definition/input_schema/properties/s/pattern: invalid input schema pattern size")?;
    f.file(
        "ops/input.json",
        format!(
            r#"{{"type":"object","properties":{{"s":{{"type":"string","pattern":"{}"}}}}}}"#,
            r"\\p{L}".repeat(17)
        ),
    )?;
    f.error("/candidate/definition/input_schema/properties/s/pattern: invalid input schema pattern size")?;
    f.file(
        "ops/input.json",
        format!(
            r#"{{"type":"object","properties":{{"s":{{"type":"string","pattern":"{}"}}}}}}"#,
            "a".repeat(513)
        ),
    )?;
    f.error("/candidate/definition/input_schema/properties/s/pattern: invalid input schema pattern size")?;

    // Union example validation short-circuits via `is_valid` without OOM.
    f.file(
        "ops/input.json",
        format!(
            r#"{{"type":"object","anyOf":[{{"properties":{{"a":{{"type":"array","items":{{"not":{{"description":"{}"}}}}}}}}}}]}}"#,
            "A".repeat(32 * 1024)
        ),
    )?;
    f.file(
        "ops/example.json",
        format!(r#"{{"a":[{}]}}"#, vec!["0"; 2_000].join(",")),
    )?;
    f.error("/candidate/example: example violates the input schema")?;
    // Exact `multipleOf` custom keyword wiring on integers above 2^53 and
    // rejection of lossy scientific-notation integers in `[i64::MIN, 2^64)`.
    f.file(
        "ops/input.json",
        r#"{"type":"object","required":["n"],"properties":{"n":{"multipleOf":9007199254740993}}}"#,
    )?;
    f.file("ops/example.json", r#"{"n":9007199254740993}"#)?;
    f.success()?;
    f.file("ops/example.json", r#"{"n":9007199254740992}"#)?;
    f.error("/candidate/example/n: example violates the input schema")?;
    f.file(
        "ops/input.json",
        r#"{"type":"object","required":["x"],"properties":{"x":{"const":1000000000000000128,"multipleOf":1000000000000000100}}}"#,
    )?;
    f.file("ops/example.json", r#"{"x":1.0000000000000001e18}"#)?;
    f.error("/candidate/example/x: invalid JSON encoding")?;
    f.file("ops/example.json", r#"{}"#)?;
    f.file("ops/input.json", r#"{"type":"object"}"#)?;

    // Oversized YAML template keys are truncated at the 128-byte segment limit.
    f.deployment("api: https://example.com")?;
    let huge_yaml_key = "~".repeat(200);
    f.operation(&format!(
        "http:\n  method: POST\n  base_url: api\n  path_segments: []\n  body:\n    kind: literal_json\n    value:\n      \"{huge_yaml_key}\": \"${{BAD}}\""
    ))?;
    let tpl_out = f.error("templates are not supported")?;
    assert!(
        tpl_out.len() < 300,
        "expected truncated template error path, got: {tpl_out}"
    );
    f.deployment("echo: echo\n  work: /absent")?;
    f.operation("command:\n  program: echo\n  cwd: work\n  io: text")?;

    // Trailing slash and /. on file paths are rejected.
    f.file(
        "deploy.yaml",
        format!(
            "operations: [./ops/tool.yaml/]\nnode_ids: [{}]\nbindings:\n  echo: echo\n  work: /absent\n",
            f.node
        ),
    )?;
    f.error("relative file path")?;
    Ok(())
}

#[test]
fn upstream_sources_are_checked_without_a_node_or_catalog() -> TestResult {
    let f = Fixture::new()?;
    f.file(
        "deploy.yaml",
        "operations: [ops/tool.yaml]\nbindings: {ci: build-server, reader: build-reader}\n",
    )?;
    let file = "ops/tool.yaml";
    for mode in ["none", "shared_account", "caller_bound"] {
        let mut op = json!({
            "name":"jobs", "runtime_ms":300000,
            "upstream_ref":{"upstream":"ci","tool_name":"list_jobs","account_mode":mode},
            "description":"Local override", "annotations":{"read_only_hint":true}
        });
        if mode == "shared_account" {
            op["account"] = json!("reader");
        }
        f.file(file, serde_json::to_vec(&op)?)?;
        let report = f.success()?;
        let action = &report["operations"][0];
        assert_eq!(
            action["summary"],
            json!({
                "kind":"upstream", "upstream":"build-server", "tool_name":"list_jobs",
                "account_mode":mode, "runtime_ms":300000
            })
        );
        for field in ["selector", "pinned_node_ids", "example", "input"] {
            assert!(action.get(field).is_none());
        }
        let deferred = report["deferred_checks"].as_array().ok_or("checks")?;
        assert!(deferred.contains(&json!("upstream_catalog")));
        assert!(!deferred.contains(&json!("node_environment")));
        if mode == "shared_account" {
            assert_eq!(action["account"], "build-reader");
            op.as_object_mut().ok_or("object")?.remove("account");
        } else {
            assert!(action.get("account").is_none());
            op["account"] = json!("reader");
        }
        f.file(file, serde_json::to_vec(&op)?)?;
        f.error("/account")?;
    }

    let mut op = json!({
        "name":"jobs", "runtime_ms":1000,
        "upstream_ref":{"upstream":"ci","tool_name":"jobs","account_mode":"none"}
    });
    for (key, value) in [
        ("input", json!("input.json")),
        ("example", json!("example.json")),
        ("max_output_bytes", json!(4096)),
        ("env", json!({})),
        ("selector", json!({"kind":"tag","tag":"ci"})),
        ("command", json!({})),
        ("account", Value::Null),
        ("description", Value::Null),
        ("description", json!("  ")),
        ("annotations", Value::Null),
        ("annotations", json!([])),
        ("runtime_ms", json!(0)),
        ("runtime_ms", json!(300001)),
        ("runtime_ms", json!(1.0)),
        ("upstream_ref", json!(["ci", "jobs", "none"])),
        ("upstream_ref", json!({"upstream":"ci","tool_name":"jobs"})),
        (
            "upstream_ref",
            json!({"upstream":"unbound","tool_name":"jobs","account_mode":"none"}),
        ),
        (
            "upstream_ref",
            json!({"upstream":"ci","tool_name":"..","account_mode":"none"}),
        ),
        (
            "upstream_ref",
            json!({"upstream":"ci","tool_name":"jobs","account_mode":"none","other":1}),
        ),
    ] {
        let mut bad = op.clone();
        bad[key] = value;
        f.file(file, serde_json::to_vec(&bad)?)?;
        f.error("/")?;
    }
    op["upstream_ref"]["account_mode"] = json!("shared_account");
    op["account"] = json!("undeclared");
    f.file(file, serde_json::to_vec(&op)?)?;
    f.error("/account")?;
    Ok(())
}

#[test]
fn upstream_check_measures_the_encoded_candidate_even_without_a_catalog() -> TestResult {
    let f = Fixture::new()?;
    f.deployment("ci: build-server")?;
    let request = json!({
        "candidate":{
            "kind":"upstream",
            "definition":{
                "description":"",
                "spec":{
                    "kind":"upstream_ref","upstream_id":efferian_protocol::UpstreamId::new(),
                    "upstream_tool_name":"jobs","runtime_ms":1000,"account_mode":"none"
                }
            },
            "contract_digest":"0".repeat(64)
        }
    });
    let maximum = 256 * 1024 - serde_json::to_vec(&request)?.len();
    for length in [maximum, maximum + 1] {
        let op = json!({
            "name":"jobs", "runtime_ms":1000, "description":"x".repeat(length),
            "upstream_ref":{"upstream":"ci","tool_name":"jobs","account_mode":"none"}
        });
        f.file("ops/tool.yaml", serde_json::to_vec(&op)?)?;
        if length > maximum {
            f.error("plan request")?;
        } else {
            f.success()?;
        }
    }
    Ok(())
}

#[test]
fn one_shared_account_cannot_target_two_different_upstreams() -> TestResult {
    let f = Fixture::new()?;
    f.file(
        "deploy.yaml",
        "operations: [ops/a.yaml, ops/b.yaml]\nbindings: {a: ci-a, b: ci-b, key: shared-reader, alias: shared-reader}\n",
    )?;
    for (name, account) in [("a", "key"), ("b", "alias")] {
        f.file(
            &format!("ops/{name}.yaml"),
            format!(
                "name: {name}\nruntime_ms: 1000\naccount: {account}\nupstream_ref: {{upstream: {name}, tool_name: jobs, account_mode: shared_account}}\n"
            ),
        )?;
    }
    f.error("incompatible uses of a shared account")?;
    f.file(
        "deploy.yaml",
        "operations: [ops/a.yaml, ops/b.yaml]\nbindings: {a: ci-a, b: ci-a, key: shared-reader, alias: shared-reader}\n",
    )?;
    f.success()?;
    Ok(())
}
