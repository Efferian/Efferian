use std::{
    error::Error,
    os::unix::fs::{DirBuilderExt, MetadataExt, symlink},
};

use efferian_client::{ApiToken, HubClient};
use efferian_protocol::{HistoryId, HubId, canonical_json_sha256, local::HubPins};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
};
use uuid::Uuid;

use super::*;

type TestResult<T = ()> = std::result::Result<T, Box<dyn Error>>;

struct Files(PathBuf);

impl Files {
    fn new() -> TestResult<Self> {
        let dir = std::env::temp_dir().join(format!("stage-{}", Uuid::now_v7()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let f = Self(fs::canonicalize(dir)?);
        f.write(
            "deploy.yaml",
            &json!({
                "operations":["first.yaml","second.yaml"],
                "bindings":{"interpreter":"/bin/sh","work":"/srv/worker"}
            }),
        )?;
        for slug in ["first", "second"] {
            f.write(
                &format!("{slug}.yaml"),
                &json!({
                    "name":slug, "description":"Summary", "input":"schema.json",
                    "example":"example.json","runtime_ms":1000,"max_output_bytes":4096,
                    "selector":{"kind":"tag","tag":"local"},
                    "script":{"interpreter":"interpreter","file":"script","cwd":"work","io":"text"}
                }),
            )?;
        }
        f.write("schema.json", &json!({"type":"object"}))?;
        f.write("example.json", &json!({"key":"private-example"}))?;
        fs::write(f.0.join("script"), "echo private-code")?;
        Ok(f)
    }

    fn write(&self, name: &str, value: &Value) -> TestResult {
        fs::write(self.0.join(name), serde_json::to_vec(value)?)?;
        Ok(())
    }

    fn read(&self, name: &str) -> TestResult<Value> {
        Ok(serde_json::from_slice(&fs::read(self.0.join(name))?)?)
    }

    fn check(&self, out: &str, node: Option<NodeId>) -> Result<LocalPreparation> {
        LocalPreparation::check(
            &self.0.join("deploy.yaml"),
            &self.0.join(out),
            &self.0.join("cfg"),
            node,
        )
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn static_targets_are_checked_for_every_operation_before_enrollment() -> TestResult {
    let files = Files::new()?;
    let local = NodeId::new();
    let foreign = NodeId::new();
    let mut op = files.read("second.yaml")?;
    let mut deployment = files.read("deploy.yaml")?;
    files.check("out", None)?;
    for (selector, accepted) in [
        (json!({"kind":"tag","tag":"other"}), false),
        (json!({"kind":"fixed","node_ids":[foreign]}), false),
        (json!({"kind":"fixed","node_ids":[local,foreign]}), false),
        (json!({"kind":"fixed","node_ids":[local]}), true),
    ] {
        op["selector"] = selector;
        files.write("second.yaml", &op)?;
        assert!(files.check("out", None).is_err());
        assert_eq!(files.check("out", Some(local)).is_ok(), accepted);
    }
    op.as_object_mut().ok_or("operation")?.remove("selector");
    files.write("second.yaml", &op)?;
    assert!(files.check("out", Some(local)).is_err());
    for (pins, accepted) in [
        (json!([local]), true),
        (json!([foreign]), false),
        (json!([local, foreign]), false),
    ] {
        deployment["node_ids"] = pins;
        files.write("deploy.yaml", &deployment)?;
        assert!(files.check("out", None).is_err());
        assert_eq!(files.check("out", Some(local)).is_ok(), accepted);
    }
    // A narrower deployment pin cannot legitimize a foreign selector.
    deployment["node_ids"] = json!([local]);
    files.write("deploy.yaml", &deployment)?;
    for selector in [
        json!({"kind":"fixed","node_ids":[local,foreign]}),
        json!({"kind":"tag","tag":"other"}),
    ] {
        op["selector"] = selector;
        files.write("second.yaml", &op)?;
        assert!(files.check("out", Some(local)).is_err());
    }
    // Upstream operations are unsupported in `local up -f` (which targets the
    // single local Node) and must fail before creating config or enrolling.
    deployment
        .as_object_mut()
        .ok_or("deployment")?
        .remove("node_ids");
    deployment["bindings"] = json!({
        "interpreter": "/bin/sh",
        "work": "/srv/worker",
        "docs": "docs-upstream"
    });
    files.write("deploy.yaml", &deployment)?;
    files.write(
        "second.yaml",
        &json!({
            "name": "second",
            "runtime_ms": 1000,
            "upstream_ref": {
                "upstream": "docs",
                "tool_name": "search",
                "account_mode": "none"
            }
        }),
    )?;
    // Positive control: the deployment fixture genuinely parses as an
    // upstream operation rather than failing YAML decoding.
    let parsed = crate::source::load_snapshot(&files.0.join("deploy.yaml"))?;
    assert_eq!(
        parsed
            .operations
            .get(1)
            .and_then(|op| op.upstream.as_deref()),
        Some("docs-upstream")
    );
    for node_id in [None, Some(local)] {
        let error = files
            .check("out", node_id)
            .err()
            .ok_or("expected upstream operation rejection")?;
        assert!(
            error
                .to_string()
                .contains("use the local tag or the single enrolled local node"),
            "unexpected error for node={node_id:?}: {error}"
        );
    }
    assert!(!files.0.join("cfg").exists());
    assert!(!files.0.join("out").exists());
    Ok(())
}

#[test]
fn losing_the_reserved_output_never_removes_its_replacement() -> TestResult {
    let files = Files::new()?;
    let preparation = files.check("out", None)?;
    let temporary = fs::read_dir(&files.0)?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .find(|path| path.extension().is_some_and(|ext| ext == "tmp"))
        .ok_or("missing output reservation")?;
    fs::write(&temporary, "unexpected contents")?;
    assert!(preparation.out.check_available().is_err());
    fs::remove_file(&temporary)?;
    fs::write(&temporary, "unrelated")?;
    assert!(preparation.out.check_available().is_err());
    drop(preparation);
    assert_eq!(fs::read_to_string(temporary)?, "unrelated");
    Ok(())
}

#[test]
fn nested_files_and_outputs_cannot_alias_private_state() -> TestResult {
    let files = Files::new()?;
    assert!(files.check("cfg", None).is_err());
    let case_alias = |parent: &Path, name: &str, target: &Path| -> std::io::Result<PathBuf> {
        let canonical_parent = fs::canonicalize(parent)?;
        let alias = canonical_parent.join(name);
        if dir_id(&alias)? != dir_id(target)? {
            symlink(target, &alias)?;
        }
        Ok(alias)
    };
    fs::create_dir_all(files.0.join("cfg/local"))?;
    fs::create_dir_all(files.0.join("cfg/LOCAL"))?;
    symlink("cfg/local", files.0.join("alias"))?;
    let token_upper = format!(
        "cfg/TOK-{}.SECRET",
        uuid::Uuid::now_v7().to_string().to_uppercase()
    );
    for out in [
        "deploy.yaml",
        "schema.json",
        "script",
        "cfg/config.toml",
        "cfg/CONFIG.TOML",
        "cfg/con\u{fb01}g.toml",
        "cfg/anything.json",
        "cfg/config.lock",
        "cfg/Config.Lock",
        token_upper.as_str(),
        "cfg/local/out",
        "cfg/LOCAL",
        "cfg/LOCAL/out",
        "alias/out",
        "bad/.",
        "bad/",
    ] {
        assert!(files.check(out, None).is_err(), "{out}");
    }
    // Simulate a casefold filesystem where canonicalize preserves an alternate
    // spelling of `config_dir` (same (dev, ino) as `cfg`, different lexical
    // prefix): every path inside `config_dir` (sources, outputs, Unicode
    // ligatures, reserved names) must fail.
    let cfg = fs::canonicalize(files.0.join("cfg"))?;
    let cfg_alias_root = case_alias(&files.0, "CFG", &cfg)?;
    fs::write(cfg.join("local/node.token"), "secret-token")?;
    for path in [
        cfg_alias_root.clone(),
        cfg_alias_root.join("config.toml"),
        cfg_alias_root.join("CONFIG.TOML"),
        cfg_alias_root.join("con\u{fb01}g.toml"),
        cfg_alias_root.join("any.json"),
        cfg_alias_root.join("Config.Lock"),
        cfg_alias_root.join(format!(
            "TOK-{}.SECRET",
            uuid::Uuid::now_v7().to_string().to_uppercase()
        )),
        cfg_alias_root.join("local/node.token"),
        cfg_alias_root.join("local/.n.sock"),
        cfg_alias_root.join("LOCAL/.n.sock"),
    ] {
        assert!(check_path(&path, &cfg).is_err(), "{}", path.display());
    }
    assert!(check_path(&fs::canonicalize(&files.0)?.join("outside.json"), &cfg).is_ok());
    // Uncreated config_dir under an alternate-cased existing parent: exact
    // tail match is rejected immediately, while distinct-case names on a
    // case-sensitive filesystem are not falsely rejected until the real
    // filesystem reveals equivalence in `recheck_config_dir`.
    let work_dir = files.0.join("work-parent");
    fs::create_dir(&work_dir)?;
    let work_canonical = fs::canonicalize(&work_dir)?;
    let work_alias = case_alias(&files.0, "WORK-PARENT", &work_canonical)?;
    let uncreated_cfg = work_canonical.join("cfg");
    assert!(check_path(&work_alias, &uncreated_cfg).is_err());
    assert!(check_path(&work_alias.join("cfg"), &uncreated_cfg).is_err());
    assert!(check_path(&work_alias.join("cfg/out.json"), &uncreated_cfg).is_err());
    assert!(check_path(&work_alias.join("other.json"), &uncreated_cfg).is_ok());
    // On a case-sensitive filesystem, an existing `CFG` directory does not
    // conflict with an uncreated `cfg` directory.
    let distinct_case_dir = work_canonical.join("CFG");
    fs::create_dir(&distinct_case_dir)?;
    let case_sensitive = fs::metadata(&uncreated_cfg).is_err();
    if case_sensitive {
        assert!(check_path(&distinct_case_dir.join("deploy.yaml"), &uncreated_cfg).is_ok());
    } else {
        assert!(check_path(&distinct_case_dir.join("deploy.yaml"), &uncreated_cfg).is_err());
    }
    fs::remove_dir(&distinct_case_dir)?;
    // Simulate a casefold/normalization-insensitive filesystem where preflight
    // did not know `out` and `config_dir` would alias until `config_dir` is
    // created on disk.
    let late_cfg = files.0.join("late-cfg");
    let prep = LocalPreparation::check(
        &files.0.join("deploy.yaml"),
        &late_cfg,
        &files.0.join("unrelated-cfg"),
        None,
    )?;
    fs::create_dir(&late_cfg)?;
    assert!(prep.recheck_config_dir(&late_cfg).is_err());
    drop(prep);
    fs::remove_dir(&late_cfg)?;
    let script = files.0.join("script");
    fs::remove_file(&script)?;
    for name in [
        "cfg/config.toml",
        "cfg/local/owner.token",
        "cfg/local/node.token",
    ] {
        let private = files.0.join(name);
        fs::write(&private, "private-marker")?;
        symlink(&private, &script)?;
        assert!(files.check("out", None).is_err());
        fs::remove_file(&script)?;
        fs::hard_link(&private, &script)?;
        assert!(files.check("out", None).is_err());
        fs::remove_file(&script)?;
    }
    // Symlinks to regular non-config deployment or script files must also be
    // rejected so local preparation matches `check` and `--local plan`/`test`.
    let real_script = files.0.join("real-script");
    fs::write(&real_script, "echo ok")?;
    symlink(&real_script, &script)?;
    assert!(files.check("out", None).is_err());
    fs::remove_file(&script)?;
    fs::write(&script, "echo ok")?;
    let sym_deploy = files.0.join("sym-deploy.yaml");
    symlink(files.0.join("deploy.yaml"), &sym_deploy)?;
    assert!(
        LocalPreparation::check(
            &sym_deploy,
            &files.0.join("out"),
            &files.0.join("cfg"),
            None
        )
        .is_err()
    );
    Ok(())
}

async fn read_request(stream: &mut UnixStream) -> TestResult<(String, String, Vec<u8>)> {
    let mut stream = BufReader::new(stream);
    let mut line = String::new();
    stream.read_line(&mut line).await?;
    let mut words = line.split_ascii_whitespace();
    let method = words.next().ok_or("missing method")?.to_owned();
    let path = words.next().ok_or("missing path")?.to_owned();
    let mut length = 0;
    loop {
        line.clear();
        if stream.read_line(&mut line).await? == 0 {
            return Err("missing request".into());
        }
        if line == "\r\n" {
            break;
        }
        if let Some(length_text) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = length_text.trim().parse::<usize>()?;
        }
    }
    assert!(length <= 8192);
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await?;
    Ok((method, path, body))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Case {
    ExtraAtPlan,
    ExtraAtStage,
    ChangedSource,
    OutputTaken,
    PublicationFailed,
    WrongReceipt,
    Partial,
    Success,
}

#[tokio::test]
async fn both_passes_require_exact_targets_and_preserve_only_confirmed_writes() -> TestResult {
    for case in [
        Case::ExtraAtPlan,
        Case::ExtraAtStage,
        Case::ChangedSource,
        Case::OutputTaken,
        Case::PublicationFailed,
        Case::WrongReceipt,
        Case::Partial,
        Case::Success,
    ] {
        let files = Files::new()?;
        let preparation = files.check("out", None)?;
        let budget = efferian_protocol::OutputBudget::for_tool(
            efferian_protocol::ToolKind::Script,
            Some(efferian_protocol::IoMode::Text),
            4096,
        );
        let hub = HubId::new();
        let history = HistoryId::new();
        let node = NodeId::new();
        let foreign = NodeId::new();
        let url = "http://127.0.0.1:8080";
        let socket = files.0.join("hub.sock");
        let listener = UnixListener::bind(&socket)?;
        let runtime = Runtime {
            client: HubClient::builder(url)
                .unix_socket(&socket)
                .hub_id(hub)
                .history_id(history)
                .json_timeout(std::time::Duration::from_secs(2))
                .build()?
                .with_api_token(ApiToken::new("private-api")?),
            context: crate::Context::local(
                url.to_owned(),
                HubPins {
                    hub_id: hub,
                    history_id: history,
                },
            ),
            output: crate::Output::Json,
            local: true,
            local_config_dir: Some(files.0.join("cfg")),
        };
        let mut calls = Vec::new();
        let serve = async {
            while calls.len() <= 7 {
                let (mut stream, _) = listener.accept().await?;
                let (method, path, body) = read_request(&mut stream).await?;
                calls.push(method);
                let count = calls.len();
                if matches!(
                    (case, count),
                    (Case::OutputTaken, 5) | (Case::PublicationFailed, 7)
                ) {
                    fs::write(files.0.join("out"), "unrelated")?;
                }
                let response = if count == 1 {
                    assert_eq!(path, "/v1/info");
                    json!({"hub_id":hub,"history_id":history,"contract_version":2,"version":"0.1.0"})
                } else {
                    let slug = if count.is_multiple_of(2) {
                        "first"
                    } else {
                        "second"
                    };
                    let data: Value = serde_json::from_slice(&body)?;
                    let mut definition = data["candidate"]["definition"].clone();
                    assert_eq!(
                        definition["spec"]["target_selector"],
                        json!({"kind":"tag","tag":"local"})
                    );
                    let mut ids = vec![node];
                    if matches!(
                        (case, count),
                        (Case::ExtraAtPlan, 3) | (Case::ExtraAtStage, 5)
                    ) {
                        ids.push(foreign);
                        ids.sort_unstable();
                    }
                    definition["spec"]["target_selector"] = json!({"kind":"fixed","node_ids":ids});
                    let digest = canonical_json_sha256(&definition)?;
                    if count <= 5 {
                        assert_eq!(path, format!("/v1/tools/{slug}/plan"));
                        if case == Case::ChangedSource && count == 3 {
                            fs::write(files.0.join("script"), "changed")?;
                        }
                        json!({
                            "slug":slug,
                            "pins":{"kind":"managed","node_ids":ids},
                            "expected":{"kind":"absent"},
                            "change":"created",
                            "proposed_version":1,
                            "definition_digest":digest,
                            "runtime_ms":1000,
                            "summary":{
                                "kind":"managed",
                                "max_output_bytes":4096,
                                "output_budget":budget
                            }
                        })
                    } else {
                        assert!(count <= 7);
                        assert_eq!(path, format!("/v1/tools/{slug}"));
                        assert_eq!(data["pins"], json!({"kind":"managed","node_ids":[node]}));
                        if case == Case::Partial && count == 7 {
                            continue;
                        }
                        if case == Case::WrongReceipt && count == 7 {
                            ids = vec![foreign];
                        }
                        json!({
                            "slug":slug,
                            "tool_id":ToolId::new(),
                            "tool_version":1,
                            "outcome":"created",
                            "definition_digest":digest,
                            "pins":{"kind":"managed","node_ids":ids}
                        })
                    }
                };
                let status = if count >= 6 { "201 Created" } else { "200 OK" };
                let body = serde_json::to_string(&response)?;
                let response = format!(
                    "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await?;
            }
            Ok::<(), Box<dyn Error>>(())
        };
        let result = tokio::select! {
            result = preparation.stage(&runtime, node) => result,
            result = serve => {
                result?;
                return Err("unexpected server exit".into());
            }
        };
        let expected = match case {
            Case::ExtraAtPlan | Case::ChangedSource => 3,
            Case::ExtraAtStage | Case::OutputTaken => 5,
            _ => 7,
        };
        assert_eq!(
            calls,
            ["GET", "POST", "POST", "POST", "POST", "PUT", "PUT"][..expected],
            "{case:?} {:?}",
            result.as_ref().err()
        );
        if matches!(case, Case::OutputTaken | Case::PublicationFailed) {
            assert_eq!(fs::read_to_string(files.0.join("out"))?, "unrelated");
        } else {
            assert_eq!(files.0.join("out").exists(), case == Case::Success);
        }
        if expected < 7 {
            assert!(result.is_err());
        } else {
            let report = result?;
            assert_eq!(report.is_success(), case == Case::Success);
            assert!(!serde_json::to_string(&report)?.contains("private-"));
            for entry in &report.entries {
                assert_eq!(
                    entry.pins,
                    ToolPins::Managed {
                        node_ids: vec![node],
                        account: None,
                    }
                );
            }
            if case == Case::Success {
                assert_eq!(report.entries.len(), 2);
                assert_eq!(report.prepared, Some(files.0.join("out")));
                let metadata = fs::metadata(files.0.join("out"))?;
                assert_eq!(metadata.mode() & 0o7777, 0o600);
                assert_eq!(metadata.nlink(), 1);
                let prepared = files.read("out")?;
                assert_eq!(prepared["kind"], "prepared");
                assert!(!prepared.to_string().contains("private-"));
                let verified =
                    crate::tools::artifacts::Document::<crate::tools::artifacts::Prepared>::verify(
                        &files.0.join("out"),
                        &runtime.context,
                        runtime.local_config_dir.as_deref(),
                    )?;
                assert_eq!(verified.entries.len(), 2);
                assert_eq!(prepared["prepared_digest"], json!(verified.prepared_digest));
                for (entry, reference) in report.entries.iter().enumerate() {
                    assert_eq!(
                        prepared["entries"][entry]["tool_id"],
                        json!(reference.tool_id)
                    );
                }
            } else if case == Case::PublicationFailed {
                assert_eq!(report.entries.len(), 2);
                assert_eq!(report.error, Some("publish_failed"));
                assert!(report.prepared.is_none());
            } else {
                assert_eq!(report.entries.len(), 1);
                assert_eq!(report.entries[0].slug, "first");
                assert_eq!(report.error, Some("stage_failed"));
                assert_eq!(report.failed_position, Some(2));
                assert_eq!(report.failed_slug.as_deref(), Some("second"));
                assert!(report.prepared.is_none());
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn shared_account_client_errors_preserve_client_error_for_local_up() -> TestResult {
    for (status_line, code, expected_status) in [
        ("409 Conflict", "hub_identity_mismatch", 409u16),
        ("401 Unauthorized", "unauthorized", 401u16),
    ] {
        let files = Files::new()?;
        files.write(
            "deploy.yaml",
            &json!({
                "operations": ["first.yaml"],
                "bindings": {
                    "interpreter": "/bin/sh",
                    "work": "/srv/worker",
                    "cred": "shared-cred"
                }
            }),
        )?;
        files.write(
            "first.yaml",
            &json!({
                "name": "first",
                "description": "Summary",
                "input": "schema.json",
                "example": "example.json",
                "runtime_ms": 1000,
                "max_output_bytes": 4096,
                "account": "cred",
                "env": {"TOK": {"kind": "secret", "key": "token"}},
                "selector": {"kind": "tag", "tag": "local"},
                "script": {"interpreter": "interpreter", "file": "script", "cwd": "work", "io": "text"}
            }),
        )?;
        let node = NodeId::new();
        let hub_id = HubId::new();
        let history_id = HistoryId::new();
        let socket = files.0.join("hub.sock");
        let listener = UnixListener::bind(&socket)?;
        let url = "http://127.0.0.1:8080";
        let runtime = Runtime {
            client: HubClient::builder(url)
                .unix_socket(&socket)
                .hub_id(hub_id)
                .history_id(history_id)
                .json_timeout(std::time::Duration::from_secs(2))
                .build()?
                .with_api_token(ApiToken::new("private-api")?),
            output: crate::Output::Json,
            context: crate::Context::local(url.to_owned(), HubPins { hub_id, history_id }),
            local: true,
            local_config_dir: Some(files.0.join("cfg")),
        };
        let preparation = files.check("out", Some(node))?;
        let serve = async move {
            for count in 1..=2 {
                let (mut stream, _) = listener.accept().await?;
                let (method, path, _) = read_request(&mut stream).await?;
                let (status, body) = if count == 1 {
                    assert_eq!((method.as_str(), path.as_str()), ("GET", "/v1/info"));
                    (
                        "200 OK",
                        json!({
                            "hub_id": hub_id,
                            "history_id": history_id,
                            "contract_version": 2,
                            "version": "0.1.0"
                        })
                        .to_string(),
                    )
                } else {
                    assert_eq!(
                        (method.as_str(), path.as_str()),
                        ("GET", "/v1/accounts/shared-cred?visibility=shared")
                    );
                    (
                        status_line,
                        serde_json::to_string(&efferian_protocol::ProblemDetails::new(
                            expected_status,
                            code,
                            "error",
                            false,
                            efferian_protocol::TraceId::new(),
                        ))?,
                    )
                };
                let content_type = if count == 1 {
                    "application/json"
                } else {
                    "application/problem+json"
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await?;
            }
            Ok::<(), Box<dyn Error>>(())
        };
        let (stage_result, serve_result) = tokio::join!(preparation.stage(&runtime, node), serve);
        serve_result?;
        let error = stage_result.err().ok_or("expected stage error")?;
        let client_error = error
            .client_error()
            .ok_or("SharedAccounts::resolve must preserve ClientError via CliError::Scoped")?;
        assert_eq!(
            client_error.status().map(|s| s.as_u16()),
            Some(expected_status),
            "{error}"
        );
        assert_eq!(client_error.diagnostic_code(), Some(code), "{error}");
        assert!(
            error.to_string().contains("shared account shared-cred:"),
            "{error}"
        );
    }
    Ok(())
}

#[test]
fn read_local_private_input_enforces_config_dir_and_private_mode() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let files = Files::new()?;
    let cfg = files.0.join("cfg");
    fs::DirBuilder::new().mode(0o700).create(&cfg)?;

    let write_mode = |path: &Path, mode: u32, data: &[u8]| -> TestResult {
        fs::write(path, data)?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        Ok(())
    };

    // Valid 0600 single-link file outside config_dir succeeds.
    let valid = files.0.join("secret.json");
    write_mode(&valid, 0o600, b"{\"kind\":\"http_auth\"}")?;
    let bytes = read_local_private_input(&valid, &cfg, 1024)?;
    assert_eq!(bytes.as_slice(), b"{\"kind\":\"http_auth\"}");

    // 0600 file inside config_dir is rejected before open.
    let inside = cfg.join("inside.json");
    write_mode(&inside, 0o600, b"secret")?;
    let err = read_local_private_input(&inside, &cfg, 1024)
        .err()
        .ok_or("expected inside config_dir rejection")?;
    assert!(
        err.to_string().contains("conflict with configuration"),
        "{err}"
    );

    // Symlink parent pointing into config_dir is rejected.
    let link_dir = files.0.join("dir-link");
    symlink(&cfg, &link_dir)?;
    let err = read_local_private_input(&link_dir.join("inside.json"), &cfg, 1024)
        .err()
        .ok_or("expected symlink parent rejection")?;
    assert!(
        err.to_string().contains("conflict with configuration"),
        "{err}"
    );

    // Direct symlink to a valid 0600 file outside config_dir is rejected.
    let direct_link = files.0.join("secret-link.json");
    symlink(&valid, &direct_link)?;
    assert!(read_local_private_input(&direct_link, &cfg, 1024).is_err());

    // Hardlink into config_dir is rejected (nlink == 2).
    let hardlinked = cfg.join("linked.json");
    fs::hard_link(&valid, &hardlinked)?;
    assert!(read_local_private_input(&valid, &cfg, 1024).is_err());
    fs::remove_file(&hardlinked)?;

    // World-readable file outside config_dir is rejected.
    let loose = files.0.join("loose.json");
    write_mode(&loose, 0o644, b"secret")?;
    assert!(read_local_private_input(&loose, &cfg, 1024).is_err());

    // Legitimate symlink parent pointing outside config_dir is accepted.
    let outside_dir = files.0.join("outside-dir");
    fs::DirBuilder::new().mode(0o700).create(&outside_dir)?;
    let outside_file = outside_dir.join("ok.json");
    write_mode(&outside_file, 0o600, b"{\"kind\":\"http_auth\"}")?;
    let outside_link = files.0.join("outside-link");
    symlink(&outside_dir, &outside_link)?;
    let via_parent_link = read_local_private_input(&outside_link.join("ok.json"), &cfg, 1024)?;
    assert_eq!(via_parent_link.as_slice(), b"{\"kind\":\"http_auth\"}");

    // TOCTOU: swapping the leaf `input` to a symlink pointing to another 0600
    // file outside config_dir between pre-check and canonicalize must fail
    // BEFORE `read` even opens the target.
    let target_secret = files.0.join("other-secret.json");
    write_mode(&target_secret, 0o600, b"other-secret")?;
    let swapped = files.0.join("swapped.json");
    write_mode(&swapped, 0o600, b"initial")?;
    let mut read_called = false;
    let err = read_local_file_with_hooks(
        &swapped,
        &cfg,
        |path| {
            read_called = true;
            read_private_bounded_with_id(path, 1024)
        },
        || {
            fs::remove_file(&swapped)?;
            symlink(&target_secret, &swapped)
        },
        || Ok(()),
    )
    .err()
    .ok_or("expected leaf symlink swap rejection before read")?;
    assert!(!read_called, "target must not be opened on leaf swap");
    assert!(
        err.to_string().contains("conflict with configuration"),
        "{err}"
    );

    // TOCTOU: swapping the leaf `input` to a symlink after `read` completes
    // must also be rejected by the post-open `symlink_metadata` check.
    fs::remove_file(&swapped)?;
    write_mode(&swapped, 0o600, b"initial")?;
    let err = read_local_file_with_hooks(
        &swapped,
        &cfg,
        |path| read_private_bounded_with_id(path, 1024),
        || Ok(()),
        || {
            fs::remove_file(&swapped)?;
            symlink(&target_secret, &swapped)
        },
    )
    .err()
    .ok_or("expected post-read leaf symlink swap rejection")?;
    assert!(err.to_string().contains("expected a regular file"), "{err}");
    Ok(())
}
