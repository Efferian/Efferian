use std::collections::BTreeMap;

use efferian_protocol::*;
use serde_json::{Map, Value, json};

#[cfg(feature = "openapi")]
mod support;

#[path = "catalog/portable.rs"]
mod portable;

type Result = std::result::Result<(), Box<dyn std::error::Error>>;

fn target() -> TargetSelector {
    TargetSelector::Tag {
        tag: "sandbox".into(),
    }
}

fn managed(spec: ToolSpec) -> ToolDefinition {
    let schema = if spec.kind() == ToolKind::Http {
        json!({
            "type":"object",
            "properties":{
                "path":{"type":"string"},
                "query":{"type":"string"},
                "header":{"type":"string"},
                "body":{}
            },
            "required":["path","query","header","body"]
        })
    } else {
        json!({"type":"object","properties":{"value":{"type":"string"}},"required":["value"]})
    };
    ToolDefinition {
        description: Some("Run a managed tool".into()),
        input_schema: Some(schema),
        annotations: None,
        spec,
    }
}

fn arg(name: &str) -> ArgBinding {
    ArgBinding::Arg { name: name.into() }
}

fn command(account_id: Option<AccountId>) -> ToolDefinition {
    managed(ToolSpec::Command {
        program: "git".into(),
        io: IoMode::Text,
        args: vec![arg("value")],
        cwd: "/srv/tools".into(),
        env: if account_id.is_some() {
            BTreeMap::from([("API_KEY".into(), EnvBinding::Secret { key: "key".into() })])
        } else {
            BTreeMap::new()
        },
        account_id,
        target_selector: target(),
        runtime_ms: 100,
        max_output_bytes: MAX_OUTPUT_BYTES,
    })
}

fn http(base_url: &str, account_id: AccountId) -> ToolDefinition {
    managed(ToolSpec::Http {
        method: HttpMethod::Post,
        base_url: base_url.into(),
        path_segments: vec![arg("path")],
        query: BTreeMap::from([("q".into(), arg("query"))]),
        headers: BTreeMap::from([("X-Trace".into(), arg("header"))]),
        body: Some(HttpBodyBinding::ArgJson {
            name: "body".into(),
        }),
        account_id: Some(account_id),
        target_selector: target(),
        runtime_ms: 100,
        max_output_bytes: 31,
    })
}

#[test]
fn bindings_reject_secrets_in_argv_and_http_and_args_in_environment() -> Result {
    let mut definition = json!(command(None));
    definition["spec"]["args"] = json!([{"kind":"secret","key":"key"}]);
    let error = serde_json::from_value::<ToolDefinition>(definition)
        .err()
        .ok_or("accepted secret argv")?;
    assert!(error.to_string().contains("forbidden in argv"));

    let mut definition = json!(command(None));
    definition["spec"]["env"] = json!({"APP_ENV":{"kind":"arg","name":"key"}});
    let error = serde_json::from_value::<ToolDefinition>(definition)
        .err()
        .ok_or("accepted arg env")?;
    assert!(error.to_string().contains("forbidden in env"));

    let definition = json!(http("https://example.org", AccountId::new()));
    for key in ["path_segments", "query", "headers", "body"] {
        let binding = json!({"kind":"secret","key":"key"});
        let mut invalid = definition.clone();
        invalid["spec"][key] = match key {
            "path_segments" => json!([binding]),
            "headers" | "query" => json!({"key":binding}),
            _ => binding,
        };
        assert!(
            serde_json::from_value::<ToolDefinition>(invalid).is_err(),
            "{key}"
        );
    }
    let mut bad = definition;
    bad["spec"]["legacy"] = json!(true);
    assert!(serde_json::from_value::<ToolDefinition>(bad).is_err());
    assert!(serde_json::from_value::<ToolDefinition>(json!([null, null, null, {}])).is_err());

    let literal = ArgBinding::Literal {
        value: "abc".into(),
    };
    let mut remaining = 3;
    assert_eq!(literal.resolve_text(&Map::new(), &mut remaining)?, "abc");
    assert_eq!(remaining, 0);
    assert_eq!(
        literal.resolve_text(&Map::new(), &mut remaining),
        Err(ValidationError::ActionLimit)
    );
    for (value, expected) in [
        (json!(12), "12"),
        (json!(true), "true"),
        (json!(false), "false"),
    ] {
        let map = Map::from_iter([("v".into(), value)]);
        assert_eq!(arg("v").resolve_text(&map, &mut 20)?, expected);
    }
    for value in [json!(null), json!([]), json!({})] {
        let map = Map::from_iter([("v".into(), value)]);
        assert_eq!(
            arg("v").resolve_text(&map, &mut 20),
            Err(ValidationError::InvalidTextArgument)
        );
    }
    let body = HttpBodyBinding::LiteralJson {
        value: json!({"key":0}),
    };
    assert_eq!(
        body.resolve(&Map::new(), &mut 8),
        Err(ValidationError::ActionLimit)
    );
    assert_eq!(body.resolve(&Map::new(), &mut 9)?, r#"{"key":0}"#);
    Ok(())
}

#[test]
fn profile_bindings_validate_names_versions_and_waits() -> Result {
    let binding: PublicationBinding = serde_json::from_value(json!({
        "public_name":"run-test", "tool_id":ToolId::new(), "tool_version":1,
        "execution_mode":"auto", "definition_digest":"0a".repeat(32)
    }))?;
    assert_eq!(binding.execution_mode, ExecutionMode::Auto);
    assert!(!binding.curated_featured);
    assert!(validate_publication_bindings(std::slice::from_ref(&binding)).is_ok());
    assert!(validate_publication_bindings(&[binding.clone(), binding.clone()]).is_err());
    let mut invalid = binding.clone();
    for name in RESERVED_CONTROL_TOOL_NAMES {
        invalid.public_name = name.to_owned();
        assert!(
            validate_publication_bindings(std::slice::from_ref(&invalid)).is_err(),
            "{name}"
        );
    }
    invalid = binding.clone();
    invalid.definition_digest = "F".repeat(64);
    assert!(validate_publication_bindings(std::slice::from_ref(&invalid)).is_err());
    invalid = binding.clone();
    invalid.inline_wait_ms = Some(MAX_WAIT_MS + 1);
    assert!(validate_publication_bindings(std::slice::from_ref(&invalid)).is_err());
    invalid.inline_wait_ms = Some(MAX_WAIT_MS);
    assert!(validate_publication_bindings(std::slice::from_ref(&invalid)).is_ok());
    invalid.execution_mode = ExecutionMode::Async;
    assert!(validate_publication_bindings(std::slice::from_ref(&invalid)).is_err());
    invalid.inline_wait_ms = None;
    assert!(validate_publication_bindings(&[invalid]).is_ok());
    let mut unknown = json!(binding);
    unknown["legacy"] = json!(1);
    assert!(serde_json::from_value::<PublicationBinding>(unknown).is_err());
    Ok(())
}

#[test]
fn upstream_revision_captures_exact_discovery_schema_and_uses_both_deadlines() -> Result {
    let policy = EgressPolicy::default();
    let upstream_id = UpstreamId::new();
    let mut tool = ToolDefinition {
        description: None,
        input_schema: None,
        annotations: None,
        spec: ToolSpec::UpstreamRef {
            upstream_id,
            upstream_tool_name: "run".into(),
            account_mode: UpstreamAccountMode::CallerBound,
            shared_account_id: None,
            runtime_ms: 200,
        },
    };
    assert!(tool.validate(200, 400, &policy).is_ok());
    assert!(tool.validate(400, 200, &policy).is_ok());
    assert_eq!(
        tool.validate(199, 400, &policy),
        Err(ValidationError::RuntimeLimit)
    );
    assert_eq!(
        tool.validate(400, 199, &policy),
        Err(ValidationError::RuntimeLimit)
    );
    assert!(command(None).validate(200, 50, &policy).is_ok());
    tool.input_schema = Some(json!({"type":"object"}));
    assert!(tool.validate(200, 200, &policy).is_err());
    tool.input_schema = None;
    let mut unknown = json!(tool);
    unknown["spec"]
        .as_object_mut()
        .ok_or("spec fixture")?
        .remove("runtime_ms");
    assert!(serde_json::from_value::<ToolDefinition>(unknown).is_err());

    let schema =
        json!({"type":"object","properties":{"z":{"type":"integer"},"a":{"type":"string"}}});
    let mut discovered = DiscoveredUpstreamTool {
        name: "run".into(),
        description: Some("Run remotely".into()),
        input_schema: schema.clone(),
        output_schema: Some(json!({"type":"object"})),
        annotations: Some(json!({"readOnlyHint":true,"extension":{"opaque":"value"}})),
    };
    let wrong = DiscoveredUpstreamTool {
        name: "other".into(),
        ..discovered.clone()
    };
    for from in [
        None,
        Some((UpstreamId::new(), &discovered)),
        Some((upstream_id, &wrong)),
    ] {
        assert_eq!(
            tool.freeze_revision(from, 200, 200, &policy)
                .map_err(|issue| issue.error),
            Err(ValidationError::MissingUpstreamTool)
        );
    }
    for schema in [Value::Null, json!(false), json!([])] {
        let invalid = DiscoveredUpstreamTool {
            input_schema: schema,
            ..discovered.clone()
        };
        assert_eq!(
            tool.freeze_revision(Some((upstream_id, &invalid)), 200, 200, &policy)
                .map_err(|issue| issue.error),
            Err(ValidationError::InvalidField("discovered input schema"))
        );
    }
    let remote_ref = DiscoveredUpstreamTool {
        input_schema: json!({"type":"object","definitions":{"x":{"$ref":"https://example.invalid/s"}}}),
        ..discovered.clone()
    };
    assert_eq!(
        tool.freeze_revision(Some((upstream_id, &remote_ref)), 200, 200, &policy)
            .map_err(|issue| issue.error),
        Err(ValidationError::InvalidField(
            "non-local input schema reference"
        ))
    );
    let snapshot = tool.freeze_revision(Some((upstream_id, &discovered)), 200, 200, &policy)?;
    assert_eq!(
        snapshot.definition().description.as_deref(),
        Some("Run remotely")
    );
    assert_eq!(
        serde_json::from_slice::<ToolDefinition>(&serde_json::to_vec(snapshot.definition())?)?,
        *snapshot.definition()
    );
    assert_eq!(
        snapshot.definition().annotations,
        Some(ToolAnnotations {
            read_only_hint: Some(true),
            ..Default::default()
        })
    );
    assert_eq!(snapshot.upstream(), Some(&discovered));
    assert_eq!(
        ToolRevisionDefinition::decode(&snapshot.canonical_bytes()?, ToolKind::UpstreamRef)?,
        snapshot
    );
    assert_eq!(snapshot.definition().input_schema.as_ref(), Some(&schema));
    assert_eq!(
        snapshot.input_schema_sha256(),
        "8ddb924cb6a3a84b7ec4ae24e099c457d0431637580a4055c6afdb165ff0a477"
    );
    discovered.input_schema = json!({"type":"object","additionalProperties":false});
    tool.description = Some("Override".into());
    let next = tool.freeze_revision(Some((upstream_id, &discovered)), 200, 200, &policy)?;
    assert_eq!(next.definition().description.as_deref(), Some("Override"));
    assert_ne!(next.input_schema_sha256(), snapshot.input_schema_sha256());
    assert_eq!(snapshot.definition().input_schema, Some(schema));
    Ok(())
}

#[test]
fn upstream_revision_applies_the_definition_budget_after_inheriting_metadata() -> Result {
    let policy = EgressPolicy::default();
    let upstream_id = UpstreamId::new();
    let tool = ToolDefinition {
        spec: ToolSpec::UpstreamRef {
            upstream_id,
            upstream_tool_name: "run".into(),
            account_mode: UpstreamAccountMode::None,
            shared_account_id: None,
            runtime_ms: 1,
        },
        description: None,
        input_schema: None,
        annotations: None,
    };
    let mut discovered = DiscoveredUpstreamTool {
        name: "run".into(),
        description: Some(String::new()),
        input_schema: json!({"type":"object"}),
        output_schema: None,
        annotations: Some(json!({})),
    };
    let minimal = tool.freeze_revision(Some((upstream_id, &discovered)), 1, 1, &policy)?;
    let overhead = minimal.canonical_bytes()?.len();
    discovered.description = Some("x".repeat(MAX_TOOL_DEFINITION_BYTES - overhead));
    let boundary = tool.freeze_revision(Some((upstream_id, &discovered)), 1, 1, &policy)?;
    assert_eq!(boundary.canonical_bytes()?.len(), MAX_TOOL_DEFINITION_BYTES);

    discovered
        .description
        .as_mut()
        .ok_or("description fixture")?
        .push('x');
    assert_eq!(
        tool.freeze_revision(Some((upstream_id, &discovered)), 1, 1, &policy)
            .map_err(|issue| issue.error),
        Err(ValidationError::DefinitionLimit)
    );
    let overridden = ToolDefinition {
        description: Some("local".into()),
        ..tool
    };
    // The provider text still belongs to the reviewed contract under an override.
    assert_eq!(
        overridden
            .freeze_revision(Some((upstream_id, &discovered)), 1, 1, &policy)
            .map_err(|issue| issue.error),
        Err(ValidationError::DefinitionLimit)
    );
    Ok(())
}

#[test]
fn http_resolution_and_node_validation_share_the_credential_boundary() -> Result {
    let default = EgressPolicy::default();
    let id = AccountId::new();
    let tool = http("https://example.org/a//b/", id);
    let payload = AccountSecretPayload::HttpAuth {
        auth: HttpAuthSecret::Header {
            name: "X-Secret".into(),
            value: SecretString::new("sentinel"),
        },
    };
    let account = Some(ManagedAccount {
        account_id: id,
        upstream_id: None,
        payload: &payload,
    });
    let args = json!({"path":"a b","query":"v&k=1","header":"trace","body":{"x":1}});
    let args = args.as_object().ok_or("arguments")?;
    let id = ExecutionId::new();
    let request_key = RequestKey {
        origin_history_id: HistoryId::new(),
        caller_principal_id: PrincipalId::new_agent(),
        request_id: RequestId::new(),
    };
    tool.validate(100, 1, &default)?;
    let request = tool.resolve_managed(id, request_key, args, account, 100, &default)?;
    let ResolvedAction::Http {
        url, headers, body, ..
    } = &request.action
    else {
        return Err("resolved action".into());
    };
    assert_eq!(url, "https://example.org/a//b/a%20b?q=v%26k%3D1");
    assert_eq!(headers.get("X-Trace").map(String::as_str), Some("trace"));
    assert_eq!(body.as_deref(), Some(r#"{"x":1}"#));
    assert_eq!(
        request.http_auth_headers,
        vec![("X-Secret".into(), SecretString::new("sentinel"))]
    );
    assert_eq!(request.runtime_ms, 100);

    let frame = BridgeEnvelope {
        epoch: 1,
        message: BridgeMessage::ExecuteReq(request.clone()),
    };
    let decoded = decode_bridge_frame(&encode_bridge_frame(&frame)?, BridgeReceiver::Node)?;
    let BridgeMessage::ExecuteReq(node_request) = decoded.message else {
        return Err("request frame".into());
    };
    node_request.validate_resolved(100, &default)?;
    assert!(node_request.validate_resolved(99, &default).is_err());
    assert_eq!(node_request.request_key, request_key);
    for (key, value) in [
        ("path", json!("..")),
        ("path", json!("a%2Fb")),
        ("header", json!("a\r\nb")),
    ] {
        let mut bad = args.clone();
        bad.insert(key.into(), value);
        assert!(
            tool.resolve_managed(id, request_key, &bad, account, 100, &default)
                .is_err()
        );
    }

    let mut collision = tool.clone();
    let ToolSpec::Http { headers, .. } = &mut collision.spec else {
        return Err("HTTP fixture".into());
    };
    headers.insert("x-sECRET".into(), arg("header"));
    assert_eq!(
        collision.resolve_managed(id, request_key, args, account, 100, &default),
        Err(ValidationError::HeaderCollision)
    );
    let duplicate = serde_json::to_string(&tool)?.replace(
        r#""X-Trace":{"kind":"arg","name":"header"}"#,
        r#""X-Trace":{"kind":"arg","name":"header"},"X-Trace":{"kind":"arg","name":"header"}"#,
    );
    assert!(serde_json::from_str::<ToolDefinition>(&duplicate).is_err());

    let mut node_mismatch = request;
    node_mismatch
        .env_secrets
        .insert("APP_KEY".into(), SecretString::new("ignored"));
    assert_eq!(
        node_mismatch.validate_resolved(100, &default),
        Err(ValidationError::InvalidAccount)
    );

    let account_id = account.ok_or("account fixture")?.account_id;
    let local = http("http://[::ffff:127.0.0.1]/", account_id);
    let hub_policy = EgressPolicy::from_cidrs(&["127.0.0.0/8"], false)?;
    let local_request = local.resolve_managed(id, request_key, args, account, 100, &hub_policy)?;
    assert!(matches!(
        local_request.validate_resolved(100, &default),
        Err(ValidationError::Egress(SsrfError::DisallowedIp(_)))
    ));
    Ok(())
}

#[test]
fn managed_process_and_ssh_validate_after_argument_substitution() -> Result {
    let policy = EgressPolicy::default();
    let account_id = AccountId::new();
    let kv = AccountSecretPayload::SecretKv {
        entries: BTreeMap::from([("key".into(), SecretString::new("sentinel"))]),
    };
    let account = Some(ManagedAccount {
        account_id,
        upstream_id: None,
        payload: &kv,
    });
    let command = command(Some(account_id));
    let id = ExecutionId::new();
    let request_key = RequestKey {
        origin_history_id: HistoryId::new(),
        caller_principal_id: PrincipalId::new_agent(),
        request_id: RequestId::new(),
    };
    let good = Map::from_iter([("value".into(), json!("a b"))]);
    let request = command.resolve_managed(id, request_key, &good, account, 100, &policy)?;
    assert_eq!(
        request.env_secrets.get("API_KEY"),
        Some(&SecretString::new("sentinel"))
    );
    let ResolvedAction::Command {
        io: ProcessInput::Text { args },
        env,
        ..
    } = request.action
    else {
        return Err("process action".into());
    };
    assert_eq!(args, ["a b"]);
    assert!(env.is_empty());
    assert_eq!(
        command.resolve_managed(id, request_key, &good, None, 100, &policy),
        Err(ValidationError::InvalidAccount)
    );

    let script = managed(ToolSpec::Script {
        interpreter: "/bin/sh".into(),
        code: "printf '%s'".into(),
        io: IoMode::Text,
        args: vec![arg("value")],
        cwd: "/tmp".into(),
        env: BTreeMap::new(),
        account_id: None,
        target_selector: target(),
        runtime_ms: 100,
        max_output_bytes: 100,
    });
    let ssh = managed(ToolSpec::Ssh {
        host: "ssh.example.org".into(),
        port: 22,
        user: "operator".into(),
        command: "echo".into(),
        args: vec![arg("value")],
        known_hosts_file: "/etc/ssh/ssh_known_hosts".into(),
        account_id: None,
        identity_file: Some("/etc/ssh/operator".into()),
        target_selector: target(),
        runtime_ms: 100,
        max_output_bytes: 100,
    });
    script.resolve_managed(id, request_key, &good, None, 100, &policy)?;
    ssh.resolve_managed(id, request_key, &good, None, 100, &policy)?;
    for value in ["a\0b", "x\r\ny"] {
        let args = Map::from_iter([("value".into(), json!(value))]);
        assert!(
            ssh.resolve_managed(id, request_key, &args, None, 100, &policy)
                .is_err()
        );
    }
    let invalid = Map::from_iter([("value".into(), json!("a\0b"))]);
    assert!(
        script
            .resolve_managed(id, request_key, &invalid, None, 100, &policy)
            .is_err()
    );
    assert!(
        command
            .resolve_managed(id, request_key, &invalid, account, 100, &policy)
            .is_err()
    );

    let mut repeated = script;
    let ToolSpec::Script { args, .. } = &mut repeated.spec else {
        return Err("script fixture".into());
    };
    args.push(arg("value"));
    let oversized = Map::from_iter([(
        "value".into(),
        json!("x".repeat(MAX_RESOLVED_ACTION_BYTES / 2)),
    )]);
    assert_eq!(
        repeated.resolve_managed(id, request_key, &oversized, None, 100, &policy),
        Err(ValidationError::ActionLimit)
    );
    Ok(())
}

#[test]
fn env_ssh_and_header_syntax_is_checked_in_context() -> Result {
    for name in [
        "LD_PRELOAD",
        "ld_library_path",
        "DYLD_INSERT_LIBRARIES",
        "BASH_ENV",
        "ENV",
        "PROMPT_COMMAND",
        "SHELLOPTS",
        "BASH_FUNC_foo%%",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "NODE_OPTIONS",
        "RUBYOPT",
        "PERL5OPT",
        "IFS",
        "GCONV_PATH",
        "SSH_AUTH_SOCK",
        "SSH_ASKPASS",
        "SSH_ASKPASS_REQUIRE",
        "PATH",
    ] {
        assert!(validate_env_var_name(name).is_err(), "{name}");
    }
    for name in ["APP_ENV", "RUST_LOG"] {
        validate_env_var_name(name)?;
    }
    for name in [
        "./run",
        "../bin/sh",
        "dir/tool",
        "/usr/../bin/tool",
        "/bin/",
    ] {
        assert!(validate_command_program(name).is_err(), "{name}");
    }
    for name in ["git", "/usr/bin/git"] {
        validate_command_program(name)?;
    }
    assert!(validate_script_interpreter("python3").is_err());
    validate_script_interpreter("/usr/bin/python3")?;

    for bad in [
        "-host",
        "ssh://host",
        "a/host",
        "user@host",
        "a..b",
        "[::1]",
        "fe80::1%eth0",
    ] {
        assert!(validate_ssh_host(bad).is_err(), "{bad}");
    }
    for good in ["a.b", "192.0.2.1", "2001:db8::1"] {
        validate_ssh_host(good)?;
    }
    for bad in ["-oGroup", "two words", &"a".repeat(65)] {
        assert!(validate_ssh_user(bad).is_err(), "{bad}");
    }
    validate_ssh_user("a-b_c.1")?;
    validate_ssh_user(&"a".repeat(64))?;
    assert!(validate_ssh_port(0).is_err());
    for path in [
        "known_hosts",
        "/ssh/%h",
        "/ssh/a b",
        "/ssh/\"a",
        "/ssh/../a",
    ] {
        assert!(validate_ssh_path(path).is_err(), "{path}");
    }
    validate_ssh_path("/etc/ssh/ssh_known_hosts")?;
    assert_eq!(shell_quote("O'Reilly"), "'O'\\''Reilly'");
    assert_eq!(
        build_ssh_remote_command("echo", &["a b".into(), String::new()])?,
        "'echo' 'a b' ''"
    );
    assert!(build_ssh_remote_command("echo", &["a\nb".into()]).is_err());
    assert!(build_ssh_remote_command("echo\r", &[]).is_err());

    for name in [
        "Host",
        "authorization",
        "proxy-Authorization",
        "cookie",
        "Transfer-Encoding",
        "Content-Length",
    ] {
        assert!(validate_http_tool_header_name(name).is_err(), "{name}");
    }
    assert!(validate_http_header_value("a\r\nb").is_err());
    assert!(validate_http_header_value("a\x7fb").is_err());
    validate_http_header_value("a\tb")?;
    let ordinary = BTreeMap::from([("X-Test".into(), ""), ("x-test".into(), "")]);
    assert_eq!(
        validate_http_headers_no_auth_collision(&ordinary, None),
        Err(ValidationError::HeaderCollision)
    );
    Ok(())
}

#[test]
fn schema_references_are_validated_only_in_schema_positions() -> Result {
    let mut command = command(None);
    if let ToolSpec::Command { args, .. } = &mut command.spec {
        args.clear();
    }
    let policy = EgressPolicy::default();
    for invalid in [
        json!({"type":"object","properties":{"a":{"$ref":"https://example.org/schema"}}}),
        json!({"type":"object","allOf":[{"$dynamicRef":"https://example.org/schema"}]}),
        json!({"type":"object","additionalProperties":{"$ref":12}}),
        json!({"type":"object","properties":{"a":{"items":{"$ref":"path.json"}}}}),
    ] {
        command.input_schema = Some(invalid);
        assert!(command.validate(100, 1, &policy).is_err());
    }
    for valid in [
        json!({"type":"object","properties":{"$ref":{"type":"string"},"$dynamicRef":{"type":"string"}}}),
        json!({"type":"object","properties":{"$ref":{"type":"string"},"$schema":{"type":"string"},"$dynamicRef":{"type":"string"},"b":{"type":"string"}},"dependentRequired":{"$ref":["b"],"$schema":["b"],"$dynamicRef":["b"]}}),
        json!({"type":"object","$defs":{"a":{"type":"string"}},"properties":{"ref":{"$ref":"#/$defs/a"}}}),
        json!({"type":"object","$defs":{"a":{"$anchor":"item","type":"string"}},"properties":{"x":{"$ref":"#item"}}}),
        json!({"type":"object","$defs":{"a":{"$dynamicAnchor":"dyn","type":"string"}},"properties":{"x":{"$dynamicRef":"#dyn"}}}),
        json!({"type":"object","const":{"$ref":"https://example.org/schema"},
            "default":{"$dynamicRef":"https://example.org/schema"},"examples":[{"$ref":"https://example.org/schema"}],
            "enum":[{"$ref":"https://example.org/schema"}]}),
        json!({"type":"object","properties":{"a":true}}),
    ] {
        command.input_schema = Some(valid.clone());
        command.validate(100, 1, &policy)?;
        assert_eq!(command.input_schema.as_ref(), Some(&valid));
    }
    for smuggled_or_broken in [
        json!({"type":"object","default":{"m":{"$ref":"https://json-schema.org/draft/2020-12/schema"}},"properties":{"x":{"$ref":"#/default/m"}}}),
        json!({"type":"object","examples":[{"$schema":"http://json-schema.org/draft-07/schema#","type":"string"}],"properties":{"x":{"$ref":"#/examples/0"}}}),
        json!({"type":"object","$defs":{"c":{"const":{"$ref":"https://example.org/x"}}},"properties":{"x":{"$ref":"#/$defs/c/const"}}}),
        json!({"type":"object","$defs":{"c":{"enum":[{"$ref":"https://example.org/x"}]}},"properties":{"x":{"$ref":"#/$defs/c/enum/0"}}}),
        json!({"type":"object","x-custom":{"default":{"$ref":"https://example.org/x"}}}),
        json!({"type":"object","$defs":{"u":{"$ref":"#/$defs/missing"}}}),
        json!({"type":"object","$defs":{"u":{"$ref":"#missing"}}}),
        json!({"type":"object","$defs":{"u":{"$dynamicRef":"#missing"}}}),
        json!({"type":"object","$defs":{"u":{"$ref":"#/a~2b"}}}),
        json!({"type":"object","$defs":{"u":{"$ref":"#/%ZZ"}}}),
        json!({"type":"object","then":{"$ref":"#/$defs/missing"}}),
        json!({"type":"object","else":{"$ref":"#/$defs/missing"}}),
        json!({"type":"object","properties":{"s":{"type":"string","contentSchema":{"$ref":"#/$defs/missing"}}}}),
        // $dynamicAnchor in another $id resource must not satisfy a lexical $dynamicRef.
        json!({"type":"object","$defs":{"sub":{"$id":"https://example.invalid/sub","$dynamicAnchor":"dyn","type":"string"},"u":{"$dynamicRef":"#dyn"}}}),
        // Non-RFC-3986 fragment characters (like `^`) must be rejected even in unused $defs.
        json!({"type":"object","patternProperties":{"^a/b":{"type":"string"}},"$defs":{"u":{"$ref":"#/patternProperties/^a~1b"}}}),
        // Direct same-instance cycle must be rejected.
        json!({"type":"object","$defs":{"loop":{"$ref":"#/$defs/loop"}}}),
    ] {
        command.input_schema = Some(smuggled_or_broken.clone());
        assert!(
            command.validate(100, 1, &policy).is_err(),
            "expected rejection: {smuggled_or_broken}"
        );
    }
    // Legitimate property-recursive schema is accepted.
    command.input_schema = Some(json!({"type":"object","properties":{"child":{"$ref":"#"}}}));
    command.validate(100, 1, &policy)?;

    // Diamond DAG via allOf/anyOf/oneOf fails complexity budget in O(V+E).
    let mut diamond_defs = serde_json::Map::new();
    for i in 0..20 {
        let next = format!("#/$defs/d{}", i + 1);
        diamond_defs.insert(
            format!("d{i}"),
            json!({"allOf":[{"$ref":next},{"$ref":next}]}),
        );
    }
    diamond_defs.insert("d20".into(), json!({"type":"object"}));
    assert!(
        validate_input_schema_structure(&json!({
            "type": "object",
            "$defs": diamond_defs,
            "$ref": "#/$defs/d0",
        }))
        .is_err()
    );

    // > MAX_INPUT_SCHEMA_PATTERNS unique regexes fail validation, and
    // > MAX_INPUT_SCHEMA_PATTERN_PROPERTIES entries in one patternProperties map fail.
    let mut too_many_props = serde_json::Map::new();
    for i in 0..=efferian_protocol::MAX_INPUT_SCHEMA_PATTERNS {
        too_many_props.insert(
            format!("p{i}"),
            json!({"type":"string","pattern":format!("^p{i}$")}),
        );
    }
    assert!(
        validate_input_schema_structure(&json!({
            "type": "object",
            "properties": too_many_props,
        }))
        .is_err()
    );
    let mut too_many_pat_props = serde_json::Map::new();
    for i in 0..=efferian_protocol::MAX_INPUT_SCHEMA_PATTERN_PROPERTIES {
        too_many_pat_props.insert(format!("^p{i}$"), json!({"type":"string"}));
    }
    assert!(
        validate_input_schema_structure(&json!({
            "type": "object",
            "patternProperties": too_many_pat_props,
        }))
        .is_err()
    );

    // inspect_input_schema visits referenced `definitions` without poisoning
    // `visited`, deduplicates identical patterns, reports whether each unique
    // pattern was eagerly compiled by `jsonschema::build`, yields non-standard
    // `x-ext` targets, pins error paths at `$ref` sites, and stays iterative
    // across an 800-node flat `$ref` chain.
    let mut seen_patterns: Vec<(String, bool)> = Vec::new();
    let mut seen_nonstandard = Vec::new();
    let defs_and_ext = json!({
        "type": "object",
        "properties": {"eager": {"type": "string", "pattern": "^eager$"}},
        "definitions": {"bad": {"type": "string", "pattern": "["}},
        "x-ext": {"bad": {"required": 42}},
        "$defs": {
            "a": {"type": "string", "pattern": "^dup$"},
            "b": {"type": "string", "pattern": "^dup$"},
            "ext": {"$ref": "#/x-ext/bad"}
        },
        "if": {"type": "string", "pattern": "^solo-if$"},
        "then": {"$ref": "#/definitions/bad"}
    });
    efferian_protocol::inspect_input_schema(
        &defs_and_ext,
        |target| {
            seen_nonstandard.push(target.clone());
            Ok(())
        },
        |pat, eager| {
            seen_patterns.push((pat.to_owned(), eager));
            Ok(())
        },
        |path| path,
    )
    .map_err(|path| format!("unexpected inspect error at {path}"))?;
    assert!(seen_patterns.contains(&("^eager$".to_owned(), true)));
    assert!(seen_patterns.contains(&("^solo-if$".to_owned(), true)));
    assert!(seen_patterns.contains(&("[".to_owned(), false)));
    assert_eq!(
        seen_patterns
            .iter()
            .filter(|(p, eager)| p.as_str() == "^dup$" && !*eager)
            .count(),
        1
    );
    assert!(seen_nonstandard.contains(&json!({"required": 42})));

    // Error inside a referenced `definitions` subschema reports the exact
    // originating `$ref` pointer (`/then/$ref`), not `/then/$ref/pattern`.
    let pinned_err = efferian_protocol::inspect_input_schema(
        &json!({
            "type": "object",
            "definitions": {"bad": {"type": "string", "pattern": "["}},
            "then": {"$ref": "#/definitions/bad"}
        }),
        |_| Ok(()),
        |pat, _| if pat == "[" { Err(()) } else { Ok(()) },
        |path| path,
    );
    assert_eq!(pinned_err, Err("/then/$ref".to_owned()));

    // Standalone `if` (without `then`/`else`) is skipped by `jsonschema::build`
    // and therefore inspected as deferred (`eager == false`).
    let solo_if_err = efferian_protocol::inspect_input_schema(
        &json!({"type": "object", "if": {"type": "string", "pattern": "["}}),
        |_| Ok(()),
        |pat, eager| {
            if pat == "[" && !eager {
                Err(())
            } else {
                Ok(())
            }
        },
        |path| path,
    );
    assert_eq!(solo_if_err, Err("/if/pattern".to_owned()));

    let mut chain = serde_json::Map::new();
    for i in 0..800 {
        chain.insert(i.to_string(), json!({"$ref": format!("#/x/{}", i + 1)}));
    }
    chain.insert("800".into(), json!({"type": "string", "pattern": "^end$"}));
    let chain_schema = json!({"type": "object", "x": chain, "$defs": {"e": {"$ref": "#/x/0"}}});
    let mut chain_pats = Vec::new();
    efferian_protocol::inspect_input_schema(
        &chain_schema,
        |_| Ok(()),
        |pat, _| {
            chain_pats.push(pat.to_owned());
            Ok(())
        },
        |path| path,
    )
    .map_err(|path| format!("chain inspect failed at {path}"))?;
    assert_eq!(chain_pats, vec!["^end$".to_owned()]);

    // RejectTagMap rejects unknown string tags and unknown fields for
    // ArgBinding, EnvBinding, and ToolSpec (exact JSON Pointer paths are
    // verified in Hub contract and CLI check tests).
    for (raw, kind) in [
        (r#"{"kind":"bogus"}"#, "arg"),
        (r#"{"kind":"literal","value":"a","extra":1}"#, "arg"),
        (r#"{"kind":"bogus"}"#, "env"),
        (r#"{"kind":"literal","value":"a","extra":1}"#, "env"),
        (r#"{"kind":"bogus"}"#, "spec"),
    ] {
        let failed = match kind {
            "arg" => serde_json::from_str::<ArgBinding>(raw).is_err(),
            "env" => serde_json::from_str::<EnvBinding>(raw).is_err(),
            _ => serde_json::from_str::<ToolSpec>(raw).is_err(),
        };
        assert!(failed, "expected rejection for raw={raw} kind={kind}");
    }

    // All version fields reject values above i64::MAX during deserialization.
    let overflow = (i64::MAX as u64) + 1;
    let account_id = AccountId::new();
    let tool_id = ToolId::new();
    for raw in [
        format!(r#"{{"kind":"existing","account_id":"{account_id}","secret_version":{overflow}}}"#),
        format!(
            r#"{{"account_id":"{account_id}","kind":"secret_kv","secret_version":{overflow}}}"#
        ),
        format!(r#"{{"kind":"existing","tool_id":"{tool_id}","last_version":{overflow}}}"#),
    ] {
        let failed = if raw.contains("last_version") {
            serde_json::from_str::<ToolExpected>(&raw).is_err()
        } else if raw.contains("secret_kv") {
            serde_json::from_str::<AccountPin>(&raw).is_err()
        } else {
            serde_json::from_str::<AccountExpected>(&raw).is_err()
        };
        assert!(failed, "expected overflow rejection for {raw}");
    }
    // Depth 65 empty container in properties/allOf or nested default must fail.
    let mut deep_prop = json!({"properties": {}});
    for _ in 0..63 {
        deep_prop = json!({"not": deep_prop});
    }
    deep_prop["type"] = json!("object");
    assert!(validate_input_schema_structure(&deep_prop).is_err());
    let mut deep_default = json!([]);
    for _ in 0..63 {
        deep_default = json!([deep_default]);
    }
    assert!(
        validate_input_schema_structure(&json!({"type":"object","default":deep_default})).is_err()
    );

    // Literal HTTP URL exceeding 65_534 bytes fails in validate_source.
    let huge_http = ToolDefinition {
        description: Some("huge".into()),
        input_schema: Some(json!({"type":"object"})),
        annotations: None,
        spec: ToolSpec::Http {
            method: HttpMethod::Get,
            base_url: "https://example.com".into(),
            path_segments: vec![ArgBinding::Literal {
                value: " ".repeat(25_000),
            }],
            query: BTreeMap::new(),
            headers: BTreeMap::new(),
            body: None,
            account_id: None,
            target_selector: TargetSelector::Fixed {
                node_ids: vec![NodeId::new()],
            },
            runtime_ms: 1000,
            max_output_bytes: 1024,
        },
    };
    assert!(huge_http.validate_source(false).is_err());

    // HttpBodyBinding LiteralJson & ArgJson serialize canonically sorted keys
    // even when serde_json/preserve_order is active (as in dev-dependencies).
    let unsorted: Value = serde_json::from_str(r#"{"z":1,"a":2}"#)?;
    let mut rem = 1024;
    assert_eq!(
        HttpBodyBinding::LiteralJson {
            value: unsorted.clone()
        }
        .resolve(&serde_json::Map::new(), &mut rem)?,
        r#"{"a":2,"z":1}"#
    );
    let mut args = serde_json::Map::new();
    args.insert("body".into(), unsorted);
    let mut rem = 1024;
    assert_eq!(
        HttpBodyBinding::ArgJson {
            name: "body".into()
        }
        .resolve(&args, &mut rem)?,
        r#"{"a":2,"z":1}"#
    );
    Ok(())
}

#[cfg(feature = "openapi")]
#[test]
fn openapi_binding_schemas_match_their_wire_variants() -> Result {
    use utoipa::PartialSchema as _;

    let arg = support::schema_validator::<ArgBinding>()?;
    let env = support::schema_validator::<EnvBinding>()?;
    let tool = support::schema_validator::<ToolDefinition>()?;
    for (value, valid_arg, valid_env) in [
        (json!({"kind":"literal","value":"x"}), true, true),
        (json!({"kind":"arg","name":"x"}), true, false),
        (json!({"kind":"secret","key":"x"}), false, true),
        (
            json!({"kind":"literal","value":"x","extra":true}),
            false,
            false,
        ),
    ] {
        assert_eq!(
            arg.is_valid(&value),
            valid_arg,
            "{value}: {}",
            serde_json::to_string(&ArgBinding::schema())?
        );
        assert_eq!(
            env.is_valid(&value),
            valid_env,
            "{value}: {}",
            serde_json::to_string(&EnvBinding::schema())?
        );
    }
    let mut valid = json!(command(None));
    assert!(tool.is_valid(&valid), "{:?}", tool.validate(&valid));
    valid["spec"]["args"] = json!([{"kind":"secret","key":"key"}]);
    assert!(!tool.is_valid(&valid));
    Ok(())
}

#[test]
fn valid_target_names_and_fixed_node_limits() -> Result {
    validate_slug("abc-12")?;
    validate_resource_name("Abc.12")?;
    validate_node_tag("abc.12")?;
    assert!(validate_slug("abc.12").is_err());
    assert!(validate_node_tag("Abc").is_err());
    assert!(validate_resource_name("_abc").is_err());
    let ids: Vec<NodeId> = (0..MAX_FIXED_TARGET_NODES).map(|_| NodeId::new()).collect();
    assert!(
        TargetSelector::Fixed {
            node_ids: ids.clone()
        }
        .validate()
        .is_ok()
    );
    let mut too_many = ids;
    too_many.push(NodeId::new());
    assert!(
        TargetSelector::Fixed { node_ids: too_many }
            .validate()
            .is_err()
    );
    let id = NodeId::new();
    assert!(
        TargetSelector::Fixed {
            node_ids: vec![id, id]
        }
        .validate()
        .is_err()
    );
    assert!(
        TargetSelector::Fixed { node_ids: vec![] }
            .validate()
            .is_err()
    );

    let literal = ArgBinding::Literal {
        value: "x".repeat(MAX_TOOL_DEFINITION_BYTES),
    };
    let mut command = command(None);
    let ToolSpec::Command { args, .. } = &mut command.spec else {
        return Err("command fixture".into());
    };
    args.push(literal);
    assert_eq!(
        command.validate(100, 100, &EgressPolicy::default()),
        Err(ValidationError::DefinitionLimit)
    );
    let binding: EnvBinding = serde_json::from_value(json!({"kind":"secret","key":"good"}))?;
    assert_eq!(binding, EnvBinding::Secret { key: "good".into() });
    Ok(())
}

#[test]
fn input_schema_hardening_bounds_locations_branching_dynamic_refs_and_pointers() -> Result {
    // 1. Quadratic JSON Pointer location amplification in `properties` AND
    //    `dependentRequired`, excessive JSON node counts (`enum`), and deep
    //    `not` nesting (`> 4`) are all rejected upfront.
    let mut leaf_props = serde_json::Map::new();
    for i in 0..100 {
        leaf_props.insert(format!("p{i}"), json!({}));
    }
    let mut nested = json!({"type": "object", "properties": leaf_props});
    let long_key = "k".repeat(6 * 1024);
    for _ in 0..20 {
        nested = json!({"type": "object", "properties": { long_key.clone(): nested }});
    }
    assert!(validate_input_schema_structure(&nested).is_err());

    // `dependentRequired` under a 100 KiB key must charge `location_bytes`.
    let mut dep_req = serde_json::Map::new();
    for i in 0..20 {
        dep_req.insert(format!("d{i}"), json!(["a"]));
    }
    assert!(
        validate_input_schema_structure(&json!({
            "type": "object",
            "properties": {
                "k".repeat(100 * 1024): {
                    "type": "object",
                    "dependentRequired": dep_req
                }
            }
        }))
        .is_err()
    );

    // Flat string `enum` exceeding `MAX_INPUT_SCHEMA_NODES` fails upfront on
    // node count (not masked by the 32-item non-string `enum` cap).
    let huge_enum: Vec<Value> = (0..4_100).map(|i| json!(format!("s{i}"))).collect();
    assert_eq!(
        validate_input_schema_structure(&json!({
            "type": "object",
            "properties": {"v": {"enum": huge_enum}}
        })),
        Err(ValidationError::InvalidField("input schema node count"))
    );

    // `not` nesting depth > 4 fails upfront while depth 4 passes.
    let not4 = json!({"type":"object","not":{"not":{"not":{"not":{"type":"string"}}}}});
    let not5 = json!({"type":"object","not":{"not":{"not":{"not":{"not":{"type":"string"}}}}}});
    assert!(validate_input_schema_structure(&not4).is_ok());
    assert!(validate_input_schema_structure(&not5).is_err());

    // 2. Exponential container-stepping schemas, duplicate anchors, and any
    //    embedded nested `$id` or invalid root `$id` are rejected upfront.
    for bomb in [
        // properties -> allOf branching
        json!({"type":"object","properties":{"a":{"allOf":[{"$ref":"#"},{"$ref":"#"}]}}}),
        // overlapping patternProperties
        json!({"type":"object","patternProperties":{"^a":{"$ref":"#"},"a$":{"$ref":"#"}}}),
        // properties + patternProperties overlap
        json!({"type":"object","properties":{"a":{"$ref":"#"}},"patternProperties":{"^a":{"$ref":"#"}}}),
        // items + contains overlap
        json!({"type":"object","properties":{"a":{"$ref":"#/$defs/arr"}},"$defs":{"arr":{"type":"array","items":{"$ref":"#/$defs/arr"},"contains":{"$ref":"#/$defs/arr"}}}}),
        // anyOf failing branch + unevaluatedProperties doubling
        json!({"type":"object","anyOf":[{"properties":{"a":{"$ref":"#"}},"required":["never"]},true],"unevaluatedProperties":{"$ref":"#"}}),
        // embedded nested `$id` in `$defs`, `definitions`, `x-ext`, or empty/relative `$id`
        json!({"type":"object","$defs":{"a":{"$id":"","type":"string"}}}),
        json!({"type":"object","$defs":{"a":{"$id":"urn:sub","type":"string"}}}),
        json!({"type":"object","definitions":{"a":{"$id":"urn:sub","type":"string"}}}),
        json!({"type":"object","x-ext":{"a":{"$id":"urn:sub","type":"string"}}}),
        // invalid root `$id` (empty or contains `#`)
        json!({"$id":"","type":"object"}),
        json!({"$id":"urn:root#frag","type":"object"}),
        // duplicate $anchor / $dynamicAnchor in the schema
        json!({
            "type":"object",
            "$defs":{
                "a":{"$anchor":"dup","type":"string"},
                "b":{"$anchor":"dup","type":"number"}
            }
        }),
        json!({
            "type":"object",
            "$defs":{
                "a":{"$anchor":"dup","type":"string"},
                "b":{"$dynamicAnchor":"dup","type":"number"}
            }
        }),
    ] {
        assert!(
            validate_input_schema_structure(&bomb).is_err(),
            "expected rejection for {bomb}"
        );
    }

    // 3. Legitimate single-resource schemas (including root `$id`, recursive
    //    trees, and `$ref`/`$id` property names or `const` inside `definitions`)
    //    pass validation.
    for valid in [
        // optional root `$id`
        json!({
            "$id":"https://example.com/tool.json",
            "type":"object",
            "properties":{"a":{"$ref":"#/$defs/s"}},
            "$defs":{"s":{"type":"string"}}
        }),
        // recursive binary tree with strict unevaluatedProperties
        json!({
            "type":"object",
            "properties":{"left":{"$ref":"#"},"right":{"$ref":"#"}},
            "unevaluatedProperties":false
        }),
        // recursive JSON value (object / array / scalar)
        json!({
            "type":"object",
            "properties":{"data":{"$ref":"#/$defs/json"}},
            "$defs":{
                "json":{
                    "oneOf":[
                        {"type":"object","additionalProperties":{"$ref":"#/$defs/json"}},
                        {"type":"array","items":{"$ref":"#/$defs/json"}},
                        {"type":"string"}
                    ]
                }
            }
        }),
        // property literally named `$ref` / `$id` and literal `const` inside `definitions`
        json!({
            "type":"object",
            "definitions":{
                "sub":{
                    "type":"object",
                    "properties":{
                        "$ref":{"type":"string"},
                        "$id":{"type":"string"},
                        "c":{"const":{"$ref":"https://example.com","$id":"urn:lit"}}
                    }
                }
            },
            "properties":{"x":{"$ref":"#/definitions/sub"}}
        }),
    ] {
        assert!(
            validate_input_schema_structure(&valid).is_ok(),
            "expected valid schema to pass: {valid}"
        );
    }

    // 4. Both forward and reversed bottom-up refs into nested `x/*` invoke
    //    `on_nonstandard_subschema` only once (top-down deduplication) and
    //    error pointer truncation bounds oversized keys to
    //    `MAX_ERROR_PATH_SEGMENT_BYTES`.
    let mut deep_x = json!({"type": "object", "properties": {"leaf": {"type": "string"}}});
    for _ in 0..8 {
        deep_x = json!({"type": "object", "properties": {"n": deep_x}});
    }
    let mut ptr = String::from("#/x/root");
    let mut base_ptrs = Vec::new();
    for _ in 0..9 {
        base_ptrs.push(ptr.clone());
        ptr.push_str("/properties/n");
    }
    for reversed in [false, true] {
        let mut ptrs = base_ptrs.clone();
        if reversed {
            ptrs.reverse();
        }
        let mut defs = serde_json::Map::new();
        for (idx, target) in ptrs.into_iter().enumerate() {
            defs.insert(format!("r{idx:02}"), json!({"$ref": target}));
        }
        let schema = json!({
            "type": "object",
            "x": {"root": deep_x},
            "$defs": defs
        });
        let mut meta_calls = 0usize;
        efferian_protocol::inspect_input_schema(
            &schema,
            |_| {
                meta_calls += 1;
                Ok(())
            },
            |_, _| Ok(()),
            |path| path,
        )
        .map_err(|path| format!("bottom-up inspect (reversed={reversed}) failed at {path}"))?;
        assert_eq!(
            meta_calls, 1,
            "expected single meta call for reversed={reversed}"
        );
    }

    assert_eq!(
        efferian_protocol::truncate_json_pointer(&format!(
            "/candidate/definition/input_schema/properties/{}/pattern",
            "~0".repeat(1_000)
        )),
        "/candidate/definition/input_schema/properties"
    );

    // 5. RFC 6901 §4 rejects signed array indices like `+0` / `+00`.
    for signed in ["#/$defs/a/allOf/+0", "#/$defs/a/allOf/+00"] {
        assert!(
            validate_input_schema_structure(&json!({
                "type":"object",
                "$defs":{"a":{"allOf":[{"type":"string"}]}},
                "properties":{"x":{"$ref": signed}}
            }))
            .is_err(),
            "expected {signed} to be rejected"
        );
    }

    // 6. Legacy Draft-07 keywords (`dependencies`, `additionalItems`), `not`
    //    depth > 4 across `$ref` / `$dynamicRef` / `x/*` (in both key orders,
    //    with inner object ref) / `$defs` / `definitions` / `properties` /
    //    `x-*` AST nesting, regex & `uniqueItems` amplification via `allOf`,
    //    repeated regex occurrences > 32, non-string `$anchor`, Pass-2 `x-*`
    //    `$anchor`, invalid `dependentRequired`, invalid RFC 3986 root `$id`,
    //    and `dependentRequired` array element location overflow are all
    //    rejected.
    let mut allof_patprops = Vec::new();
    for _ in 0..2 {
        let mut pp = serde_json::Map::new();
        for i in 0..2 {
            pp.insert(format!("^p{i}$"), json!({"type": "string"}));
        }
        allof_patprops.push(json!({"patternProperties": pp}));
    }
    let allof_str_patterns: Vec<_> = (0..9)
        .map(|_| json!({"not": {"type": "string", "pattern": "^a+$"}}))
        .collect();
    let allof_items_patterns: Vec<_> = (0..9)
        .map(|_| json!({"items": {"type": "string", "pattern": "^a+$"}}))
        .collect();
    let allof_propnames_patterns: Vec<_> = (0..9)
        .map(|_| json!({"propertyNames": {"pattern": "^a+$"}}))
        .collect();
    let allof_unique_items: Vec<_> = (0..9).map(|_| json!({"uniqueItems": true})).collect();
    let repeated_patterns: serde_json::Map<String, Value> = (0..33)
        .map(|i| {
            (
                format!("p{i}"),
                json!({"type": "string", "pattern": "^a+$"}),
            )
        })
        .collect();
    let mut x_not4 = json!(false);
    for _ in 0..4 {
        x_not4 = json!({"not": x_not4});
    }
    let x_not5 = json!({"not": x_not4});
    for reversed in [false, true] {
        // Depth 4 passes in both orders (inner ref targets an object, not `false`).
        let mut defs4 = serde_json::Map::new();
        let mut defs5 = serde_json::Map::new();
        let pairs = if reversed {
            [("#/x/root", "#/x/root/not/not")]
        } else {
            [("#/x/root/not/not", "#/x/root")]
        };
        let (first, second) = pairs[0];
        defs4.insert("r0".into(), json!({"$ref": first}));
        defs4.insert("r1".into(), json!({"$ref": second}));
        defs5.insert("r0".into(), json!({"$ref": first}));
        defs5.insert("r1".into(), json!({"$ref": second}));
        assert!(
            validate_input_schema_structure(&json!({
                "type": "object",
                "x": {"root": x_not4},
                "$defs": defs4
            }))
            .is_ok(),
            "expected not depth 4 in x/root to pass (reversed={reversed})"
        );
        assert_eq!(
            validate_input_schema_structure(&json!({
                "type": "object",
                "x": {"root": x_not5},
                "$defs": defs5
            })),
            Err(ValidationError::InvalidField("input schema negation depth")),
            "expected not depth 5 in x/root to fail (reversed={reversed})"
        );
    }

    // AST `not` nesting through `$defs`, `definitions`, and `x-*` (5 levels).
    let mut not_via_defs = json!({"const": "leaf"});
    let mut not_via_definitions = json!({"const": "leaf"});
    let mut not_via_x = json!({"const": "leaf"});
    for _ in 0..5 {
        not_via_defs = json!({"not": {"$defs": {"d": not_via_defs}}});
        not_via_definitions = json!({"not": {"definitions": {"d": not_via_definitions}}});
        not_via_x = json!({"not": {"x": not_via_x}});
    }
    let not_via_x_schema = json!({
        "type": "object",
        "not": not_via_x["not"],
        "properties": {
            "p1": {"$ref": "#/not/x"},
            "p2": {"$ref": "#/not/x/not/x"},
            "p3": {"$ref": "#/not/x/not/x/not/x"},
            "p4": {"$ref": "#/not/x/not/x/not/x/not/x"}
        }
    });
    let long_dep_key = "~".repeat(40_000);
    let many_dep_items: Vec<_> = (0..20).map(|i| json!(format!("p{i}"))).collect();

    for rejected in [
        // Legacy Draft-07 `dependencies` & `additionalItems`
        json!({"type":"object","dependencies":{"a":{"properties":{"a":{"$ref":"#"}}}}}),
        json!({"type":"object","properties":{"a":{"type":"array","additionalItems":false}}}),
        // `not` depth > 4 via `$ref` and `$dynamicRef`
        json!({
            "type":"object",
            "$defs":{"n":{"not":{"not":{"not":{"not":false}}}}},
            "not":{"$ref":"#/$defs/n"}
        }),
        json!({
            "type":"object",
            "$defs":{"n":{"$dynamicAnchor":"n","not":{"not":{"not":{"not":false}}}}},
            "not":{"$dynamicRef":"#n"}
        }),
        // `not` depth > 4 nested across `properties`, `$defs`, `definitions`, and `x-*`
        json!({
            "type":"object",
            "not":{"properties":{"a":{"not":{"properties":{"b":{"not":{"properties":{"c":{"not":{"properties":{"d":{"not":false}}}}}}}}}}}}
        }),
        json!({"type":"object","not": not_via_defs["not"]}),
        json!({"type":"object","not": not_via_definitions["not"]}),
        not_via_x_schema,
        // Regex & `uniqueItems` evaluation amplification via `allOf`, and > 32 total regex entries
        json!({"type":"object","allOf": allof_patprops}),
        json!({"type":"object","properties":{"a":{"type":"array","items":{"allOf": allof_str_patterns}}}}),
        json!({"type":"object","properties":{"a":{"type":"array","allOf": allof_items_patterns}}}),
        json!({"type":"object","allOf": allof_propnames_patterns}),
        json!({"type":"object","properties":{"a":{"type":"array","allOf": allof_unique_items}}}),
        json!({"type":"object","properties": repeated_patterns}),
        // Non-string / empty `$anchor`, Pass-2 `x-*` `$anchor`, and non-array `dependentRequired`
        json!({"type":"object","$defs":{"a":{"$anchor":[0,1,2]}}}),
        json!({"type":"object","$defs":{"a":{"$anchor":""}}}),
        json!({
            "type":"object",
            "x":{"a":{"$anchor":"anc","type":"string"}},
            "properties":{"p0":{"$ref":"#/x/a"},"p1":{"$ref":"#anc"}}
        }),
        json!({
            "type":"object",
            "dependentRequired":{"a":{"$id":"urn:evil","type":"string"}},
            "properties":{"x":{"$ref":"#/dependentRequired/a"}}
        }),
        json!({"type":"object","dependentRequired":{"a":[123]}}),
        // Invalid RFC 3986 root `$id` syntax (including `userinfo` `[`, `]`, `@`)
        json!({"$id":"not a valid uri","type":"object"}),
        json!({"$id":"http://[::1","type":"object"}),
        json!({"$id":"%","type":"object"}),
        json!({"$id":":foo","type":"object"}),
        json!({"$id":"://bad","type":"object"}),
        json!({"$id":"1a:b","type":"object"}),
        json!({"$id":"a[b]","type":"object"}),
        json!({"$id":"https://example.com/a[b]","type":"object"}),
        json!({"$id":"https://example.com/a?b=[1]","type":"object"}),
        json!({"$id":"https://u[1]@example.com/s.json","type":"object"}),
        json!({"$id":"https://u]@example.com/s.json","type":"object"}),
        json!({"$id":"https://a@b@example.com/s.json","type":"object"}),
        json!({"$id":"//u[1]@example.com/s.json","type":"object"}),
        json!({"$id":"foo://a@b@host/x","type":"object"}),
        // `dependentRequired` array element location budget (> 1 MiB)
        json!({"type":"object","dependentRequired":{long_dep_key: many_dep_items}}),
    ] {
        assert!(
            validate_input_schema_structure(&rejected).is_err(),
            "expected schema rejection: {rejected}"
        );
    }

    // Dual-ref `not` bypass through `x-*/const|default|examples/0|enum/0` must
    // fail while unreferenced literals containing >4 nested `"not"` keys pass.
    let mut not5_items = json!({"type": "string"});
    for _ in 0..5 {
        not5_items = json!({"not": {"items": not5_items}});
    }
    for (wrapper, target_ptr) in [
        (json!({"const": not5_items}), "#/x-ext/const"),
        (json!({"default": not5_items}), "#/x-ext/default"),
        (json!({"examples": [not5_items]}), "#/x-ext/examples/0"),
        (json!({"enum": [not5_items]}), "#/x-ext/enum/0"),
    ] {
        let dual_ref = json!({
            "type": "object",
            "x-ext": wrapper,
            "allOf": [{"$ref": "#/x-ext"}, {"$ref": target_ptr}]
        });
        assert_eq!(
            validate_input_schema_structure(&dual_ref),
            Err(ValidationError::InvalidField("input schema negation depth")),
            "expected dual-ref literal bypass rejection for {target_ptr}"
        );
    }
    assert!(
        validate_input_schema_structure(&json!({
            "type": "object",
            "const": {"not": {"not": {"not": {"not": {"not": {"not": 1}}}}}}
        }))
        .is_ok()
    );

    // Same-instance `unevaluatedProperties` / `unevaluatedItems` composition:
    // with exact `M`-pass propagation of `u_obj`/`u_arr`, a 2-link nested
    // `allOf` + `unevaluated*` chain executes 3 evaluations (`<= 4`), while a
    // 3-link chain executes 8 evaluations (`> 4`).
    let make_uneval_chain = |kw: &str, depth: usize, root_object: bool| {
        let mut node =
            json!({"type": if kw == "unevaluatedProperties" { "object" } else { "array" }});
        for _ in 0..depth {
            node = json!({"allOf": [node], kw: false});
        }
        if root_object && let Some(map) = node.as_object_mut() {
            map.insert("type".into(), json!("object"));
        }
        node
    };
    assert!(
        validate_input_schema_structure(&make_uneval_chain("unevaluatedProperties", 2, true))
            .is_ok()
    );
    assert_eq!(
        validate_input_schema_structure(&make_uneval_chain("unevaluatedProperties", 3, true)),
        Err(ValidationError::InvalidField(
            "input schema unevaluated complexity"
        ))
    );
    assert!(
        validate_input_schema_structure(&json!({
            "type": "object",
            "properties": {"a": make_uneval_chain("unevaluatedItems", 2, false)}
        }))
        .is_ok()
    );
    assert_eq!(
        validate_input_schema_structure(&json!({
            "type": "object",
            "properties": {"a": make_uneval_chain("unevaluatedItems", 3, false)}
        })),
        Err(ValidationError::InvalidField(
            "input schema unevaluated complexity"
        ))
    );
    // Binary branching of unevaluatedProperties (1 + 2 + 4 = 7 > 4) is rejected.
    let uneval_leaf = json!({"unevaluatedProperties": false});
    let uneval_mid = json!({"unevaluatedProperties": false, "allOf": [uneval_leaf, uneval_leaf]});
    let uneval_root = json!({
        "type": "object",
        "unevaluatedProperties": false,
        "allOf": [uneval_mid, uneval_mid]
    });
    assert!(validate_input_schema_structure(&uneval_root).is_err());

    // Non-string `enum` cardinality (> 32) and >8-item weight (4), `uniqueItems`
    // mandatory `maxItems <= 64` guard and weight (5), `pattern` /
    // `patternProperties` weight (3), type-aware weighted costly evals
    // (`multipleOf`, `dependentRequired`, large `required`, `contains`,
    // `dependentSchemas` propagation), exact `(V, M)` cross-container and
    // cascading `unevaluated*` amplification, cross-container `unevaluated*`
    // count (4 OK / 5 ERR), and true depth-15 fan-out (> 32 at depth 15).
    let int_enum_8: Vec<_> = (0..8).map(|i| json!(i)).collect();
    let int_enum_9: Vec<_> = (0..9).map(|i| json!(i)).collect();
    let int_enum_32: Vec<_> = (0..32).map(|i| json!(i)).collect();
    let int_enum_33: Vec<_> = (0..33).map(|i| json!(i)).collect();
    let str_enum_100: Vec<_> = (0..100).map(|i| json!(format!("v{i}"))).collect();
    let obj_enum_2 = json!([{"a": 1}, {"a": 2}]);
    let allof_3_obj_enum: Vec<_> = (0..3).map(|_| json!({"enum": obj_enum_2})).collect();
    let allof_3_int_enum_9: Vec<_> = (0..3).map(|_| json!({"enum": int_enum_9})).collect();
    let allof_9_int_enum: Vec<_> = (0..9).map(|_| json!({"enum": [1, 2]})).collect();
    let allof_3_pat: Vec<_> = (0..3).map(|_| json!({"pattern": "^a+$"})).collect();
    let allof_2_pat: Vec<_> = (0..2).map(|_| json!({"pattern": "^a+$"})).collect();
    let patprops_2: serde_json::Map<String, Value> = (0..2)
        .map(|i| (format!("^p{i}$"), json!({"type": "string"})))
        .collect();
    let patprops_1: serde_json::Map<String, Value> =
        std::iter::once(("^p0$".to_owned(), json!({"type": "string"}))).collect();
    let allof_2_frac_mult: Vec<_> = (0..2).map(|_| json!({"multipleOf": 0.3})).collect();
    let allof_3_int_mult: Vec<_> = (0..3).map(|_| json!({"multipleOf": 1})).collect();
    let allof_2_extreme_mult: Vec<_> = (0..2).map(|_| json!({"multipleOf": 1e-323})).collect();
    let allof_9_contains: Vec<_> = (0..9).map(|_| json!({"contains": {"const": 1}})).collect();
    let allof_32_min: Vec<_> = (0..32).map(|_| json!({"minimum": 0})).collect();
    let allof_31_min: Vec<_> = (0..31).map(|_| json!({"minimum": 0})).collect();

    // `dependentSchemas` must propagate costly evals in `r_val`.
    let dep_schemas_3_obj_enum = json!({
        "type": "object",
        "dependentSchemas": {
            "a": {"enum": obj_enum_2},
            "b": {"enum": obj_enum_2},
            "c": {"enum": obj_enum_2}
        }
    });
    let dep_schemas_2_obj_enum = json!({
        "type": "object",
        "dependentSchemas": {
            "a": {"enum": obj_enum_2},
            "b": {"enum": obj_enum_2}
        }
    });
    let dep_schemas_9_small_enum = json!({
        "type": "object",
        "properties": {
            "x": {
                "type": "object",
                "dependentSchemas": (0..9)
                    .map(|i| (format!("k{i}"), json!({"enum": [1, 2]})))
                    .collect::<serde_json::Map<String, Value>>()
            }
        }
    });

    // `dependentRequired` cardinality (> 128 pairs, empty-array flood,
    // duplicates, weight-1 and weight-4 stacking) and `required` duplicates / stacking.
    let mut dep_req_129 = serde_json::Map::new();
    dep_req_129.insert(
        "k0".into(),
        Value::Array((0..129).map(|i| json!(format!("r{i}"))).collect()),
    );
    let dep_req_129_empty: serde_json::Map<String, Value> =
        (0..129).map(|i| (format!("k{i}"), json!([]))).collect();
    let mut dep_req_20 = serde_json::Map::new();
    dep_req_20.insert(
        "k0".into(),
        Value::Array((0..20).map(|i| json!(format!("r{i}"))).collect()),
    );
    let dep_req_16: serde_json::Map<String, Value> = std::iter::once((
        "k0".into(),
        Value::Array((0..16).map(|i| json!(format!("r{i}"))).collect()),
    ))
    .collect();
    let dep_req_128: serde_json::Map<String, Value> = std::iter::once((
        "k0".into(),
        Value::Array((0..128).map(|i| json!(format!("r{i}"))).collect()),
    ))
    .collect();
    let req_33: Vec<Value> = (0..33).map(|i| json!(format!("r{i}"))).collect();
    let allof_9_req_33: Vec<Value> = (0..9).map(|_| json!({"required": req_33})).collect();

    // Cross-container `unevaluatedProperties` / `unevaluatedItems` exponential
    // amplification (2^d via anyOf/oneOf/if/contains/non-bool unevaluated*,
    // 3^d via nested non-bool unevaluated* in allOf, cascading allOf under
    // unevaluated*, and cross-container unevaluated* count > 4).
    let make_cross_uneval_props = |combinator: &str, depth: usize| {
        let mut node = json!({"type": "object"});
        for _ in 0..depth {
            let branch = json!({"properties": {"a": node}});
            node = match combinator {
                "if" => json!({"if": branch, "then": true, "unevaluatedProperties": false}),
                other => json!({other: [branch], "unevaluatedProperties": false}),
            };
        }
        if let Some(map) = node.as_object_mut() {
            map.insert("type".into(), json!("object"));
        }
        node
    };
    let make_3x_uneval = |kw: &str, depth: usize, root_object: bool| {
        let mut node =
            json!({"type": if kw == "unevaluatedProperties" { "object" } else { "array" }});
        for _ in 0..depth {
            node = json!({"allOf": [{kw: node}], kw: false});
        }
        if root_object && let Some(map) = node.as_object_mut() {
            map.insert("type".into(), json!("object"));
        }
        node
    };

    // Non-boolean `unevaluatedItems` DAG (zero combinators, 2^d) and dynamic
    // non-boolean `unevaluatedProperties` DAG (`anyOf:[{}]`, 2^d).
    let make_nonbool_uneval_items_dag = |depth: usize| {
        let mut defs = serde_json::Map::new();
        defs.insert("l0".into(), json!({"type": "string"}));
        for k in 1..=depth {
            defs.insert(
                format!("l{k}"),
                json!({"type": "array", "unevaluatedItems": {"$ref": format!("#/$defs/l{}", k - 1)}}),
            );
        }
        json!({"type": "object", "properties": {"a": {"$ref": format!("#/$defs/l{depth}")}}, "$defs": defs})
    };
    let make_dyn_nonbool_uneval_props_dag = |depth: usize| {
        let mut defs = serde_json::Map::new();
        defs.insert("l0".into(), json!({"type": "string"}));
        for k in 1..=depth {
            defs.insert(
                format!("l{k}"),
                json!({
                    "type": "object",
                    "anyOf": [{}],
                    "unevaluatedProperties": {"$ref": format!("#/$defs/l{}", k - 1)}
                }),
            );
        }
        json!({"type": "object", "$ref": format!("#/$defs/l{depth}"), "$defs": defs})
    };

    // Cascading `allOf` chain of length 3 under one `unevaluatedProperties`
    // stays below `32` fan-out (`15 <= 32`) at depth 0, while executing the
    // inner weight-4 `enum` 5x (`20 > 8` -> costly evaluation count). A length-10
    // cascade hits complexity directly (`78 > 32`).
    let mut cascade_costly = json!({"properties": {"n": {"enum": int_enum_9}}});
    for _ in 0..3 {
        cascade_costly = json!({"allOf": [cascade_costly]});
    }
    let cascade_costly_schema = json!({
        "type": "object",
        "allOf": [cascade_costly],
        "unevaluatedProperties": false
    });
    let mut cascade_deep = json!({"properties": {"n": {"type": "string"}}});
    for _ in 0..10 {
        cascade_deep = json!({"allOf": [cascade_deep]});
    }
    let cascade_deep_schema = json!({
        "type": "object",
        "allOf": [cascade_deep],
        "unevaluatedProperties": false
    });
    // Two-level cascading `allOf` under `unevaluatedProperties` with ZERO
    // costly keywords: each single level passes on its own (`21 <= 32` at
    // depth 0, `7 <= 32` at depth 1), while composing two levels amplifies
    // past `32` at depth 1 (`127 > 32`).
    let mut c4_inner = json!({"properties": {"b": {"type": "string"}}});
    for _ in 0..4 {
        c4_inner = json!({"allOf": [c4_inner]});
    }
    let c4_lvl1 = json!({"type": "object", "allOf": [c4_inner], "unevaluatedProperties": false});
    assert!(validate_input_schema_structure(&c4_lvl1).is_ok());
    let mut c4_outer = json!({"properties": {"a": c4_lvl1}});
    for _ in 0..4 {
        c4_outer = json!({"allOf": [c4_outer]});
    }
    let cascade_2lvl_nocost = json!({
        "type": "object",
        "allOf": [c4_outer],
        "unevaluatedProperties": false
    });

    // Cross-container `unevaluatedProperties` / `unevaluatedItems` count
    // (`allOf[i].properties.payload`): 4 passes, 5 fails; under an outer
    // `unevaluatedProperties: false`, M-pass re-walk doubles inner branches
    // so 1 branch passes (1 + 1 + 1 = 3 <= 4) and 3 branches fail (7 > 4).
    let cross_uneval_props_4 = json!({
        "type": "object",
        "allOf": (0..4).map(|_| json!({"properties": {"payload": {"unevaluatedProperties": false}}})).collect::<Vec<_>>()
    });
    let cross_uneval_props_5 = json!({
        "type": "object",
        "allOf": (0..5).map(|_| json!({"properties": {"payload": {"unevaluatedProperties": false}}})).collect::<Vec<_>>()
    });
    let cross_uneval_items_4 = json!({
        "type": "object",
        "allOf": (0..4).map(|_| json!({"properties": {"payload": {"unevaluatedItems": false}}})).collect::<Vec<_>>()
    });
    let cross_uneval_items_5 = json!({
        "type": "object",
        "allOf": (0..5).map(|_| json!({"properties": {"payload": {"unevaluatedItems": false}}})).collect::<Vec<_>>()
    });
    let outer_reval_props_1 = json!({
        "type": "object",
        "unevaluatedProperties": false,
        "allOf": [{"properties": {"payload": {"unevaluatedProperties": false}}}]
    });
    let outer_reval_props_3 = json!({
        "type": "object",
        "unevaluatedProperties": false,
        "allOf": (0..3).map(|_| json!({"properties": {"payload": {"unevaluatedProperties": false}}})).collect::<Vec<_>>()
    });
    let outer_reval_items_3 = json!({
        "type": "object",
        "unevaluatedProperties": false,
        "allOf": (0..3).map(|_| json!({"properties": {"payload": {"unevaluatedItems": false}}})).collect::<Vec<_>>()
    });

    // Diamond `$defs` DAG (`k=40`) under `uniqueItems: true` must fail fast
    // without exponential backtracking.
    let mut diamond_defs = serde_json::Map::new();
    diamond_defs.insert("d0".into(), json!({"type": "string"}));
    for k in 1..=40 {
        let r = format!("#/$defs/d{}", k - 1);
        diamond_defs.insert(
            format!("d{k}"),
            json!({"anyOf": [{"$ref": r}, {"$ref": r}]}),
        );
    }
    let diamond_unique_dag = json!({
        "type": "object",
        "properties": {"a": {"type": "array", "uniqueItems": true, "maxItems": 64, "items": {"$ref": "#/$defs/d40"}}},
        "$defs": diamond_defs
    });

    // True depth-15 multiplicative fan-out: `l0` + `$ref` = 4 visits, so
    // depths 0..14 stay <= 4, 8 outer branches give 32 <= 32 (OK) and 9 outer
    // branches give 36 > 32 specifically at depth 15.
    let mut d15_defs = serde_json::Map::new();
    d15_defs.insert(
        "l0".into(),
        json!({"allOf": [{"minimum": 0}, {"minimum": 0}]}),
    );
    for k in 1..=14 {
        d15_defs.insert(
            format!("l{k}"),
            json!({"type": "array", "items": {"$ref": format!("#/$defs/l{}", k - 1)}}),
        );
    }
    let d15_fanout_ok = json!({
        "type": "object",
        "properties": {
            "a": {
                "type": "array",
                "allOf": (0..8).map(|_| json!({"items": {"$ref": "#/$defs/l14"}})).collect::<Vec<_>>()
            }
        },
        "$defs": d15_defs
    });
    let d15_fanout = json!({
        "type": "object",
        "properties": {
            "a": {
                "type": "array",
                "allOf": (0..9).map(|_| json!({"items": {"$ref": "#/$defs/l14"}})).collect::<Vec<_>>()
            }
        },
        "$defs": d15_defs
    });

    // True depth-15 unevaluated amplification: 14-level container chain wraps a
    // valid 2-link unevaluated chain (3 <= 4), while the 2-way `allOf` sits
    // OUTSIDE the 14 containers so depths 0..14 stay <= 3 and 6 > 4 fires at depth 15.
    let mut d15_uneval_chain = make_uneval_chain("unevaluatedProperties", 2, true);
    for _ in 0..14 {
        d15_uneval_chain = json!({"type": "object", "properties": {"a": d15_uneval_chain}});
    }
    assert!(validate_input_schema_structure(&d15_uneval_chain).is_ok());
    let d15_uneval = json!({
        "type": "object",
        "allOf": [
            {"properties": {"a": d15_uneval_chain}},
            {"properties": {"a": d15_uneval_chain}}
        ]
    });
    let mut linear_deep = json!({"type": "string"});
    for _ in 0..30 {
        linear_deep = json!({"type": "object", "properties": {"a": linear_deep}});
    }
    let mut linear_defs = serde_json::Map::new();
    linear_defs.insert("l0".into(), json!({"type": "string"}));
    for k in 1..=60 {
        linear_defs.insert(
            format!("l{k}"),
            json!({"type": "object", "properties": {"a": {"$ref": format!("#/$defs/l{}", k - 1)}}}),
        );
    }
    let linear_deep_dag = json!({
        "type": "object",
        "$ref": "#/$defs/l60",
        "$defs": linear_defs
    });

    // `$defs` DAG form of cross-container `unevaluatedProperties` (AST depth 4,
    // logical depth 22 via `$ref` so MAX_JSON_DEPTH never masks complexity DP).
    let make_defs_dag_uneval = |combinator: &str, depth: usize| {
        let mut defs = serde_json::Map::new();
        defs.insert("l0".into(), json!({"type": "object"}));
        for k in 1..=depth {
            let branch = json!({"properties": {"a": {"$ref": format!("#/$defs/l{}", k - 1)}}});
            let node = match combinator {
                "if" => json!({"if": branch, "then": true, "unevaluatedProperties": false}),
                other => json!({other: [branch], "unevaluatedProperties": false}),
            };
            defs.insert(format!("l{k}"), node);
        }
        json!({"type": "object", "$ref": format!("#/$defs/l{depth}"), "$defs": defs})
    };

    for (rejected_cost, expected_field) in [
        (
            json!({"type": "object", "properties": {"n": {"enum": int_enum_33}}}),
            "input schema enum size",
        ),
        (
            json!({"type": "object", "properties": {"n": {"allOf": allof_3_obj_enum}}}),
            "input schema costly evaluation count",
        ),
        (
            json!({"type": "object", "properties": {"n": {"allOf": allof_3_int_enum_9}}}),
            "input schema costly evaluation count",
        ),
        (
            json!({"type": "object", "properties": {"n": {"allOf": allof_9_int_enum}}}),
            "input schema costly evaluation count",
        ),
        (
            json!({"type": "object", "properties": {"s": {"allOf": allof_3_pat}}}),
            "input schema costly evaluation count",
        ),
        (
            json!({"type": "object", "allOf": [{"patternProperties": patprops_2}, {"patternProperties": patprops_2}]}),
            "input schema costly evaluation count",
        ),
        // Static `unevaluatedProperties` re-matches `patternProperties` (weight 3 x 2 = 6 per entry)
        (
            json!({"type": "object", "patternProperties": patprops_2, "unevaluatedProperties": false}),
            "input schema costly evaluation count",
        ),
        // Legacy Draft 2019-09 `$recursiveRef` / `$recursiveAnchor` (root and nested)
        (
            json!({"type": "object", "$recursiveRef": "#"}),
            "legacy input schema keyword",
        ),
        (
            json!({"type": "object", "$recursiveAnchor": true}),
            "legacy input schema keyword",
        ),
        (
            json!({"type": "object", "$defs": {"u": {"$recursiveRef": "#"}}}),
            "legacy input schema keyword",
        ),
        (
            json!({"type": "object", "properties": {"a": {"$recursiveAnchor": true}}}),
            "legacy input schema keyword",
        ),
        (
            json!({"type": "object", "properties": {"n": {"allOf": allof_2_frac_mult}}}),
            "input schema costly evaluation count",
        ),
        (
            json!({"type": "object", "properties": {"n": {"allOf": allof_3_int_mult}}}),
            "input schema costly evaluation count",
        ),
        (
            json!({"type": "object", "properties": {"n": {"allOf": allof_2_extreme_mult}}}),
            "input schema costly evaluation count",
        ),
        (
            json!({"type": "object", "properties": {"a": {"type": "array", "allOf": allof_9_contains}}}),
            "input schema costly evaluation count",
        ),
        (
            json!({"type": "object", "properties": {"n": {"allOf": allof_32_min}}}),
            "input schema complexity",
        ),
        (
            dep_schemas_3_obj_enum,
            "input schema costly evaluation count",
        ),
        (
            dep_schemas_9_small_enum,
            "input schema costly evaluation count",
        ),
        (
            json!({"type": "object", "dependentRequired": dep_req_129}),
            "input schema dependentRequired size",
        ),
        (
            json!({"type": "object", "dependentRequired": dep_req_129_empty}),
            "input schema dependentRequired size",
        ),
        (
            json!({"type": "object", "dependentRequired": {"a": ["b", "b"]}}),
            "input schema dependentRequired",
        ),
        (
            json!({"type": "object", "allOf": [
                {"dependentRequired": dep_req_20},
                {"dependentRequired": dep_req_20},
                {"dependentRequired": dep_req_20}
            ]}),
            "input schema costly evaluation count",
        ),
        (
            json!({"type": "object", "allOf": (0..9).map(|_| json!({"dependentRequired": dep_req_16})).collect::<Vec<_>>()}),
            "input schema costly evaluation count",
        ),
        (
            json!({"type": "object", "required": ["a", "a"]}),
            "input schema required",
        ),
        (
            json!({"type": "object", "allOf": allof_9_req_33}),
            "input schema costly evaluation count",
        ),
        // `uniqueItems: true` always requires `maxItems <= 64` on the same node,
        // cannot stack across `allOf`/`anyOf`/`oneOf` (weight 5 -> 5 + 5 = 10 > 8),
        // and adds with `enum` on the same array instance (5 + 4 = 9 > 8).
        (
            json!({"type": "object", "properties": {"a": {"type": "array", "uniqueItems": true}}}),
            "input schema uniqueItems",
        ),
        (
            json!({"type": "object", "properties": {"a": {"type": "array", "uniqueItems": true, "items": {"type": "string"}}}}),
            "input schema uniqueItems",
        ),
        (
            json!({"type": "object", "properties": {"a": {"type": "array", "uniqueItems": true, "items": {"type": "object"}}}}),
            "input schema uniqueItems",
        ),
        (
            json!({"type": "object", "properties": {"a": {"type": "array", "uniqueItems": true, "items": {"type": "object"}, "maxItems": 65}}}),
            "input schema uniqueItems",
        ),
        (
            json!({"type": "object", "$defs": {"arr": {"type": "array", "uniqueItems": true, "items": {"$ref": "#/$defs/arr"}}}, "properties": {"a": {"$ref": "#/$defs/arr"}}}),
            "input schema uniqueItems",
        ),
        (
            json!({"type": "object", "anyOf": [
                {"type": "array", "uniqueItems": true, "maxItems": 64},
                {"type": "array", "uniqueItems": true, "maxItems": 64}
            ]}),
            "input schema costly evaluation count",
        ),
        (
            json!({"type": "object", "properties": {"a": {"type": "array", "allOf": [
                {"uniqueItems": true, "maxItems": 64},
                {"uniqueItems": true, "maxItems": 64}
            ]}}}),
            "input schema costly evaluation count",
        ),
        (
            json!({"type": "object", "properties": {"a": {"type": "array", "uniqueItems": true, "maxItems": 64, "enum": [[1], [2]]}}}),
            "input schema costly evaluation count",
        ),
        (diamond_unique_dag, "input schema complexity"),
        (outer_reval_props_3, "input schema unevaluated complexity"),
        (outer_reval_items_3, "input schema unevaluated complexity"),
        // Cross-container exponential & cascading `unevaluatedProperties` / `unevaluatedItems`
        (
            json!({"type": "object", "anyOf": [{"properties": {"a": {"$ref": "#"}}}, {"type": "string"}], "unevaluatedProperties": false}),
            "input schema complexity",
        ),
        (
            json!({"type": "object", "oneOf": [{"properties": {"a": {"$ref": "#"}}}, {"type": "string"}], "unevaluatedProperties": false}),
            "input schema complexity",
        ),
        (
            json!({"type": "object", "if": {"properties": {"a": {"$ref": "#"}}}, "then": true, "unevaluatedProperties": false}),
            "input schema complexity",
        ),
        (
            json!({"type": "object", "allOf": [{"if": {"properties": {"a": {"$ref": "#"}}}}, {"if": {"properties": {"a": {"$ref": "#"}}}}], "unevaluatedProperties": false}),
            "input schema complexity",
        ),
        (
            make_cross_uneval_props("anyOf", 4),
            "input schema unevaluated complexity",
        ),
        (make_cross_uneval_props("if", 4), "input schema complexity"),
        (make_defs_dag_uneval("anyOf", 22), "input schema complexity"),
        (make_defs_dag_uneval("oneOf", 22), "input schema complexity"),
        (make_defs_dag_uneval("if", 22), "input schema complexity"),
        (
            make_3x_uneval("unevaluatedProperties", 2, true),
            "input schema unevaluated complexity",
        ),
        (
            json!({"type": "object", "properties": {"a": make_3x_uneval("unevaluatedItems", 2, false)}}),
            "input schema unevaluated complexity",
        ),
        (
            make_nonbool_uneval_items_dag(6),
            "input schema unevaluated complexity",
        ),
        (
            make_dyn_nonbool_uneval_props_dag(6),
            "input schema unevaluated complexity",
        ),
        (
            cascade_costly_schema,
            "input schema costly evaluation count",
        ),
        (cascade_deep_schema, "input schema complexity"),
        (cascade_2lvl_nocost, "input schema complexity"),
        (cross_uneval_props_5, "input schema unevaluated complexity"),
        (cross_uneval_items_5, "input schema unevaluated complexity"),
        (
            json!({"type": "object", "properties": {"a": {"$ref": "#/$defs/arr"}}, "$defs": {"arr": {"type": "array", "contains": {"$ref": "#/$defs/arr"}, "unevaluatedItems": false}}}),
            "input schema unevaluated complexity",
        ),
        (
            json!({"type": "object", "properties": {"a": {"$ref": "#/$defs/arr"}}, "$defs": {"arr": {"type": "array", "anyOf": [{"items": {"$ref": "#/$defs/arr"}}, {"type": "number"}], "unevaluatedItems": false}}}),
            "input schema complexity",
        ),
        // Depth-15 multiplicative fan-out & unevaluated amplification
        (d15_fanout, "input schema complexity"),
        (d15_uneval, "input schema unevaluated complexity"),
    ] {
        assert_eq!(
            validate_input_schema_structure(&rejected_cost),
            Err(ValidationError::InvalidField(expected_field)),
            "expected `{expected_field}` rejection: {rejected_cost}"
        );
    }

    // Valid IPv6 / userinfo root `$id`, bounded `uniqueItems` (`maxItems <= 64`,
    // including single-branch unions and separate-depth `items` composition),
    // mutually exclusive multi-type keywords (`["array", "integer"]`),
    // `$recursiveRef`/`$recursiveAnchor` as property names, string/bounded enums,
    // `oneOf` mixing `pattern` and `multipleOf`, bounded `allOf`,
    // `dependentRequired`, recursive `unevaluatedItems` with `items` /
    // `prefixItems`, static recursive `unevaluatedProperties`, deep linear
    // chains, and `allOf` + `unevaluatedProperties` extending a base definition.
    for valid_extra in [
        json!({"$id":"http://[::1]:8080/schema.json","type":"object"}),
        json!({"$id":"https://user:pass@example.com/schema.json","type":"object"}),
        json!({"$id":"https://user%5B1%5D@example.com/schema.json","type":"object"}),
        json!({"$id":"foo/bar:baz","type":"object"}),
        json!({"type":"object","properties":{"$recursiveRef":{"type":"string"},"$recursiveAnchor":{"type":"boolean"}}}),
        json!({"type":"object","properties":{"n":{"enum": int_enum_32}}}),
        json!({"type":"object","properties":{"n":{"allOf":[{"enum": int_enum_9},{"enum": int_enum_9}]}}}),
        json!({"type":"object","properties":{"n":{"allOf": (0..8).map(|_| json!({"enum": int_enum_8})).collect::<Vec<_>>()}}}),
        json!({"type":"object","properties":{"s":{"enum": str_enum_100}}}),
        json!({"type":"object","properties":{"s":{"allOf": allof_2_pat}}}),
        json!({"type":"object","patternProperties": patprops_2}),
        json!({"type":"object","patternProperties": patprops_1,"unevaluatedProperties":false}),
        json!({"type":"object","patternProperties": patprops_2,"additionalProperties":false,"unevaluatedProperties":false}),
        outer_reval_props_1,
        d15_fanout_ok,
        // Depth-0 `uniqueItems` (weight 5 on array) must not mix with depth-1
        // `items: {multipleOf: 2}` (weight 4 on elements) across `allOf`.
        json!({
            "type": "object",
            "allOf": [
                {"properties": {"x": {"uniqueItems": true, "maxItems": 64}}},
                {"properties": {"x": {"items": {"multipleOf": 2}}}}
            ]
        }),
        // Mutually exclusive type keywords (`multipleOf` on integer, `uniqueItems`
        // on array) on the same node must not double-charge.
        json!({
            "type": "object",
            "properties": {
                "v": {"type": ["array", "integer"], "multipleOf": 2, "uniqueItems": true, "maxItems": 64}
            }
        }),
        // Single bounded `uniqueItems` under `anyOf` is safe because union
        // schemas validate via `is_valid` (`MaxItems` priority 23 < `UniqueItems` 35).
        json!({
            "type": "object",
            "properties": {
                "v": {"anyOf": [{"type": "array", "uniqueItems": true, "maxItems": 64}, {"type": "string"}]}
            }
        }),
        json!({
            "type":"object",
            "properties":{
                "v":{"oneOf":[{"type":"string","pattern":"^[a-z]+$"},{"type":"number","multipleOf":0.01}]}
            }
        }),
        json!({"type":"object","properties":{"n":{"allOf":[{"multipleOf":2},{"multipleOf":5}]}}}),
        json!({"type":"object","properties":{"n":{"multipleOf":1e-323}}}),
        json!({"type":"object","properties":{"n":{"allOf": allof_31_min}}}),
        dep_schemas_2_obj_enum,
        json!({"type":"object","dependentRequired": dep_req_128}),
        json!({"type":"object","allOf": (0..8).map(|_| json!({"dependentRequired": dep_req_16})).collect::<Vec<_>>()}),
        json!({"type":"object","required": req_33}),
        make_cross_uneval_props("anyOf", 3),
        make_3x_uneval("unevaluatedProperties", 1, true),
        cross_uneval_props_4,
        cross_uneval_items_4,
        linear_deep,
        linear_deep_dag,
        json!({
            "type":"object",
            "unevaluatedProperties":{"$ref":"#"}
        }),
        json!({
            "type":"object",
            "$ref":"#/$defs/base",
            "properties":{"extra":{"type":"string"}},
            "unevaluatedProperties":false,
            "$defs":{"base":{"type":"object","properties":{"price":{"type":"number","multipleOf":0.01}}}}
        }),
        json!({
            "type":"object",
            "allOf":[{"$ref":"#/$defs/base"},{"properties":{"extra":{"type":"string"}}}],
            "unevaluatedProperties":false,
            "$defs":{"base":{"type":"object","properties":{"qty":{"type":"integer","multipleOf":2},"sku":{"type":"string","pattern":"^[A-Z]+$"}}}}
        }),
        json!({
            "type":"object",
            "$defs":{"arr":{"type":"array","items":{"$ref":"#/$defs/arr"},"unevaluatedItems":false}},
            "properties":{"a":{"$ref":"#/$defs/arr"}}
        }),
        json!({
            "type":"object",
            "$defs":{"tup":{"type":"array","prefixItems":[{"$ref":"#/$defs/tup"}],"unevaluatedItems":false}},
            "properties":{"a":{"$ref":"#/$defs/tup"}}
        }),
        json!({
            "type":"object",
            "properties":{"a":{"type":"array","uniqueItems":true,"items":{"type":"object"},"maxItems":64}}
        }),
        json!({
            "type":"object",
            "not":{"properties":{"not":{"properties":{"not":{"properties":{"not":{"properties":{"not":{"type":"string"}}}}}}}}}
        }),
    ] {
        assert!(
            validate_input_schema_structure(&valid_extra).is_ok(),
            "expected valid schema to pass: {valid_extra}"
        );
    }

    // Exact RFC 6901 JSON Pointer paths for `uniqueItems: true` rejections
    // (nested property with `~`/`/`, Pass-2 `x-ext` `$ref`, and `anyOf`/`oneOf`
    // without `maxItems`).
    for (schema, expected_path) in [
        (
            json!({"type":"object","properties":{"a/b~c":{"type":"array","uniqueItems":true}}}),
            "/input_schema/properties/a~1b~0c/uniqueItems",
        ),
        (
            json!({"type":"object","x-ext":{"u":{"type":"array","uniqueItems":true}},"properties":{"a":{"$ref":"#/x-ext/u"}}}),
            "/input_schema/properties/a/$ref",
        ),
        (
            json!({"type":"object","anyOf":[{"type":"array","uniqueItems":true}]}),
            "/input_schema/anyOf/0/uniqueItems",
        ),
        (
            json!({"type":"object","oneOf":[{"properties":{"a":{"$ref":"#/$defs/u"}}}],"$defs":{"u":{"type":"array","uniqueItems":true}}}),
            "/input_schema/$defs/u/uniqueItems",
        ),
    ] {
        let bad_tool = ToolDefinition {
            description: Some("Unique path test".into()),
            input_schema: Some(schema),
            annotations: None,
            spec: ToolSpec::Command {
                program: "/bin/echo".into(),
                io: IoMode::Text,
                args: Vec::new(),
                cwd: "/tmp".into(),
                env: BTreeMap::new(),
                account_id: None,
                target_selector: TargetSelector::Fixed {
                    node_ids: vec![NodeId::new()],
                },
                runtime_ms: 1_000,
                max_output_bytes: 1_024,
            },
        };
        let Err(err) = bad_tool.validate_source(false) else {
            return Err("expected uniqueItems rejection".into());
        };
        assert_eq!(err.path, expected_path);
        assert_eq!(
            err.error,
            ValidationError::InvalidField("input schema uniqueItems")
        );
    }

    // 7. `inspect_input_schema` catches `$anchor`/`$dynamicAnchor` in
    //    `definitions` (preserving pinned `$ref` paths), transitive `x-ext`
    //    meta-validation via `definitions` anchors, and unreferenced
    //    `definitions` regexes.
    for (schema, expected_path) in [
        (
            json!({
                "type":"object",
                "definitions":{"s":{"$anchor":"item","pattern":"["}},
                "then":{"$ref":"#item"}
            }),
            "/then/$ref",
        ),
        (
            json!({
                "type":"object",
                "definitions":{"s":{"$dynamicAnchor":"item","pattern":"["}},
                "then":{"$dynamicRef":"#item"}
            }),
            "/then/$dynamicRef",
        ),
        (
            json!({
                "type":"object",
                "definitions":{"unused":{"type":"string","pattern":"["}}
            }),
            "/definitions/unused/pattern",
        ),
    ] {
        let err = efferian_protocol::inspect_input_schema(
            &schema,
            |_| Ok(()),
            |pat, _| if pat == "[" { Err(()) } else { Ok(()) },
            |path| path,
        );
        assert_eq!(err, Err(expected_path.to_owned()), "schema: {schema}");
    }
    let x_ext_via_defs_anchor_err = efferian_protocol::inspect_input_schema(
        &json!({
            "type":"object",
            "x-ext":{"bad":{"required":42}},
            "definitions":{"bridge":{"$anchor":"anc","$ref":"#/x-ext/bad"}},
            "properties":{"x":{"$ref":"#anc"}}
        }),
        |target| {
            if target == &json!({"required": 42}) {
                Err(())
            } else {
                Ok(())
            }
        },
        |_, _| Ok(()),
        |path| path,
    );
    assert_eq!(
        x_ext_via_defs_anchor_err,
        Err("/properties/x/$ref".to_owned())
    );

    // 8. `summarize_input_schema` reports `has_union` and cache weight scaling
    //    under `not` and per-pattern regex overhead in a single pass.
    let big_const = "A".repeat(100_000);
    let flat_const = json!({"type": "object", "properties": {"x": {"const": big_const}}});
    let not4_const = json!({
        "type": "object",
        "not": {"not": {"not": {"not": {"const": big_const}}}}
    });
    let one_pat =
        json!({"type": "object", "properties": {"a": {"type": "string", "pattern": "^a$"}}});
    let four_pats = json!({
        "type": "object",
        "properties": {
            "a": {"type": "string", "pattern": "^a$"},
            "b": {"type": "string", "pattern": "^a$"},
            "c": {"type": "string", "pattern": "^a$"},
            "d": {"type": "string", "pattern": "^a$"}
        }
    });
    let flat_summary = efferian_protocol::summarize_input_schema(&flat_const)?;
    let not4_summary = efferian_protocol::summarize_input_schema(&not4_const)?;
    let one_pat_summary = efferian_protocol::summarize_input_schema(&one_pat)?;
    let four_pats_summary = efferian_protocol::summarize_input_schema(&four_pats)?;
    assert!(!flat_summary.has_union);
    assert!(!not4_summary.has_union);
    assert!(
        efferian_protocol::summarize_input_schema(
            &json!({"type": "object", "anyOf": [{"type": "object"}]})
        )?
        .has_union
    );
    assert!(
        efferian_protocol::summarize_input_schema(
            &json!({"type": "object", "properties": {"x": {"oneOf": [{"type": "string"}]}}})
        )?
        .has_union
    );
    assert!(
        not4_summary.cache_bytes(16) >= flat_summary.cache_bytes(16) * 4,
        "expected not=4 const estimate ({}) >= 4x flat ({})",
        not4_summary.cache_bytes(16),
        flat_summary.cache_bytes(16)
    );
    let fixed_strategy = efferian_protocol::INPUT_SCHEMA_PATTERN_SIZE_LIMIT_BYTES * 12;
    let per_thread_cache = efferian_protocol::INPUT_SCHEMA_PATTERN_DFA_SIZE_LIMIT_BYTES * 3
        + efferian_protocol::INPUT_SCHEMA_PATTERN_SIZE_LIMIT_BYTES * 2;
    assert_eq!(
        one_pat_summary.cache_bytes(5),
        one_pat_summary.structural_bytes + fixed_strategy + per_thread_cache * 5,
        "cache_bytes must account for fixed Strategy (192 KiB) plus 5 per-thread caches"
    );
    let expected_pat_delta = 3 * (fixed_strategy + per_thread_cache * 4);
    assert!(
        four_pats_summary.cache_bytes(4) >= one_pat_summary.cache_bytes(4) + expected_pat_delta,
        "expected repeated patterns estimate ({}) to scale per occurrence from ({})",
        four_pats_summary.cache_bytes(4),
        one_pat_summary.cache_bytes(4)
    );
    assert!(
        one_pat_summary.cache_bytes(16) > one_pat_summary.cache_bytes(4),
        "cache_bytes must scale with fixed validator thread count"
    );

    // 8b. Compile-time uncached DAG expansion inside `unevaluatedProperties` /
    //     `unevaluatedItems` (same-instance diamonds, cross-container nesting,
    //     single-level cloned subtrees, and nested `x-*` `$ref` cloning) must
    //     be rejected before `jsonschema::build` can blow up memory.
    let mut prop_defs = serde_json::Map::new();
    for level in 0..7 {
        let next = format!("#/$defs/d{}", level + 1);
        prop_defs.insert(
            format!("d{level}"),
            json!({"if": true, "then": {"$ref": next}, "else": {"$ref": next}}),
        );
    }
    let mut leaf_props = serde_json::Map::new();
    for idx in 0..40 {
        leaf_props.insert(format!("k{idx:02}_{}", "a".repeat(500)), json!(true));
    }
    prop_defs.insert("d7".into(), json!({"properties": leaf_props}));
    let mut root_props = serde_json::Map::new();
    for idx in 0..30 {
        root_props.insert(
            format!("p{idx}"),
            json!({"$ref": "#/$defs/d0", "unevaluatedProperties": false}),
        );
    }
    let uneval_prop_bomb = json!({
        "type": "object",
        "$defs": prop_defs,
        "properties": root_props,
    });
    assert_eq!(
        efferian_protocol::summarize_input_schema(&uneval_prop_bomb)
            .err()
            .map(|e| e.error),
        Some(ValidationError::InvalidField(
            "input schema unevaluated complexity"
        ))
    );

    let mut item_defs = serde_json::Map::new();
    for level in 0..7 {
        let next = format!("#/$defs/d{}", level + 1);
        item_defs.insert(
            format!("d{level}"),
            json!({"if": true, "then": {"$ref": next}, "else": {"$ref": next}}),
        );
    }
    item_defs.insert("d7".into(), json!({"prefixItems": vec![json!(true); 20]}));
    let mut item_root_props = serde_json::Map::new();
    for idx in 0..10 {
        item_root_props.insert(
            format!("a{idx}"),
            json!({"$ref": "#/$defs/d0", "unevaluatedItems": false}),
        );
    }
    let uneval_item_bomb = json!({
        "type": "object",
        "$defs": item_defs,
        "properties": item_root_props,
    });
    assert_eq!(
        efferian_protocol::summarize_input_schema(&uneval_item_bomb)
            .err()
            .map(|e| e.error),
        Some(ValidationError::InvalidField(
            "input schema unevaluated complexity"
        ))
    );

    // Cross-container `unevaluatedProperties` nesting via `additionalProperties`
    // and `unevaluatedItems` nesting via `items: true` + `unevaluatedItems`.
    let mut cross_prop_defs = serde_json::Map::new();
    for level in 0..10 {
        let next = format!("#/$defs/l{}", level + 1);
        cross_prop_defs.insert(
            format!("l{level}"),
            json!({
                "if": {},
                "then": {"additionalProperties": {"$ref": next, "unevaluatedProperties": false}},
                "else": {"additionalProperties": {"$ref": next, "unevaluatedProperties": false}}
            }),
        );
    }
    cross_prop_defs.insert("l10".into(), json!({"type": "object"}));
    let cross_prop_bomb = json!({
        "type": "object",
        "$defs": cross_prop_defs,
        "$ref": "#/$defs/l0",
        "unevaluatedProperties": false
    });
    assert_eq!(
        efferian_protocol::summarize_input_schema(&cross_prop_bomb)
            .err()
            .map(|e| e.error),
        Some(ValidationError::InvalidField(
            "input schema unevaluated complexity"
        ))
    );

    let mut cross_item_defs = serde_json::Map::new();
    for level in 0..10 {
        let next = format!("#/$defs/i{}", level + 1);
        cross_item_defs.insert(
            format!("i{level}"),
            json!({
                "if": {},
                "then": {"items": true, "unevaluatedItems": {"$ref": next, "unevaluatedItems": false}},
                "else": {"items": true, "unevaluatedItems": {"$ref": next, "unevaluatedItems": false}}
            }),
        );
    }
    cross_item_defs.insert("i10".into(), json!({"type": "array"}));
    let cross_item_bomb = json!({
        "type": "object",
        "$defs": cross_item_defs,
        "properties": {"a": {"$ref": "#/$defs/i0", "unevaluatedItems": false}}
    });
    assert_eq!(
        efferian_protocol::summarize_input_schema(&cross_item_bomb)
            .err()
            .map(|e| e.error),
        Some(ValidationError::InvalidField(
            "input schema unevaluated complexity"
        ))
    );

    // Single-level `unevaluatedProperties` DAG cloning large `x-pad` subtree.
    let mut pad_defs = serde_json::Map::new();
    for level in 0..6 {
        let next = format!("#/$defs/p{}", level + 1);
        pad_defs.insert(
            format!("p{level}"),
            json!({"if": true, "then": {"$ref": next}, "else": {"$ref": next}}),
        );
    }
    pad_defs.insert(
        "p6".into(),
        json!({"additionalProperties": {"x-pad": "X".repeat(128 * 1024)}}),
    );
    let uneval_clone_bomb = json!({
        "type": "object",
        "$defs": pad_defs,
        "$ref": "#/$defs/p0",
        "unevaluatedProperties": false
    });
    assert_eq!(
        efferian_protocol::summarize_input_schema(&uneval_clone_bomb)
            .err()
            .map(|e| e.error),
        Some(ValidationError::InvalidField(
            "input schema unevaluated complexity"
        ))
    );

    // Nested `x-*` annotation `$ref` chain without `unevaluated*` or `not`.
    let mut nested_x = json!({"type": "string", "x-pad": "P".repeat(128 * 1024)});
    for level in (0..20).rev() {
        nested_x = json!({"type": "object", format!("x-{level}"): nested_x});
    }
    let mut x_props = serde_json::Map::new();
    let mut ptr = String::from("#");
    for level in 0..20 {
        ptr.push_str(&format!("/x-{level}"));
        x_props.insert(format!("p{level}"), json!({"$ref": ptr}));
    }
    let x_chain_bomb = json!({
        "type": "object",
        "x-0": nested_x["x-0"],
        "properties": x_props
    });
    assert_eq!(
        efferian_protocol::summarize_input_schema(&x_chain_bomb)
            .err()
            .map(|e| e.error),
        Some(ValidationError::InvalidField("input schema size"))
    );

    // 8c. Inherited `ctx.location()` prefix amplification under `unevaluated*`,
    //     `Discriminator::compile` string/key cloning across 3-branch `anyOf`,
    //     nested `const`/`enum` cloning, `format`/`content*` under `unevaluated*`,
    //     root `$id` absolute URI copies, nested annotation keys, and `$ref`
    //     to `SchemaMap` containers.
    let loc_key = "k".repeat(120 * 1024);
    let loc_bomb = json!({
        "type": "object",
        "$defs": {
            "leaf": {
                "additionalProperties": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 100,
                    "format": "x",
                    "contentMediaType": "y",
                    "contentEncoding": "z"
                }
            }
        },
        "properties": {
            loc_key: {"$ref": "#/$defs/leaf", "unevaluatedProperties": false}
        }
    });
    assert_eq!(
        efferian_protocol::summarize_input_schema(&loc_bomb)
            .err()
            .map(|e| e.error),
        Some(ValidationError::InvalidField(
            "input schema unevaluated complexity"
        ))
    );

    let mut disc_props = serde_json::Map::new();
    for idx in 0..20 {
        disc_props.insert(
            format!("p{idx}"),
            json!({"anyOf": [{"$ref": "#/$defs/a"}, {"$ref": "#/$defs/b"}, {"$ref": "#/$defs/c"}]}),
        );
    }
    let disc_bomb = json!({
        "type": "object",
        "$defs": {
            "a": {"required": ["k"], "properties": {"k": {"const": "A".repeat(32 * 1024)}}},
            "b": {"required": ["k"], "properties": {"k": {"const": "B".repeat(32 * 1024)}}},
            "c": {"required": ["k"], "properties": {"k": {"const": "C".repeat(32 * 1024)}}}
        },
        "properties": disc_props
    });
    assert_eq!(
        efferian_protocol::summarize_input_schema(&disc_bomb)
            .err()
            .map(|e| e.error),
        Some(ValidationError::InvalidField("input schema size"))
    );

    let mut nested_const = json!({"type": "string", "const": "C".repeat(64 * 1024)});
    for _ in 0..24 {
        nested_const = json!({"const": nested_const});
    }
    let mut const_props = serde_json::Map::new();
    let mut ptr = String::from("#/x-0");
    for level in 0..24 {
        const_props.insert(format!("p{level}"), json!({"$ref": ptr}));
        ptr.push_str("/const");
    }
    let const_bomb = json!({
        "type": "object",
        "x-0": nested_const,
        "properties": const_props
    });
    assert_eq!(
        efferian_protocol::summarize_input_schema(&const_bomb)
            .err()
            .map(|e| e.error),
        Some(ValidationError::InvalidField("input schema size"))
    );

    let mut nested_enum = json!({"type": "string", "enum": ["E".repeat(64 * 1024)]});
    for _ in 0..16 {
        nested_enum = json!({"enum": [nested_enum]});
    }
    let mut enum_props = serde_json::Map::new();
    let mut ptr = String::from("#/x-0");
    for level in 0..16 {
        enum_props.insert(format!("p{level}"), json!({"$ref": ptr}));
        ptr.push_str("/enum/0");
    }
    let enum_bomb = json!({
        "type": "object",
        "x-0": nested_enum,
        "properties": enum_props
    });
    assert_eq!(
        efferian_protocol::summarize_input_schema(&enum_bomb)
            .err()
            .map(|e| e.error),
        Some(ValidationError::InvalidField("input schema size"))
    );

    let mut fmt_defs = serde_json::Map::new();
    for level in 0..6 {
        let next = format!("#/$defs/f{}", level + 1);
        fmt_defs.insert(
            format!("f{level}"),
            json!({"if": true, "then": {"$ref": next}, "else": {"$ref": next}}),
        );
    }
    fmt_defs.insert(
        "f6".into(),
        json!({
            "additionalProperties": {
                "format": "F".repeat(32 * 1024),
                "contentMediaType": "M".repeat(32 * 1024),
                "contentEncoding": "E".repeat(32 * 1024)
            }
        }),
    );
    let fmt_bomb = json!({
        "type": "object",
        "$defs": fmt_defs,
        "$ref": "#/$defs/f0",
        "unevaluatedProperties": false
    });
    assert_eq!(
        efferian_protocol::summarize_input_schema(&fmt_bomb)
            .err()
            .map(|e| e.error),
        Some(ValidationError::InvalidField(
            "input schema unevaluated complexity"
        ))
    );

    let short_id = efferian_protocol::summarize_input_schema(&json!({
        "$id": "https://example.com/a.json",
        "type": "object",
        "properties": {"a": {"type": "number"}, "b": {"type": "number"}}
    }))?;
    let longer_id = efferian_protocol::summarize_input_schema(&json!({
        "$id": "https://example.com/abcd.json",
        "type": "object",
        "properties": {"a": {"type": "number"}, "b": {"type": "number"}}
    }))?;
    assert!(
        longer_id.structural_bytes >= short_id.structural_bytes + 3 * 7,
        "root $id growth must scale across compiled nodes and keywords"
    );
    let huge_id_bomb = json!({
        "$id": format!("https://example.com/{}", "a".repeat(160 * 1024)),
        "type": "object",
        "properties": {"a": {"type": "number"}, "b": {"type": "number"}, "c": {"type": "number"}}
    });
    assert_eq!(
        efferian_protocol::summarize_input_schema(&huge_id_bomb)
            .err()
            .map(|e| e.error),
        Some(ValidationError::InvalidField("input schema size"))
    );

    let ann_key_short = efferian_protocol::summarize_input_schema(&json!({
        "type": "object",
        "$ref": "#/x",
        "x": {"x-a": "a"}
    }))?;
    let ann_key_long = efferian_protocol::summarize_input_schema(&json!({
        "type": "object",
        "$ref": "#/x",
        "x": {"x-aaaaaaaaaaaaaaaaaaaa": "a"}
    }))?;
    assert!(
        ann_key_long.structural_bytes >= ann_key_short.structural_bytes + 19 * 6,
        "nested unknown annotation keys must count toward extra_clone_bytes"
    );

    for bad_ref in ["#/$defs", "#/properties", "#/patternProperties"] {
        let map_ref = json!({
            "type": "object",
            "$defs": {"x": {"type": "string"}},
            "properties": {"p": {"$ref": bad_ref}},
            "patternProperties": {"^a": {"type": "string"}}
        });
        assert_eq!(
            efferian_protocol::summarize_input_schema(&map_ref)
                .err()
                .map(|e| e.error),
            Some(ValidationError::InvalidField("input schema reference")),
            "SchemaMap $ref target {bad_ref} must be rejected"
        );
    }

    // 9. Oversized `spec.env` / `spec.query` / `spec.headers` keys truncate
    //    `ToolValidationError::path` segments to `MAX_ERROR_PATH_SEGMENT_BYTES`.
    let huge_key = "~".repeat(200);
    let bad_env = ToolDefinition {
        description: Some("Env test".into()),
        input_schema: Some(json!({"type":"object"})),
        annotations: None,
        spec: ToolSpec::Command {
            program: "/bin/echo".into(),
            io: IoMode::Text,
            args: Vec::new(),
            cwd: "/tmp".into(),
            env: BTreeMap::from([(huge_key.clone(), EnvBinding::Literal { value: "x".into() })]),
            account_id: None,
            target_selector: TargetSelector::Fixed {
                node_ids: vec![NodeId::new()],
            },
            runtime_ms: 1_000,
            max_output_bytes: 1_024,
        },
    };
    let Err(env_err) = bad_env.validate_source(false) else {
        return Err("expected oversized env key error".into());
    };
    assert_eq!(env_err.path, "/spec/env");

    let bad_header_key = "~".repeat(128);
    let bad_http_header = ToolDefinition {
        description: Some("Header test".into()),
        input_schema: Some(json!({
            "type":"object",
            "properties":{"v":{"type":"string"}},
            "required":["v"]
        })),
        annotations: None,
        spec: ToolSpec::Http {
            method: HttpMethod::Get,
            base_url: "https://example.com".into(),
            path_segments: Vec::new(),
            headers: BTreeMap::from([(bad_header_key, ArgBinding::Arg { name: "v".into() })]),
            query: BTreeMap::new(),
            body: None,
            account_id: None,
            target_selector: TargetSelector::Fixed {
                node_ids: vec![NodeId::new()],
            },
            runtime_ms: 1_000,
            max_output_bytes: 1_024,
        },
    };
    bad_http_header.validate_source(false)?;
    let Err(header_err) = bad_http_header.validate_example(&serde_json::Map::from_iter([(
        "v".into(),
        json!("bad\nval"),
    )])) else {
        return Err("expected invalid header value error".into());
    };
    assert_eq!(header_err.path, "/spec/headers");

    // 10. `validate_ssh_path` and `validate_absolute_path_syntax` (`cwd`) reject
    //     trailing `/.` / `/./`, while allowing valid directory trailing `/` on `cwd`.
    assert!(efferian_protocol::validate_ssh_path("/etc/ssh/known_hosts").is_ok());
    assert!(efferian_protocol::validate_absolute_path_syntax("/").is_ok());
    assert!(efferian_protocol::validate_absolute_path_syntax("/work/").is_ok());
    for dir_path in ["/etc/ssh/", "/etc/ssh/.", "/."] {
        assert!(
            efferian_protocol::validate_ssh_path(dir_path).is_err(),
            "expected SSH path rejection for {dir_path}"
        );
    }
    for dot_cwd in ["/work/.", "/work/./", "/work/.///", "/.", "/./"] {
        assert!(
            efferian_protocol::validate_absolute_path_syntax(dot_cwd).is_err(),
            "expected cwd rejection for {dot_cwd}"
        );
    }

    // 11. `ArgBinding::resolve_text` normalizes `-0.0` / `0.0` to `"0"` directly.
    let mut rem = 64usize;
    let neg_zero_num = serde_json::Number::from_f64(-0.0).ok_or("f64")?;
    let args = serde_json::Map::from_iter([("n".into(), Value::Number(neg_zero_num))]);
    let text = ArgBinding::Arg { name: "n".into() }.resolve_text(&args, &mut rem)?;
    assert_eq!(text, "0");
    assert_eq!(rem, 63);
    Ok(())
}

#[test]
fn execution_detail_versions_http_url_lower_bound_and_zeroizing_secret_decode() -> Result {
    // ExecutionDetail rejects tool_version and credential_version > i64::MAX.
    let over_i64 = (i64::MAX as u64) + 1;
    let base_detail = json!({
        "hub_id": HubId::new(),
        "history_id": HistoryId::new(),
        "origin_history_id": HistoryId::new(),
        "caller_principal_id": PrincipalId::new_user(),
        "request_id": RequestId::new(),
        "execution_id": ExecutionId::new(),
        "invoke_kind": "tool_test",
        "tool_id": ToolId::new(),
        "tool_version": 1,
        "definition_digest": "0".repeat(64),
        "public_name": "summary",
        "node_id": NodeId::new(),
        "runtime_ms": 1000,
        "max_output_bytes": 4096,
        "output_budget": {"stdout_bytes": 3072, "stderr_bytes": 1024},
        "revision": 1,
        "state": "succeeded",
        "access": "withheld",
        "preview_truncated": false,
        "summary": {"truncated": false, "stdout_truncated": false, "stderr_truncated": false}
    });
    assert!(serde_json::from_value::<ExecutionDetail>(base_detail.clone()).is_ok());

    let mut bad_tool_ver = base_detail.clone();
    bad_tool_ver["tool_version"] = json!(over_i64);
    assert!(serde_json::from_value::<ExecutionDetail>(bad_tool_ver).is_err());

    let mut bad_cred_ver = base_detail;
    bad_cred_ver["credential_version"] = json!(over_i64);
    assert!(serde_json::from_value::<ExecutionDetail>(bad_cred_ver).is_err());

    // Dynamic HTTP path_segments are included in the authoring URL length lower bound.
    let prefix = "https://example.com/";
    let base_url = format!(
        "{prefix}{}",
        "a".repeat(MAX_HTTP_URL_BYTES - prefix.len() - 1)
    );
    let http_def = ToolDefinition {
        description: Some("long url".into()),
        input_schema: Some(json!({
            "type": "object",
            "properties": {"seg": {"type": "string"}},
            "required": ["seg"]
        })),
        annotations: None,
        spec: ToolSpec::Http {
            method: HttpMethod::Get,
            base_url,
            path_segments: vec![ArgBinding::Arg { name: "seg".into() }],
            query: BTreeMap::new(),
            headers: BTreeMap::new(),
            body: None,
            account_id: None,
            target_selector: target(),
            runtime_ms: 100,
            max_output_bytes: MAX_OUTPUT_BYTES,
        },
    };
    assert!(http_def.validate_source(false).is_err());

    // Direct zeroizing secret decoders accept out-of-order `"kind"` and reject
    // cross-variant or duplicate fields.
    let bearer: HttpAuthSecret = serde_json::from_str(r#"{"token":"s3cr3t","kind":"bearer"}"#)?;
    assert!(matches!(bearer, HttpAuthSecret::Bearer { .. }));
    assert!(
        serde_json::from_str::<HttpAuthSecret>(r#"{"token":"a","name":"X-Api","kind":"bearer"}"#)
            .is_err()
    );
    assert!(
        serde_json::from_str::<HttpAuthSecret>(r#"{"token":"a","token":"b","kind":"bearer"}"#)
            .is_err()
    );

    let kv: AccountSecretPayload =
        serde_json::from_str(r#"{"entries":{"KEY":"val"},"kind":"secret_kv"}"#)?;
    assert_eq!(kv.kind(), AccountKind::SecretKv);
    assert!(
        serde_json::from_str::<AccountSecretPayload>(
            r#"{"entries":{"K":"1","K":"2"},"kind":"secret_kv"}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<AccountSecretPayload>(
            r#"{"entries":{"K":"1"},"private_key_pem":"x","kind":"secret_kv"}"#
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn input_schema_pattern_budget_bounds_length_escapes_and_inline_flags() -> Result {
    // Raw pattern length and ECMA-262 shorthand/property/control escape bounds.
    let pat_512 = "a".repeat(MAX_INPUT_SCHEMA_PATTERN_BYTES);
    let pat_513 = "a".repeat(MAX_INPUT_SCHEMA_PATTERN_BYTES + 1);
    assert!(
        validate_input_schema_structure(&json!({
            "type": "object",
            "properties": {"s": {"type": "string", "pattern": pat_512}}
        }))
        .is_ok()
    );
    let err_513 = summarize_input_schema(&json!({
        "type": "object",
        "properties": {"s": {"type": "string", "pattern": pat_513}}
    }))
    .err()
    .ok_or("expected >512B pattern rejection")?;
    assert_eq!(err_513.path, "/properties/s/pattern");
    assert_eq!(
        err_513.error,
        ValidationError::InvalidField("input schema pattern size")
    );
    assert!(
        summarize_input_schema(&json!({
            "type": "object",
            "patternProperties": {pat_513: {"type": "string"}}
        }))
        .is_err()
    );
    let esc_16 = r"\s".repeat(MAX_INPUT_SCHEMA_PATTERN_ESCAPES);
    let esc_17 = r"\s".repeat(MAX_INPUT_SCHEMA_PATTERN_ESCAPES + 1);
    let literal_backslash_s = r"\\s".repeat(24);
    assert!(
        validate_input_schema_structure(&json!({
            "type": "object",
            "properties": {
                "ok_esc": {"type": "string", "pattern": esc_16},
                "ok_lit": {"type": "string", "pattern": literal_backslash_s},
                "ok_prop": {"type": "string", "pattern": r"\p{L}".repeat(MAX_INPUT_SCHEMA_PATTERN_ESCAPES)},
                "ok_noncap": {"type": "string", "pattern": "^(?:foo|bar)$"},
                "ok_named": {"type": "string", "pattern": "^(?<id>[a-z]+)$"},
                "ok_class_literal": {"type": "string", "pattern": r"^[(?i:a)]+$"},
                "ok_class_escaped_bracket": {"type": "string", "pattern": r"^[\](?i:a)]+$"},
                "ok_escaped_paren": {"type": "string", "pattern": r"^\(?i:a\)$"}
            }
        }))
        .is_ok()
    );
    for bad_pat in [
        esc_17,
        r"\d".repeat(MAX_INPUT_SCHEMA_PATTERN_ESCAPES + 1),
        r"\w".repeat(MAX_INPUT_SCHEMA_PATTERN_ESCAPES + 1),
        r"\cA".repeat(MAX_INPUT_SCHEMA_PATTERN_ESCAPES + 1),
        r"\p{L}".repeat(MAX_INPUT_SCHEMA_PATTERN_ESCAPES + 1),
        r"\P{L}".repeat(MAX_INPUT_SCHEMA_PATTERN_ESCAPES + 1),
    ] {
        let err = summarize_input_schema(&json!({
            "type": "object",
            "$defs": {"p": {"type": "string", "pattern": bad_pat}}
        }))
        .err()
        .ok_or("expected >16 escapes rejection")?;
        assert_eq!(err.path, "/$defs/p/pattern");
        assert_eq!(
            err.error,
            ValidationError::InvalidField("input schema pattern size")
        );
    }

    // Inline flag groups outside character classes, malformed named-group
    // headers, and non-letter `\c` control escapes are forbidden upfront.
    let case_fold_bomb = format!("(?i:{})", vec![r"[\x01-\U0010ffff]"; 16].join("|"));
    for bad_flag_pat in [
        case_fold_bomb.as_str(),
        "(?i)abc",
        "(?m:^abc$)",
        "(?-u:abc)",
        r"[\\](?i:a)",
        "[[a](?i:a)",
        r"\\(?i:a)",
        r"^(?<a[>(?i:x))$",
        r"^(?<_[>(?i:x))$",
        r"^(?<α[>(?i:x))$",
        r"^(?<>a)$",
        r"^(?<1a>a)$",
        r"^(?<a)$",
        r"(?<=a)b",
        r"\c[(?i:a)",
    ] {
        let err = summarize_input_schema(&json!({
            "type": "object",
            "properties": {"s": {"type": "string", "pattern": bad_flag_pat}}
        }))
        .err()
        .ok_or_else(|| format!("expected inline flag rejection for {bad_flag_pat}"))?;
        assert_eq!(err.path, "/properties/s/pattern");
        assert_eq!(
            err.error,
            ValidationError::InvalidField("input schema pattern")
        );
    }
    Ok(())
}

#[test]
fn input_schema_complexity_couples_conditionals_and_skips_unreachable_eval_budgets() -> Result {
    // Per-type costly weights across container boundaries & mutually-exclusive
    // `if`/`then`/`else` branches.
    assert!(
        validate_input_schema_structure(&json!({
            "type": "object",
            "allOf": [
                {"properties": {"v": {"uniqueItems": true, "maxItems": 64}}},
                {"properties": {"v": {"multipleOf": 2}}}
            ]
        }))
        .is_ok()
    );
    assert!(
        validate_input_schema_structure(&json!({
            "type": "object",
            "allOf": [
                {"properties": {"v": {"uniqueItems": true, "maxItems": 64}}},
                {"properties": {"v": {"uniqueItems": true, "maxItems": 32}}}
            ]
        }))
        .is_err()
    );
    assert!(
        validate_input_schema_structure(&json!({
            "type": "object",
            "properties": {
                "v": {
                    "if": {"maxItems": 2},
                    "then": {"uniqueItems": true, "maxItems": 2},
                    "else": {"uniqueItems": true, "maxItems": 4}
                }
            }
        }))
        .is_ok()
    );
    assert!(
        validate_input_schema_structure(&json!({
            "type": "object",
            "properties": {
                "v": {
                    "if": {"uniqueItems": true, "maxItems": 64},
                    "then": {"uniqueItems": true, "maxItems": 2}
                }
            }
        }))
        .is_err()
    );

    // Coupled `if`/`then`/`else` under `unevaluatedProperties: false`:
    // one branch has V=5, M=0 (combined=5) and the opposite branch has V=4, M=4
    // (combined=8). Neither execution path exceeds 8, regardless of branch order.
    for (then_branch, else_branch) in [
        (
            json!({"properties": {"n": {"multipleOf": 0.5}}}),
            json!({"allOf": [{"properties": {"n": {"multipleOf": 2}}}]}),
        ),
        (
            json!({"allOf": [{"properties": {"n": {"multipleOf": 2}}}]}),
            json!({"properties": {"n": {"multipleOf": 0.5}}}),
        ),
    ] {
        assert!(
            validate_input_schema_structure(&json!({
                "type": "object",
                "unevaluatedProperties": false,
                "if": {"properties": {"kind": {"const": "a"}}},
                "then": then_branch,
                "else": else_branch
            }))
            .is_ok()
        );
    }
    // When a single branch exceeds 8 on V+M (5+5=10 > 8), it is still rejected.
    assert!(
        validate_input_schema_structure(&json!({
            "type": "object",
            "unevaluatedProperties": false,
            "if": {"properties": {"kind": {"const": "a"}}},
            "then": {"properties": {"n": {"multipleOf": 0.5}}},
            "else": {"allOf": [{"properties": {"n": {"multipleOf": 0.5}}}]}
        }))
        .is_err()
    );

    // Coupled `2V+M` preservation under an outer `allOf` + `unevaluatedProperties`:
    // branch A has (V=4, M=0) -> 2V+M=8; branch B has (V=1, M=4) -> 2V+M=6.
    // Neither branch exceeds 8 regardless of branch order.
    let small_enum_4allof = json!({
        "allOf": [{
            "allOf": [{
                "allOf": [{
                    "allOf": [{"properties": {"n": {"enum": [1, 2]}}}]
                }]
            }]
        }]
    });
    for (then_branch, else_branch) in [
        (
            json!({"properties": {"n": {"multipleOf": 2}}}),
            small_enum_4allof.clone(),
        ),
        (
            small_enum_4allof,
            json!({"properties": {"n": {"multipleOf": 2}}}),
        ),
    ] {
        assert!(
            validate_input_schema_structure(&json!({
                "type": "object",
                "unevaluatedProperties": false,
                "allOf": [{
                    "if": {"properties": {"kind": {"const": "a"}}},
                    "then": then_branch,
                    "else": else_branch
                }]
            }))
            .is_ok()
        );
    }

    // `has_union` reflects only reachable schema nodes.
    let unreachable_union = summarize_input_schema(&json!({
        "type": "object",
        "properties": {"a": {"type": "string"}},
        "$defs": {"unused": {"anyOf": [{"type": "string"}, {"type": "integer"}]}}
    }))?;
    assert!(!unreachable_union.has_union);
    let reachable_union = summarize_input_schema(&json!({
        "type": "object",
        "properties": {"a": {"$ref": "#/$defs/used"}},
        "$defs": {"used": {"anyOf": [{"type": "string"}, {"type": "integer"}]}}
    }))?;
    assert!(reachable_union.has_union);

    // Standalone `then`/`else` without `if` and unused `$defs` are unreachable
    // at runtime and must not trip evaluation-budget caps, even with stacked
    // costly keywords, while structural/regex/not checks still apply to them.
    assert!(
        validate_input_schema_structure(&json!({
            "type": "object",
            "properties": {
                "v": {
                    "uniqueItems": true,
                    "maxItems": 64,
                    "then": {
                        "multipleOf": 2,
                        "allOf": [{"multipleOf": 0.5}]
                    },
                    "else": {
                        "uniqueItems": true,
                        "maxItems": 4,
                        "allOf": [{"uniqueItems": true, "maxItems": 4}]
                    }
                }
            },
            "$defs": {
                "unused_heavy": {
                    "multipleOf": 2,
                    "allOf": [{"multipleOf": 0.5}]
                }
            }
        }))
        .is_ok()
    );
    // AST negation depth > 4 in unused `$defs` is still rejected structurally.
    assert!(
        validate_input_schema_structure(&json!({
            "type": "object",
            "$defs": {
                "deep_not": {"not": {"not": {"not": {"not": {"not": {}}}}}}
            }
        }))
        .is_err()
    );

    // 1. Root `$id` + named anchor `$ref`/`$dynamicRef` with percent-encoded
    //    target path must charge per-site target URI bytes and reject amplification.
    //    Use a 10k-space key (~30 KiB percent-encoded) so 15 sites pass while
    //    16 sites cross the 1 MiB location budget solely via per-reference charging.
    let space_key = " ".repeat(10_000);
    let build_anchor_schema = |count: usize, dynamic: bool| {
        let mut props = serde_json::Map::new();
        for i in 0..count {
            if dynamic {
                props.insert(format!("p{i}"), json!({"$dynamicRef": "#da"}));
            } else {
                props.insert(format!("p{i}"), json!({"$ref": "#a"}));
            }
        }
        let anchor_def = if dynamic {
            json!({"$dynamicAnchor": "da", "type": "string"})
        } else {
            json!({"$anchor": "a", "type": "string"})
        };
        json!({
            "$id": "https://example.test/root",
            "type": "object",
            "$defs": { &space_key: anchor_def },
            "properties": props
        })
    };
    assert!(validate_input_schema_structure(&build_anchor_schema(15, false)).is_ok());
    assert_eq!(
        validate_input_schema_structure(&build_anchor_schema(16, false)),
        Err(ValidationError::InvalidField("input schema size"))
    );
    assert!(validate_input_schema_structure(&build_anchor_schema(15, true)).is_ok());
    assert_eq!(
        validate_input_schema_structure(&build_anchor_schema(16, true)),
        Err(ValidationError::InvalidField("input schema size"))
    );

    // 2. Deep/wide literal values (`default`/`const`/`examples`/`enum`) must
    //    charge `location_bytes` so `index_anchors` cannot blow up heap on a
    //    large literal key + repeated nested objects (no `$id` required).
    let wide_key = "k".repeat(120_000);
    let literal_items: Vec<Value> = (0..32).map(|_| json!({"id": 1})).collect();
    let literal_bomb = json!({
        "type": "object",
        "$defs": {"t": {"$anchor": "a", "type": "string"}},
        "properties": {"x": {"$ref": "#a"}},
        "default": { &wide_key: literal_items }
    });
    assert!(validate_input_schema_structure(&literal_bomb).is_err());

    // 3. `dependentRequired` per-entry `SchemaNode::from_array` location fan-out
    //    inside `unevaluatedProperties` / `unevaluatedItems` must be charged.
    //    Use a 200-space key so 0 entries pass while 128 entries exceed the
    //    256 KiB unevaluated compile budget specifically via `dependentRequired`.
    let wide_spaces = " ".repeat(200);
    let build_dep_req_schema = |entries: usize| {
        let mut dep_req = serde_json::Map::new();
        for i in 0..entries {
            dep_req.insert(format!("k{i}"), json!([]));
        }
        json!({
            "$id": "https://example.test/root",
            "type": "object",
            "$defs": {
                "leaf": {
                    "additionalProperties": {
                        "dependentRequired": dep_req
                    }
                }
            },
            "properties": {
                &wide_spaces: {
                    "$ref": "#/$defs/leaf",
                    "unevaluatedProperties": false
                }
            }
        })
    };
    assert!(validate_input_schema_structure(&build_dep_req_schema(0)).is_ok());
    assert_eq!(
        validate_input_schema_structure(&build_dep_req_schema(128)),
        Err(ValidationError::InvalidField(
            "input schema unevaluated complexity"
        ))
    );
    Ok(())
}

#[test]
fn exact_multiple_of_avoids_f64_rounding_loss() -> Result {
    use efferian_protocol::ExactMultipleOfDivisor;
    use serde_json::Number;

    let is_exact_multiple_of = |value: &Number, divisor: &Number| {
        ExactMultipleOfDivisor::from_number(divisor).is_some_and(|div| div.divides(value))
    };

    let num = |raw: &str| -> std::result::Result<Number, Box<dyn std::error::Error>> {
        let value: Value = serde_json::from_str(raw)?;
        Ok(value.as_number().cloned().ok_or("expected number")?)
    };

    // Integers above 2^53 (9007199254740992) must be checked without f64 loss.
    let big = num("9007199254740993")?;
    let big_minus_one = num("9007199254740992")?;
    let big_double = num("18014398509481986")?;
    assert!(is_exact_multiple_of(&big, &big));
    assert!(!is_exact_multiple_of(&big_minus_one, &big));
    assert!(is_exact_multiple_of(&big_double, &big));
    assert!(is_exact_multiple_of(&num("-9007199254740993")?, &big));

    // Fractional divisors must evaluate against exact integer values too.
    let zero_point_three = num("0.3")?;
    assert!(is_exact_multiple_of(&big, &zero_point_three));
    assert!(!is_exact_multiple_of(&big_minus_one, &zero_point_three));
    assert!(is_exact_multiple_of(&num("0.9")?, &zero_point_three));
    assert!(!is_exact_multiple_of(&num("0.1")?, &zero_point_three));

    // Extreme exponents, i64::MIN, u64::MAX, zero, and non-positive divisors.
    assert!(is_exact_multiple_of(&num("1e308")?, &num("1e-323")?));
    assert!(is_exact_multiple_of(&num("3e307")?, &num("3")?));
    assert!(!is_exact_multiple_of(&num("1e308")?, &num("3")?));
    assert!(is_exact_multiple_of(
        &num("-9223372036854775808")?,
        &num("9223372036854775808")?
    ));
    assert!(is_exact_multiple_of(
        &num("18446744073709551615")?,
        &zero_point_three
    ));
    assert!(!is_exact_multiple_of(
        &num("18446744073709551614")?,
        &zero_point_three
    ));
    assert!(is_exact_multiple_of(&num("0")?, &big));
    assert!(is_exact_multiple_of(&num("-0.0")?, &zero_point_three));
    assert!(!is_exact_multiple_of(&num("1")?, &num("0")?));
    assert!(!is_exact_multiple_of(&num("1")?, &num("-3")?));
    Ok(())
}

#[test]
fn public_detail_redacts_egress_ip_literals() -> Result {
    // Public problem details never interpolate IP literals.
    for ip in ["192.0.2.58", "2001:db8::1"] {
        let addr: std::net::IpAddr = ip.parse()?;
        let detail = ValidationError::Egress(SsrfError::DisallowedIp(addr)).public_detail();
        assert_eq!(detail, "egress is disallowed to this IP address");
        assert!(!detail.contains(ip));
    }
    Ok(())
}

#[test]
fn schema_tracks_cloned_pattern_property_pools_nested_dollar_schema_anchors_and_standalone_if()
-> Result {
    use efferian_protocol::summarize_input_schema;

    // 1. `patternProperties` + non-`true` `additionalProperties` clones `Regex`
    //    (allocating an extra `Pool<Cache>`) on both the main node and every
    //    inline `unevaluatedProperties` re-walk, whereas `additionalProperties: true`
    //    and plain `pattern` share `Arc<Regex>`.
    let direct_clone = json!({
        "type": "object",
        "patternProperties": { "^[a-z]{1,8}$": { "type": "string" } },
        "additionalProperties": false
    });
    let direct_summary = summarize_input_schema(&direct_clone)?;
    assert_eq!(direct_summary.pattern_count, 1);
    assert_eq!(direct_summary.extra_regex_cache_pools, 1);

    let direct_true = json!({
        "type": "object",
        "patternProperties": { "^[a-z]{1,8}$": { "type": "string" } },
        "additionalProperties": true
    });
    assert_eq!(
        summarize_input_schema(&direct_true)?.extra_regex_cache_pools,
        0
    );

    let make_clone_bomb = |sites: usize| {
        let mut props = serde_json::Map::new();
        for i in 0..sites {
            props.insert(
                format!("p{i:02}"),
                json!({ "$ref": "#/$defs/Inner", "unevaluatedProperties": false }),
            );
        }
        json!({
            "type": "object",
            "$defs": {
                "Inner": {
                    "allOf": [{
                        "properties": {
                            "k": {
                                "type": "object",
                                "patternProperties": { "^[a-z]{1,8}$": true },
                                "additionalProperties": false
                            }
                        }
                    }]
                }
            },
            "properties": props
        })
    };
    let bomb32 = summarize_input_schema(&make_clone_bomb(32))?;
    assert_eq!(bomb32.pattern_count, 1);
    assert_eq!(bomb32.extra_regex_cache_pools, 33);
    assert!(
        bomb32.cache_bytes(5) > 35 * 1024 * 1024,
        "33 cloned pools must dominate SchemaCache weight: {}",
        bomb32.cache_bytes(5)
    );
    assert!(
        summarize_input_schema(&make_clone_bomb(33)).is_err(),
        "33 inline cloned patternProperties pools must exceed cap"
    );

    // 2. Deduplicated plain `pattern` keywords inside `$defs` shared across
    //    sibling `unevaluatedProperties` sites must not be falsely rejected.
    let mut common_props = serde_json::Map::new();
    for i in 0..17 {
        common_props.insert(
            format!("f{i:02}"),
            json!({ "type": "string", "pattern": format!("^[a-z]{{{},32}}$", i + 1) }),
        );
    }
    let shared_patterns = json!({
        "type": "object",
        "$defs": { "Common": { "allOf": [{ "properties": common_props }] } },
        "properties": {
            "src": { "$ref": "#/$defs/Common", "unevaluatedProperties": false },
            "dst": { "$ref": "#/$defs/Common", "unevaluatedProperties": false }
        }
    });
    let shared_summary = summarize_input_schema(&shared_patterns)?;
    assert_eq!(shared_summary.pattern_count, 17);
    assert_eq!(shared_summary.extra_regex_cache_pools, 0);

    // 3. `$schema` is allowed only at the schema root; nested subschemas are
    //    rejected while JSON data keys named `$schema` remain valid.
    let nested_draft = json!({
        "type": "object",
        "properties": {
            "x": { "$schema": "https://json-schema.org/draft/2020-12/schema" }
        }
    });
    assert!(summarize_input_schema(&nested_draft).is_err());
    let data_dollar_schema = json!({
        "type": "object",
        "properties": {
            "$schema": { "type": "string" }
        },
        "const": { "$schema": "literal-data" }
    });
    assert!(summarize_input_schema(&data_dollar_schema).is_ok());

    // 4. Duplicate anchors in standard Draft 2020-12 subschema positions are
    //    rejected, while anchors under non-standard extension keywords remain
    //    unindexed by referencing and unaddressable via `#anchor`.
    let std_dup_anchor = json!({
        "type": "object",
        "$anchor": "dup",
        "$defs": { "x": { "$dynamicAnchor": "dup" } },
        "$ref": "#/$defs/x"
    });
    assert!(summarize_input_schema(&std_dup_anchor).is_err());

    // 5. Standalone `if` without `then`/`else` is ignored by normal validation
    //    (must not charge `V` budget or set `has_union`), yet remains bounded
    //    when reached under `unevaluatedProperties`.
    let standalone_if_ok = json!({
        "type": "object",
        "properties": {
            "sku": {
                "type": "string",
                "pattern": "^[A-Z][0-9]$",
                "if": {
                    "pattern": "A",
                    "allOf": [{ "pattern": "1" }],
                    "anyOf": [{ "minLength": 1 }, { "maxLength": 10 }]
                }
            }
        }
    });
    let standalone_summary = summarize_input_schema(&standalone_if_ok)?;
    assert!(!standalone_summary.has_union);

    let standalone_if_under_uneval = json!({
        "type": "object",
        "unevaluatedProperties": false,
        "if": {
            "properties": {
                "sku": {
                    "type": "string",
                    "pattern": "^[A-Z]$",
                    "allOf": [{ "pattern": "A" }, { "pattern": "B" }]
                }
            }
        }
    });
    assert!(
        summarize_input_schema(&standalone_if_under_uneval).is_err(),
        "standalone `if` under `unevaluatedProperties` still runs and must stay bounded"
    );

    // 6. Inactive `unevaluatedProperties: true` / `unevaluatedItems: true` are
    //    no-ops in `jsonschema` and must not activate standalone `if`.
    for key in ["unevaluatedProperties", "unevaluatedItems"] {
        let inactive_uneval = json!({
            "type": "object",
            key: true,
            "if": {
                "allOf": [
                    { "pattern": "^a" },
                    { "pattern": "^b" },
                    { "pattern": "^c" }
                ]
            }
        });
        assert!(
            summarize_input_schema(&inactive_uneval).is_ok(),
            "{key}: true must not activate standalone if"
        );
    }

    // 7. Standalone `if` -> `$ref` under active `unevaluatedProperties` /
    //    `unevaluatedItems` must enforce both Discriminator clone budgets and
    //    cloned `patternProperties` pool accounting.
    let big_a = "A".repeat(20 * 1024);
    let big_b = "B".repeat(20 * 1024);
    let big_c = "C".repeat(20 * 1024);
    let mut disc_props = serde_json::Map::new();
    for idx in 0..22 {
        disc_props.insert(
            format!("p{idx:02}"),
            json!({ "anyOf": [{ "$ref": "#/$defs/A" }, { "$ref": "#/$defs/B" }, { "$ref": "#/$defs/C" }] }),
        );
    }
    let standalone_if_disc_bomb = json!({
        "type": "object",
        "unevaluatedProperties": false,
        "if": { "$ref": "#/$defs/Container" },
        "$defs": {
            "A": { "required": ["k"], "properties": { "k": { "const": big_a } } },
            "B": { "required": ["k"], "properties": { "k": { "const": big_b } } },
            "C": { "required": ["k"], "properties": { "k": { "const": big_c } } },
            "Container": { "properties": disc_props }
        }
    });
    assert_eq!(
        summarize_input_schema(&standalone_if_disc_bomb)
            .err()
            .map(|e| e.error),
        Some(ValidationError::InvalidField("input schema size"))
    );

    let mut standalone_pool_props = serde_json::Map::new();
    for idx in 0..16 {
        standalone_pool_props.insert(
            format!("k{idx:02}"),
            json!({
                "type": "object",
                "patternProperties": {
                    format!("^a{idx}_[0-9]+$"): true,
                    format!("^b{idx}_[0-9]+$"): true
                },
                "additionalProperties": false
            }),
        );
    }
    let standalone_if_ref_pools = json!({
        "type": "object",
        "unevaluatedProperties": false,
        "if": { "$ref": "#/$defs/Wrap" },
        "$defs": { "Wrap": { "properties": standalone_pool_props } }
    });
    assert_eq!(
        summarize_input_schema(&standalone_if_ref_pools)?.extra_regex_cache_pools,
        32
    );

    // 8. Canonical (unshifted) inline `unevaluatedProperties` subtrees must not
    //    double-count cloned `patternProperties` pools.
    let mut inline_17 = serde_json::Map::new();
    for idx in 0..17 {
        inline_17.insert(
            format!("f{idx:02}"),
            json!({
                "type": "object",
                "patternProperties": { format!("^p{idx}_[0-9]+$"): true },
                "additionalProperties": false
            }),
        );
    }
    let inline_uneval_17 = json!({
        "type": "object",
        "unevaluatedProperties": false,
        "if": {
            "properties": {
                "x": {
                    "unevaluatedProperties": { "properties": inline_17 }
                }
            }
        }
    });
    assert_eq!(
        summarize_input_schema(&inline_uneval_17)?.extra_regex_cache_pools,
        17
    );

    // 9. Multi-round unsettled `$ref` recompilation around nested interior
    //    `$ref` targets must reject unbounded Discriminator, annotation, and
    //    cloned regex pool amplification.
    let make_nested_ref_chain = |leaf: serde_json::Value, depth: usize| {
        let mut nest = leaf;
        for _ in 0..depth {
            nest = json!({ "items": nest });
        }
        let mut defs = serde_json::Map::new();
        for hop in 0..7 {
            defs.insert(
                format!("R{hop}"),
                json!({ "$ref": format!("#/$defs/R{}", hop + 1) }),
            );
        }
        let mut defer_props = serde_json::Map::new();
        for d in (0..=depth).rev() {
            let mut ptr = String::from("#/$defs/Nest");
            for _ in 0..d {
                ptr.push_str("/items");
            }
            defer_props.insert(format!("d{d:02}"), json!({ "$ref": ptr }));
        }
        defs.insert("R7".into(), json!({ "properties": defer_props }));
        defs.insert("Nest".into(), nest);
        json!({
            "type": "object",
            "properties": { "go": { "$ref": "#/$defs/R0" } },
            "$defs": defs
        })
    };

    let pad_leaf = json!({
        "x-pad": "P".repeat(64 * 1024),
        "properties": { "loop": { "$ref": "#/$defs/Nest" } }
    });
    assert_eq!(
        summarize_input_schema(&make_nested_ref_chain(pad_leaf, 30))
            .err()
            .map(|e| e.error),
        Some(ValidationError::InvalidField("input schema size"))
    );

    let regex_leaf = json!({
        "patternProperties": {
            "^a[0-9]+$": true,
            "^b[0-9]+$": true
        },
        "additionalProperties": false,
        "properties": { "loop": { "$ref": "#/$defs/Nest" } }
    });
    assert!(
        summarize_input_schema(&make_nested_ref_chain(regex_leaf, 25)).is_err(),
        "multi-round cloned patternProperties amplification must be rejected"
    );

    // 10. Distinct RFC 3986 normalized URI aliases (`%40`, `%24`, `$anchor`,
    //     `$dynamicAnchor`) targeting the same node and root `dynamic_scope`
    //     split (`"$ref": "#"`) must be accounted in `compile_mult`.
    let alias_pad = json!({
        "type": "object",
        "$ref": "#/$defs/@@@@@@@@",
        "$defs": {
            "@@@@@@@@": {
                "not": { "not": { "not": { "not": {
                    "type": "object",
                    "x-pad": "P".repeat(200 * 1024),
                    "properties": {
                        "p0": { "$ref": "#/$defs/@@@@@@@@" },
                        "p1": { "$ref": "#/$defs/%40@@@@@@@" },
                        "p2": { "$ref": "#/$defs/@%40@@@@@@" },
                        "p3": { "$ref": "#/$defs/@@%40@@@@@" },
                        "p4": { "$ref": "#/$defs/@@@%40@@@@" },
                        "p5": { "$ref": "#/$defs/@@@@%40@@@" },
                        "p6": { "$ref": "#/$defs/@@@@@%40@@" },
                        "p7": { "$ref": "#/$defs/@@@@@@%40@" }
                    }
                }}}}
            }
        }
    });
    assert_eq!(
        summarize_input_schema(&alias_pad).err().map(|e| e.error),
        Some(ValidationError::InvalidField("input schema size"))
    );

    let mut alias_chain = json!({
        "type": "object",
        "properties": {
            "p0": { "$ref": "#/$defs/@@@@@@@@" },
            "p1": { "$ref": "#/$defs/%40@@@@@@@" },
            "p2": { "$ref": "#/$defs/@%40@@@@@@" },
            "p3": { "$ref": "#/$defs/@@%40@@@@@" },
            "p4": { "$ref": "#/$defs/@@@%40@@@@" },
            "p5": { "$ref": "#/$defs/@@@@%40@@@" },
            "p6": { "$ref": "#/$defs/@@@@@%40@@" },
            "p7": { "$ref": "#/$defs/@@@@@@%40@" }
        }
    });
    for lvl in 0..16 {
        alias_chain = json!({
            "type": "object",
            "additionalProperties": false,
            "patternProperties": {
                format!("^a{lvl}_[0-9]+$"): true,
                format!("^b{lvl}_[0-9]+$"): true
            },
            "properties": { "next": alias_chain }
        });
    }
    let alias_pools = json!({
        "type": "object",
        "$ref": "#/$defs/@@@@@@@@",
        "$defs": { "@@@@@@@@": alias_chain }
    });
    assert!(
        summarize_input_schema(&alias_pools).is_err(),
        "8x URI-aliased cloned patternProperties pools must be rejected"
    );

    let root_split_not = json!({
        "type": "object",
        "properties": {
            "a": { "not": { "not": { "not": { "not": { "x-pad": "P".repeat(200 * 1024) } } } } },
            "z": { "$ref": "#" }
        }
    });
    assert_eq!(
        summarize_input_schema(&root_split_not)
            .err()
            .map(|e| e.error),
        Some(ValidationError::InvalidField("input schema size"))
    );

    let root_split_plain_1x = json!({
        "type": "object",
        "properties": { "a": { "x-pad": "P".repeat(160 * 1024) } }
    });
    let root_split_plain_2x = json!({
        "type": "object",
        "properties": {
            "a": { "x-pad": "P".repeat(160 * 1024) },
            "z": { "$ref": "#" }
        }
    });
    let s1 = summarize_input_schema(&root_split_plain_1x)?;
    let s2 = summarize_input_schema(&root_split_plain_2x)?;
    assert!(
        s2.structural_bytes >= s1.structural_bytes + 160 * 1024 * 3,
        "root dynamic_scope split must account for the extra compiled copy ({} vs {})",
        s2.structural_bytes,
        s1.structural_bytes
    );

    let mut uneval_32_defs = serde_json::Map::new();
    for idx in 0..16 {
        uneval_32_defs.insert(
            format!("k{idx:02}"),
            json!({
                "type": "object",
                "additionalProperties": false,
                "patternProperties": {
                    format!("^a{idx}_[0-9]+$"): true,
                    format!("^b{idx}_[0-9]+$"): true
                }
            }),
        );
    }
    let uneval_no_split = json!({
        "type": "object",
        "properties": {
            "u": { "$ref": "#/$defs/P", "unevaluatedProperties": false }
        },
        "$defs": { "P": { "additionalProperties": { "properties": uneval_32_defs } } }
    });
    assert_eq!(
        summarize_input_schema(&uneval_no_split)?.extra_regex_cache_pools,
        64
    );
    let uneval_root_split_2x = json!({
        "type": "object",
        "properties": {
            "u": { "$ref": "#/$defs/P", "unevaluatedProperties": false },
            "z": { "$ref": "#" }
        },
        "$defs": { "P": { "additionalProperties": { "properties": uneval_32_defs } } }
    });
    assert!(
        summarize_input_schema(&uneval_root_split_2x).is_err(),
        "root dynamic_scope split on 32 shifted unevaluatedProperties pools must be rejected"
    );

    // 11. Inner `"unevaluatedProperties": true` still disables
    //     `PropertyValidators::collect_static` in `jsonschema`, forcing
    //     dynamic re-evaluation of descendant `patternProperties` even when
    //     the enclosing node declares `additionalProperties: {}`.
    let inner_uneval_true = json!({
        "type": "object",
        "additionalProperties": {},
        "$ref": "#/$defs/B",
        "unevaluatedProperties": false,
        "$defs": {
            "B": {
                "unevaluatedProperties": true,
                "patternProperties": {
                    "^a[0-9]+$": {},
                    "^b[0-9]+$": {}
                }
            }
        }
    });
    assert_eq!(
        summarize_input_schema(&inner_uneval_true)
            .err()
            .map(|e| e.error),
        Some(ValidationError::InvalidField(
            "input schema costly evaluation count"
        ))
    );

    // 12. Overlapping `$ref` targets that treat a schema's own `SchemaMap`
    //     container (`properties`, `patternProperties`, `dependentSchemas`,
    //     `$defs`, `definitions`) or `dependentRequired` as a subschema must
    //     be rejected uniformly even when reached through `x-*` extensions,
    //     while a normal property literally named `"properties"` stays valid.
    for kw in [
        "properties",
        "patternProperties",
        "dependentSchemas",
        "$defs",
        "definitions",
    ] {
        let overlap = json!({
            "type": "object",
            "x-@@@": {
                kw: {
                    "properties": {
                        "p0": { "$ref": format!("#/x-@@@/{kw}") },
                        "p1": { "$ref": format!("#/x-%40@@/{kw}") },
                        "p2": { "$ref": format!("#/x-@%40@/{kw}") },
                        "p3": { "$ref": format!("#/x-@@%40/{kw}") }
                    },
                    "x-pad": { "const": "P".repeat(160 * 1024) }
                }
            },
            "properties": {
                "a": { "$ref": format!("#/x-@@@/{kw}") },
                "b": { "$ref": "#/x-@@@" }
            }
        });
        assert_eq!(
            summarize_input_schema(&overlap).err().map(|e| e.error),
            Some(ValidationError::InvalidField("input schema reference")),
            "overlapping x-* and {kw} schema-map $ref must be rejected"
        );
    }
    let dependent_required_overlap = json!({
        "type": "object",
        "x-dr": {
            "dependentRequired": {
                "a": ["b"]
            }
        },
        "properties": {
            "first": { "$ref": "#/x-dr" },
            "second": { "$ref": "#/x-dr/dependentRequired" }
        }
    });
    assert_eq!(
        summarize_input_schema(&dependent_required_overlap)
            .err()
            .map(|e| e.error),
        Some(ValidationError::InvalidField("input schema reference")),
        "overlapping x-* and dependentRequired $ref must be rejected"
    );

    let literal_properties_field = json!({
        "type": "object",
        "properties": {
            "properties": { "type": "string" }
        }
    });
    assert!(summarize_input_schema(&literal_properties_field).is_ok());

    // 13. `contains` paired with only `minContains` or only `maxContains`
    //     under an unshifted `unevaluatedItems` scope compiles `contains` at
    //     two distinct `Location`s (`/minContains` or `/maxContains` plus
    //     `/contains`), which would otherwise allow `2^k` compilation and
    //     regex-pool amplification even with `"items": true`.
    let build_contains_chain = |depth: usize, kw: &str, wrap_all_of: bool, leaf: Value| -> Value {
        let mut node = leaf;
        for _ in 0..depth {
            let mut inner = serde_json::Map::new();
            inner.insert(kw.to_owned(), json!(1));
            inner.insert("contains".to_owned(), node);
            node = if wrap_all_of {
                json!({
                    "items": true,
                    "unevaluatedItems": false,
                    "allOf": [Value::Object(inner)]
                })
            } else {
                inner.insert("items".to_owned(), json!(true));
                inner.insert("unevaluatedItems".to_owned(), json!(false));
                Value::Object(inner)
            };
        }
        json!({
            "type": "object",
            "properties": {
                "arr": node
            }
        })
    };

    for (label, kw, wrap_all_of) in [
        ("minContains direct", "minContains", false),
        ("maxContains direct", "maxContains", false),
        ("minContains via allOf", "minContains", true),
    ] {
        let chain = build_contains_chain(12, kw, wrap_all_of, json!({"type": "integer"}));
        assert_eq!(
            summarize_input_schema(&chain).err().map(|e| e.error),
            Some(ValidationError::InvalidField("input schema complexity")),
            "{label} 2^12 split-location contains chain must be rejected"
        );
    }

    let regex_leaf = json!({
        "type": "object",
        "patternProperties": {
            "^a$": { "type": "string" },
            "^b$": { "type": "string" }
        },
        "additionalProperties": false
    });
    let regex_chain = build_contains_chain(6, "minContains", false, regex_leaf);
    assert_eq!(
        summarize_input_schema(&regex_chain).err().map(|e| e.error),
        Some(ValidationError::InvalidField("input schema complexity")),
        "2^6 split-location contains chain multiplying cloned regex pools must be rejected"
    );

    // Positive control: when BOTH `minContains` and `maxContains` are present,
    // `jsonschema` compiles `contains` at `/contains` (matching `unevaluatedItems`),
    // so there is no location split and a 16-level chain remains linear.
    let mut linear_both = json!({"type": "integer"});
    for _ in 0..16 {
        linear_both = json!({
            "items": true,
            "unevaluatedItems": false,
            "minContains": 1,
            "maxContains": 2,
            "contains": linear_both
        });
    }
    let linear_both_root = json!({
        "type": "object",
        "properties": {
            "arr": linear_both
        }
    });
    assert!(summarize_input_schema(&linear_both_root).is_ok());

    // 14. Boolean subschema leaves (`true`/`false`) multiplied under split
    //     `contains` count toward `recompiled_nodes` just like `{}` leaves.
    let bool_leaf = json!({
        "prefixItems": vec![Value::Bool(true); 18]
    });
    let bool_chain = build_contains_chain(5, "minContains", false, bool_leaf);
    assert_eq!(
        summarize_input_schema(&bool_chain).err().map(|e| e.error),
        Some(ValidationError::InvalidField("input schema complexity")),
        "5-level split-location contains multiplying 18 boolean prefixItems must be rejected"
    );

    // 15. Split-location `contains` under `unevaluatedItems` is billed to the
    //     256 KiB unevaluated compilation budget (not only the 1 MiB clone cap).
    let desc_leaf = json!({"description": "a".repeat(40_960)});
    let desc_chain = build_contains_chain(4, "minContains", false, desc_leaf);
    assert_eq!(
        summarize_input_schema(&desc_chain).err().map(|e| e.error),
        Some(ValidationError::InvalidField(
            "input schema unevaluated complexity"
        )),
        "4-level split-location contains multiplying a 40 KiB leaf must trip unevaluated budget"
    );

    // 16. Inactive `unevaluatedItems` alongside `items` does not consume
    //     costly element evaluation budget.
    let inactive_uneval_items = json!({
        "type": "object",
        "properties": {
            "arr": {
                "items": true,
                "contains": {"multipleOf": 0.1},
                "unevaluatedItems": {"multipleOf": 0.25}
            }
        }
    });
    assert!(summarize_input_schema(&inactive_uneval_items).is_ok());
    Ok(())
}
