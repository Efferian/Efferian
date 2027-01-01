use super::*;

fn script() -> ToolDefinition {
    managed(ToolSpec::Script {
        io: IoMode::Text,
        interpreter: "/usr/bin/python3".into(),
        code: "print(0)\r\n".into(),
        args: vec![arg("value")],
        cwd: "/srv/tools".into(),
        env: BTreeMap::new(),
        account_id: None,
        target_selector: target(),
        runtime_ms: 100,
        max_output_bytes: MAX_OUTPUT_BYTES,
    })
}

fn ssh() -> ToolDefinition {
    managed(ToolSpec::Ssh {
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
        max_output_bytes: MAX_OUTPUT_BYTES,
    })
}

fn key() -> RequestKey {
    RequestKey {
        origin_history_id: HistoryId::new(),
        caller_principal_id: PrincipalId::new_user(),
        request_id: RequestId::new(),
    }
}

fn object(value: Value) -> std::result::Result<Map<String, Value>, &'static str> {
    match value {
        Value::Object(object) => Ok(object),
        _ => Err("expected object fixture"),
    }
}

fn rejected_at(tool: &ToolDefinition, path: &str) -> Result {
    let issue = tool
        .validate_source(tool.spec.account_id().is_some())
        .err()
        .ok_or("invalid tool accepted")?;
    assert_eq!(issue.path, path);
    assert_eq!(tool.validate_structure(), Err(issue.error));
    Ok(())
}

#[test]
fn every_argument_source_requires_a_direct_required_property() -> Result {
    for mut tool in [command(None), script(), ssh()] {
        for schema in [
            json!({"properties":{"sku":{"type":"string"}},"required":["sku"]}),
            json!({"description":"value","required":["value"]}),
            json!({"properties":{"value":{"type":"string","default":"sku"}}}),
            json!({"properties":{"value":{"type":"string"}},"allOf":[{"required":["value"]}]}),
            json!({"properties":{"value":{"type":"array"}},"required":["value"]}),
            json!({"properties":{"value":{"type":["string","null"]}},"required":["value"]}),
            json!({"properties":{"value":{"type":[]}},"required":["value"]}),
            json!({"properties":{"value":{"$ref":"#/$defs/text"}},"$defs":{"text":{"type":"string"}},"required":["value"]}),
        ] {
            let mut schema = schema;
            schema["type"] = json!("object");
            tool.input_schema = Some(schema);
            rejected_at(&tool, "/spec/args/0/name")?;
        }
        tool.input_schema = Some(json!({
            "type":"object","properties":{"value":{"type":["string","integer","number","boolean"]}},
            "required":["value"]
        }));
        tool.validate_structure()?;
    }

    let tool = http("https://example.org", AccountId::new());
    for path in [
        "/spec/path_segments/0/name",
        "/spec/query/q/name",
        "/spec/headers/X-Trace/name",
        "/spec/body/name",
    ] {
        let mut wire = json!(tool);
        *wire.pointer_mut(path).ok_or("fixture")? = json!("item");
        rejected_at(&serde_json::from_value(wire)?, path)?;
    }
    let mut wire = json!(tool);
    wire["spec"]["query"] = json!({"a/b~c":{"kind":"arg","name":"item"}});
    rejected_at(&serde_json::from_value(wire)?, "/spec/query/a~1b~0c/name")?;
    let mut wire = json!(tool);
    wire["spec"]["body"] = json!({"kind":"arg_text","name":"item"});
    rejected_at(&serde_json::from_value(wire)?, "/spec/body/name")?;
    Ok(())
}

#[test]
fn http_json_bindings_retain_types_including_an_explicit_null() -> Result {
    let mut tool = http("https://example.org", AccountId::new());
    tool.spec.set_account_id(None)?;
    for (value, field) in [
        (json!(null), json!({"type":["string","null"]})),
        (json!(false), json!({"type":"boolean"})),
        (json!(0), json!({"type":"integer"})),
        (json!("text"), json!({"type":"string"})),
        (json!({"v":[1]}), json!({"$ref":"#/$defs/nested"})),
    ] {
        let schema = tool.input_schema.as_mut().ok_or("schema")?;
        schema["$defs"] = json!({"nested":{"type":"object"}});
        schema["properties"]["body"] = field;
        let args = object(json!({"path":"x","query":"q","header":"v","body":value}))?;
        let req = tool.resolve_managed(
            ExecutionId::new(),
            key(),
            &args,
            None,
            100,
            &EgressPolicy::default(),
        )?;
        let ResolvedAction::Http {
            body: Some(body), ..
        } = req.action
        else {
            return Err("missing resolved body".into());
        };
        assert_eq!(parse_strict_json(body.as_bytes())?, value);
    }
    let mut wire = json!(tool);
    wire["input_schema"]["properties"]["body"] = json!({"type":["string","null"]});
    wire["spec"]["body"]["kind"] = json!("arg_text");
    rejected_at(&serde_json::from_value(wire)?, "/spec/body/name")?;
    Ok(())
}

#[test]
fn diagnostics_locate_schema_and_examples_without_returning_values() -> Result {
    let mut tool = command(None);
    tool.input_schema = Some(json!({"type":"array"}));
    rejected_at(&tool, "/input_schema/type")?;
    tool.input_schema = Some(json!({
        "type":"object","properties":{"a/b~c":{"anyOf":[{"$ref":"file:/forbidden"}]}}
    }));
    rejected_at(&tool, "/input_schema/properties/a~1b~0c/anyOf/0/$ref")?;
    let tool = http("http://127.0.0.1:8088", AccountId::new());
    tool.validate_source(true)?;
    let args = object(json!({"path":"x","query":"q","header":"v","body":null}))?;
    tool.validate_example(&args)?;
    for (key, value, path) in [
        ("path", "..", "/spec/path_segments/0"),
        ("path", "bad/segment", "/spec/path_segments/0"),
        ("header", "raw\nvalue", "/spec/headers/X-Trace"),
    ] {
        let mut bad = args.clone();
        bad.insert(key.into(), json!(value));
        let issue = tool
            .validate_example(&bad)
            .err()
            .ok_or("bad example accepted")?;
        assert_eq!(issue.path, path);
        assert!(!issue.to_string().contains(value));
    }
    let mut tool = command(Some(AccountId::new()));
    tool.spec.set_account_id(None)?;
    tool.validate_source(true)?;
    tool.validate_example(&object(json!({"value":"x"}))?)?;
    assert!(tool.validate_source(false).is_err());
    let checked = tool.check_example(&object(json!({"value":"x"}))?)?;
    let checked = tool.validate_managed_policy(checked, 100, &EgressPolicy::default())?;
    assert!(
        tool.validate_managed_example_after_source(checked, None)
            .is_err()
    );
    Ok(())
}

#[test]
fn definitions_and_resolved_inputs_have_one_explicit_shape() -> Result {
    for tool in [command(None), script()] {
        let mut wire = json!(tool);
        wire["spec"].as_object_mut().ok_or("fixture")?.remove("io");
        assert!(serde_json::from_value::<ToolDefinition>(wire.clone()).is_err());
        wire["spec"]["io"] = json!("json");
        rejected_at(&serde_json::from_value(wire.clone())?, "/spec/args")?;
        wire["spec"]["args"] = json!([]);
        wire["spec"]["max_output_bytes"] = json!(0);
        rejected_at(
            &serde_json::from_value(wire.clone())?,
            "/spec/max_output_bytes",
        )?;
        wire["spec"]["max_output_bytes"] = json!(1);
        let tool: ToolDefinition = serde_json::from_value(wire)?;
        let args = object(
            json!({"z":[{"x":true,"a":null},0.12345678901234568],"value":"sensitive-input"}),
        )?;
        let policy = EgressPolicy::default();
        let req = tool.resolve_managed(ExecutionId::new(), key(), &args, None, 100, &policy)?;
        assert_eq!(tool.spec.output_budget(), Some(req.action.output_budget(1)));
        assert_eq!(
            req.action.output_budget(1),
            OutputBudget {
                stdout_bytes: 1,
                stderr_bytes: 0
            }
        );
        assert!(!format!("{req:?} {:?}", req.action).contains("sensitive-input"));
        let mut action = json!(req.action);
        assert_eq!(
            action["io"],
            json!({
                "kind":"json",
                "stdin_json":r#"{"value":"sensitive-input","z":[{"a":null,"x":true},0.12345678901234568]}"#
            })
        );
        action["io"]["args"] = json!([]);
        assert!(serde_json::from_value::<ResolvedAction>(action.clone()).is_err());
        let fields = action.as_object_mut().ok_or("fixture")?;
        fields.remove("io");
        fields.insert("args".into(), json!([]));
        assert!(serde_json::from_value::<ResolvedAction>(action).is_err());

        for invalid in [
            "",
            "[]",
            "false",
            "{\"a\":1,\"a\":2}",
            "{}{}",
            "{ }",
            "{\"b\":1,\"a\":2}",
        ] {
            let mut bad = req.clone();
            if let ResolvedAction::Command { io, .. } | ResolvedAction::Script { io, .. } =
                &mut bad.action
            {
                *io = ProcessInput::Json {
                    stdin_json: SecretString::new(invalid),
                };
            }
            assert!(bad.validate_resolved(100, &policy).is_err());
        }
    }
    assert!(
        serde_json::from_str::<HttpBodyBinding>(
            r#"{"kind":"literal_json","value":{"x":{"a":1,"a":2}}}"#
        )
        .is_err()
    );
    let duplicate = serde_json::to_string(&command(None))?
        .replace(r#""type":"object""#, r#""type":"string","type":"object""#);
    assert!(serde_json::from_str::<ToolDefinition>(&duplicate).is_err());
    Ok(())
}

#[test]
fn budgets_are_separate_and_action_limit_counts_stdin_and_secrets() -> Result {
    let account_id = AccountId::new();
    let mut tool = command(Some(account_id));
    let ToolSpec::Command {
        io,
        args,
        program,
        cwd,
        ..
    } = &mut tool.spec
    else {
        return Err("fixture".into());
    };
    *io = IoMode::Json;
    args.clear();
    let secret = "sample-secret";
    let overhead =
        program.len() + cwd.len() + "API_KEY".len() + secret.len() + r#"{"value":""}"#.len();
    let payload = AccountSecretPayload::SecretKv {
        entries: BTreeMap::from([("key".into(), SecretString::new(secret))]),
    };
    let account = Some(ManagedAccount {
        account_id,
        upstream_id: None,
        payload: &payload,
    });
    let args = object(json!({"value":"x".repeat(MAX_RESOLVED_ACTION_BYTES-overhead)}))?;
    let policy = EgressPolicy::default();
    let mut req = tool.resolve_managed(ExecutionId::new(), key(), &args, account, 100, &policy)?;
    req.validate_resolved(100, &policy)?;
    for (total, out, err) in [
        (1, 1, 0),
        (3, 3, 0),
        (4, 3, 1),
        (4096, 3072, 1024),
        (4097, 3073, 1024),
    ] {
        assert_eq!(
            req.action.output_budget(total),
            OutputBudget {
                stdout_bytes: out,
                stderr_bytes: err
            }
        );
    }
    let mut too_large = args;
    too_large.insert(
        "value".into(),
        json!("x".repeat(MAX_RESOLVED_ACTION_BYTES - overhead + 1)),
    );
    assert_eq!(
        tool.resolve_managed(ExecutionId::new(), key(), &too_large, account, 100, &policy),
        Err(ValidationError::ActionLimit)
    );
    req.env_secrets
        .insert("API_KEY".into(), SecretString::new(format!("{secret}x")));
    assert_eq!(
        req.validate_resolved(100, &policy),
        Err(ValidationError::ActionLimit)
    );

    let http = http("https://example.org", account_id);
    assert_eq!(
        http.spec.output_budget(),
        Some(OutputBudget {
            stdout_bytes: 31,
            stderr_bytes: 0
        })
    );
    let encoded_url_overflow = object(
        json!({"path":" ".repeat(MAX_HTTP_URL_BYTES / 3),"query":"q","header":"v","body":false}),
    )?;
    assert_eq!(
        http.validate_example(&encoded_url_overflow)
            .err()
            .map(|issue| issue.error),
        Some(ValidationError::InvalidField("HTTP URL length"))
    );
    let body_overflow = object(
        json!({"path":"p","query":"q","header":"v","body":"x".repeat(MAX_RESOLVED_ACTION_BYTES)}),
    )?;
    assert_eq!(
        http.validate_example(&body_overflow)
            .err()
            .map(|issue| issue.error),
        Some(ValidationError::ActionLimit)
    );
    for tool in [command(None), script(), ssh()] {
        let mut wire = json!(tool);
        for (total, out, err) in [(0, 0, 0), (1, 1, 0), (4096, 2048, 2048), (4097, 2049, 2048)] {
            wire["spec"]["max_output_bytes"] = json!(total);
            let tool: ToolDefinition = serde_json::from_value(wire.clone())?;
            tool.validate_structure()?;
            assert_eq!(
                tool.spec.output_budget(),
                Some(OutputBudget {
                    stdout_bytes: out,
                    stderr_bytes: err
                })
            );
        }
    }
    Ok(())
}

#[test]
fn managed_definition_and_runtime_have_independent_inclusive_limits() -> Result {
    let mut definition = script();
    if let ToolSpec::Script { runtime_ms, .. } = &mut definition.spec {
        *runtime_ms = MAX_RUNTIME_MS + 1;
    }
    rejected_at(&definition, "/spec/runtime_ms")?;
    if let ToolSpec::Script { runtime_ms, .. } = &mut definition.spec {
        *runtime_ms = MAX_RUNTIME_MS;
    }
    definition.validate_structure()?;
    assert_eq!(
        definition.validate(MAX_RUNTIME_MS - 1, 0, &EgressPolicy::default()),
        Err(ValidationError::RuntimeLimit)
    );

    let extra = MAX_TOOL_DEFINITION_BYTES - serde_json::to_vec(&definition)?.len();
    if let ToolSpec::Script { code, .. } = &mut definition.spec {
        code.push_str(&" ".repeat(extra));
    }
    assert_eq!(
        serde_json::to_vec(&definition)?.len(),
        MAX_TOOL_DEFINITION_BYTES
    );
    definition.validate_structure()?;
    if let ToolSpec::Script { code, .. } = &mut definition.spec {
        code.push(' ');
    }
    assert_eq!(
        definition.validate_structure(),
        Err(ValidationError::DefinitionLimit)
    );
    Ok(())
}

#[test]
fn process_accounts_require_explicit_keys_before_and_after_lookup() -> Result {
    for mut tool in [command(None), script()] {
        let issue = tool
            .validate_source(true)
            .err()
            .ok_or("unused account accepted")?;
        assert_eq!(issue.path, "/spec/account_id");
        tool.spec.set_account_id(Some(AccountId::new()))?;
        rejected_at(&tool, "/spec/account_id")?;
        if let ToolSpec::Command { env, .. } | ToolSpec::Script { env, .. } = &mut tool.spec {
            env.insert(
                "LABEL".into(),
                EnvBinding::Literal {
                    value: "local".into(),
                },
            );
        }
        rejected_at(&tool, "/spec/account_id")?;
        if let ToolSpec::Command { env, .. } | ToolSpec::Script { env, .. } = &mut tool.spec {
            env.insert("TOKEN".into(), EnvBinding::Secret { key: "key".into() });
        }
        tool.validate_structure()?;
        tool.spec.set_account_id(None)?;
        tool.validate_source(true)?;
        rejected_at(&tool, "/spec/env/TOKEN")?;
    }
    Ok(())
}

#[test]
fn missing_or_foreign_account_material_never_satisfies_a_secret_reference() -> Result {
    let id = AccountId::new();
    let tool = command(Some(id));
    let args = object(json!({"value":"x"}))?;
    let payload = AccountSecretPayload::SecretKv {
        entries: BTreeMap::from([("another".into(), SecretString::new("hidden-value"))]),
    };
    let account = ManagedAccount {
        account_id: id,
        upstream_id: None,
        payload: &payload,
    };
    let policy = EgressPolicy::default();
    let checked = tool.check_example(&args)?;
    let checked = tool.validate_managed_policy(checked, 100, &policy)?;
    let issue = tool
        .validate_managed_example_after_source(checked, Some(account))
        .err()
        .ok_or("missing secret resolved")?;
    assert_eq!(issue.error, ValidationError::MissingSecret);
    assert_eq!(issue.path, "/spec/env/API_KEY");
    assert!(!issue.to_string().contains("hidden-value"));
    for account in [
        ManagedAccount {
            account_id: AccountId::new(),
            ..account
        },
        ManagedAccount {
            upstream_id: Some(UpstreamId::new()),
            ..account
        },
    ] {
        let checked = tool.check_example(&args)?;
        let checked = tool.validate_managed_policy(checked, 100, &policy)?;
        let issue = tool
            .validate_managed_example_after_source(checked, Some(account))
            .err()
            .ok_or("foreign account accepted")?;
        assert_eq!(issue.error, ValidationError::InvalidAccount);
        assert_eq!(issue.path, "/spec/account_id");
    }
    Ok(())
}

#[cfg(feature = "openapi")]
#[test]
fn managed_openapi_types_require_io_and_enforce_static_ranges() -> Result {
    let schema = support::schema_validator::<ToolDefinition>()?;
    for tool in [command(None), script()] {
        let mut wire = json!(tool);
        let spec = wire["spec"].as_object_mut().ok_or("spec")?;
        spec.remove("io");
        assert!(!schema.is_valid(&wire));
        wire["spec"]["io"] = json!("text");
        assert!(schema.is_valid(&wire));
        for (field, value) in [
            ("io", json!("auto")),
            ("runtime_ms", json!(0)),
            ("runtime_ms", json!(MAX_RUNTIME_MS + 1)),
            ("max_output_bytes", json!(MAX_OUTPUT_BYTES + 1)),
            ("target_selector", json!({"kind":"fixed","node_ids":[]})),
        ] {
            let mut bad = wire.clone();
            bad["spec"][field] = value;
            assert!(!schema.is_valid(&bad), "{field}");
        }
    }
    let io = support::schema_validator::<ProcessInput>()?;
    assert!(io.is_valid(&json!({"kind":"text","args":[]})));
    assert!(io.is_valid(&json!({"kind":"json","stdin_json":"{}"})));
    assert!(!io.is_valid(&json!({"kind":"json","stdin_json":"{}","args":[]})));
    Ok(())
}

#[test]
fn http_url_length_enforces_transport_limit() -> Result {
    let policy = EgressPolicy::from_cidrs(&["127.0.0.1/32"], false)?;
    let base = "http://127.0.0.1:8080/x";
    let tool = ToolDefinition {
        description: Some("Query limit".into()),
        input_schema: Some(json!({
            "type": "object",
            "properties": { "q": { "type": "string" } },
            "required": ["q"]
        })),
        annotations: None,
        spec: ToolSpec::Http {
            method: HttpMethod::Get,
            base_url: base.into(),
            path_segments: Vec::new(),
            query: BTreeMap::from([("q".into(), ArgBinding::Arg { name: "q".into() })]),
            headers: BTreeMap::new(),
            body: None,
            account_id: None,
            target_selector: target(),
            runtime_ms: 100,
            max_output_bytes: 1024,
        },
    };
    let prefix_len = format!("{base}?q=").len();
    let max_value = MAX_HTTP_URL_BYTES - prefix_len;
    let ok_args = object(json!({"q": "x".repeat(max_value)}))?;
    let req = tool.resolve_managed(ExecutionId::new(), key(), &ok_args, None, 100, &policy)?;
    req.validate_resolved(100, &policy)?;

    let too_long_args = object(json!({"q": "x".repeat(max_value + 1)}))?;
    assert!(tool.validate_example(&too_long_args).is_err());
    assert!(
        tool.resolve_managed(
            ExecutionId::new(),
            key(),
            &too_long_args,
            None,
            100,
            &policy
        )
        .is_err()
    );
    let mut bad = req;
    if let ResolvedAction::Http { url, .. } = &mut bad.action {
        url.push('x');
    }
    assert!(bad.validate_resolved(100, &policy).is_err());
    Ok(())
}

#[test]
fn explicit_null_is_rejected_on_optional_tool_fields() -> Result {
    let base = json!(command(None));
    for (pointer, value) in [
        ("/annotations", Value::Null),
        ("/annotations", json!({"title": null})),
        ("/annotations", json!({"read_only_hint": null})),
        ("/description", Value::Null),
        ("/spec/account_id", Value::Null),
    ] {
        let mut bad = base.clone();
        if pointer == "/annotations" {
            bad["annotations"] = value;
        } else if pointer == "/description" {
            bad["description"] = value;
        } else {
            bad["spec"]["account_id"] = value;
        }
        assert!(
            serde_json::from_value::<ToolDefinition>(bad).is_err(),
            "accepted null at {pointer}"
        );
    }
    let mut http = json!(ToolDefinition {
        description: Some("http".into()),
        input_schema: Some(json!({"type":"object"})),
        annotations: None,
        spec: ToolSpec::Http {
            method: HttpMethod::Get,
            base_url: "https://example.com".into(),
            path_segments: Vec::new(),
            query: BTreeMap::new(),
            headers: BTreeMap::new(),
            body: None,
            account_id: None,
            target_selector: target(),
            runtime_ms: 100,
            max_output_bytes: 1024,
        },
    });
    http["spec"]["body"] = Value::Null;
    assert!(serde_json::from_value::<ToolDefinition>(http).is_err());
    let mut ssh = json!(ToolDefinition {
        description: Some("ssh".into()),
        input_schema: Some(json!({"type":"object"})),
        annotations: None,
        spec: ToolSpec::Ssh {
            host: "example.com".into(),
            port: 22,
            user: "worker".into(),
            command: "echo".into(),
            args: Vec::new(),
            known_hosts_file: "/etc/ssh/known_hosts".into(),
            account_id: None,
            identity_file: Some("/keys/id".into()),
            target_selector: target(),
            runtime_ms: 100,
            max_output_bytes: 1024,
        },
    });
    ssh["spec"]["identity_file"] = Value::Null;
    assert!(serde_json::from_value::<ToolDefinition>(ssh).is_err());
    Ok(())
}
