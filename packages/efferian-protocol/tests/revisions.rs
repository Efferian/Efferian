use std::collections::BTreeMap;

use efferian_protocol::*;
use serde_json::{Value, json};

type Result = std::result::Result<(), Box<dyn std::error::Error>>;

fn authored(id: UpstreamId) -> ToolDefinition {
    ToolDefinition {
        description: Some("Approved".into()),
        annotations: Some(ToolAnnotations::default()),
        input_schema: None,
        spec: ToolSpec::UpstreamRef {
            upstream_id: id,
            upstream_tool_name: "jobs".into(),
            account_mode: UpstreamAccountMode::None,
            shared_account_id: None,
            runtime_ms: 100,
        },
    }
}

fn discovered() -> DiscoveredUpstreamTool {
    DiscoveredUpstreamTool {
        name: "jobs".into(),
        description: Some("Offered".into()),
        input_schema: json!({"type":"object","properties":{}}),
        output_schema: Some(json!({"type":"object"})),
        annotations: Some(json!({"title":"Jobs", "readOnlyHint":true, "x-feature":"A"})),
    }
}

#[test]
fn the_contract_fingerprint_covers_raw_metadata_even_under_overrides() -> Result {
    let id = UpstreamId::new();
    let tool = authored(id);
    let freeze = |method: &DiscoveredUpstreamTool| {
        tool.freeze_revision(Some((id, method)), 100, 100, &EgressPolicy::default())
    };
    let original = discovered();
    let expected = freeze(&original)?;
    let bytes = expected.canonical_bytes()?;
    assert_eq!(
        ToolRevisionDefinition::decode(&bytes, ToolKind::UpstreamRef)?,
        expected
    );
    assert!(ToolRevisionDefinition::decode(&bytes, ToolKind::Http).is_err());
    let mut reordered = original.clone();
    reordered.input_schema = json!({"properties":{}, "type":"object"});
    assert_eq!(original.contract_digest()?, reordered.contract_digest()?);
    assert_eq!(bytes, freeze(&reordered)?.canonical_bytes()?);
    for changed in [
        DiscoveredUpstreamTool {
            description: None,
            ..original.clone()
        },
        DiscoveredUpstreamTool {
            output_schema: None,
            ..original.clone()
        },
        DiscoveredUpstreamTool {
            output_schema: Some(json!({"type":"object","minProperties":1})),
            ..original.clone()
        },
        DiscoveredUpstreamTool {
            annotations: None,
            ..original.clone()
        },
        DiscoveredUpstreamTool {
            annotations: Some(json!({"title":"Jobs", "readOnlyHint":true, "x-feature":"B"})),
            ..original.clone()
        },
    ] {
        let next = freeze(&changed)?;
        assert_eq!(expected.definition(), next.definition());
        assert_ne!(original.contract_digest()?, changed.contract_digest()?);
        assert_ne!(bytes, next.canonical_bytes()?);
    }
    let mut corrupt: Value = serde_json::from_slice(&bytes)?;
    corrupt["upstream"]["description"] = json!("other");
    assert!(
        ToolRevisionDefinition::decode(&canonical_json_bytes(&corrupt)?, ToolKind::UpstreamRef)
            .is_err()
    );
    Ok(())
}

#[test]
fn discovery_metadata_is_strict_without_compiling_unselected_schemas() -> Result {
    let mut method = discovered();
    method.output_schema = Some(json!({"type":"object","minProperties":"bad"}));
    method.validate_shape()?;
    for key in [
        "name",
        "input_schema",
        "output_schema",
        "description",
        "annotations",
    ] {
        let mut malformed = json!(method);
        malformed[key] = Value::Null;
        assert!(serde_json::from_value::<DiscoveredUpstreamTool>(malformed).is_err());
    }
    for name in ["", ".", "..", " two", "bad/name", &"a".repeat(129)] {
        assert!(validate_upstream_tool_name(name).is_err());
    }
    assert!(validate_upstream_tool_name(RESERVED_CONTROL_TOOL_NAMES[0]).is_ok());
    method.input_schema = json!({"type":"object","x-mcp-header":"bad"});
    assert!(method.validate_shape().is_err());
    method.input_schema = json!({"type":"object"});
    method.annotations = Some(json!({"readOnlyHint": "true"}));
    assert!(method.validate_shape().is_err());
    Ok(())
}

#[test]
fn each_discovered_schema_has_its_own_json_depth_budget() -> Result {
    let mut method = discovered();
    let mut nested = json!({});
    for _ in 1..MAX_JSON_DEPTH {
        nested = json!({"x":nested});
    }
    method.input_schema = nested.clone();
    method.output_schema = Some(nested.clone());
    method.validate_shape()?;
    let encoded = serde_json::to_vec(&method)?;
    assert_eq!(
        serde_json::from_slice::<DiscoveredUpstreamTool>(&encoded)?,
        method
    );
    for field in ["input_schema", "output_schema"] {
        let mut value = json!(method);
        value[field] = json!({"x":nested});
        assert!(
            serde_json::from_slice::<DiscoveredUpstreamTool>(&serde_json::to_vec(&value)?).is_err()
        );
    }
    method.output_schema = Some(json!({"x":nested}));
    assert!(method.validate_shape().is_err());
    Ok(())
}

#[test]
fn account_destinations_are_explicit_and_unambiguous_on_requests_and_metadata() -> Result {
    let id = UpstreamId::new();
    let mut put = json!({
        "expected":{"kind":"absent"},
        "secret":{"kind":"http_auth","auth":{"kind":"bearer","token":"example"}},
    });
    let mut metadata = json!({
        "slug":"reader", "account_id":AccountId::new(), "kind":"http_auth",
        "secret_version":1, "available":true
    });
    assert!(serde_json::from_value::<AccountPutRequest>(put.clone()).is_err());
    assert!(serde_json::from_value::<SharedAccount>(metadata.clone()).is_err());
    for (target, valid) in [
        (json!({"kind":"managed"}), true),
        (json!({"kind":"upstream","upstream_id":id}), true),
        (json!({"kind":"managed","upstream_id":id}), false),
        (json!({"kind":"upstream"}), false),
        (json!({"upstream_id":id}), false),
        (Value::Null, false),
    ] {
        put["target"] = target.clone();
        metadata["target"] = target;
        let request = serde_json::from_value::<AccountPutRequest>(put.clone());
        let reply = serde_json::from_value::<SharedAccount>(metadata.clone());
        assert_eq!(request.is_ok(), valid);
        assert_eq!(reply.is_ok(), valid);
        if valid {
            assert_eq!(request?.target, reply?.target);
        }
    }
    Ok(())
}

#[test]
fn candidates_pins_and_writes_have_one_unambiguous_shape() -> Result {
    let id = UpstreamId::new();
    let digest = discovered().contract_digest()?;
    let candidate = json!({"kind":"upstream","definition":authored(id),"contract_digest":digest});
    let pins = json!({"kind":"upstream","upstream_id":id,"contract_digest":digest});
    let request = json!({"candidate":candidate,"pins":pins,"expected":{"kind":"absent"},"proposed_version":1});
    let _: ToolPutRequest = serde_json::from_value(request.clone())?;
    for path in ["/candidate/kind", "/pins/kind", "/proposed_version"] {
        let mut value = request.clone();
        let (parent, field) = path.rsplit_once('/').ok_or("missing field")?;
        value
            .pointer_mut(parent)
            .and_then(Value::as_object_mut)
            .ok_or("missing object")?
            .remove(field);
        assert!(serde_json::from_value::<ToolPutRequest>(value).is_err());
    }
    for version in [json!(0), json!(0.0), json!(u64::MAX), json!(null)] {
        let mut value = request.clone();
        value["proposed_version"] = version;
        assert!(serde_json::from_value::<ToolPutRequest>(value).is_err());
    }
    for (field, value) in [
        ("example", json!({})),
        ("account", Value::Null),
        ("pinned_node_ids", json!([])),
    ] {
        let mut body = candidate.clone();
        body[field] = value;
        assert!(serde_json::from_value::<ToolCandidate>(body).is_err());
    }
    for replacement in [Value::Null, json!({"type":"object"})] {
        let mut body = candidate.clone();
        body["definition"]["input_schema"] = replacement;
        assert!(serde_json::from_value::<ToolCandidate>(body).is_err());
    }
    let mut managed = candidate.clone();
    managed["kind"] = json!("managed");
    managed
        .as_object_mut()
        .ok_or("candidate")?
        .remove("contract_digest");
    managed["example"] = json!({});
    assert!(serde_json::from_value::<ToolCandidate>(managed).is_err());
    let mut body = candidate;
    body["definition"]["spec"]["shared_account_id"] = Value::Null;
    assert!(serde_json::from_value::<ToolCandidate>(body).is_err());
    Ok(())
}

#[test]
fn revision_fields_project_managed_rejects_upstream_and_frozen_review_inherits_metadata() -> Result
{
    let upstream_id = UpstreamId::new();
    let other_upstream_id = UpstreamId::new();
    let upstream = Upstream {
        upstream_id,
        slug: "ci".into(),
        registration_mode: RegistrationMode::StreamableHttp,
        address: "https://ci.example/mcp".into(),
        destination_digest: "ab".repeat(32),
        config_version: std::num::NonZeroU64::MIN,
        context_approved: true,
        available: true,
    };

    // Unfrozen UpstreamRef must fail project_managed instead of producing bogus digests.
    let authored_override = authored(upstream_id);
    assert_eq!(
        RevisionFields::project_managed(&authored_override),
        Err(ValidationError::MissingUpstreamTool)
    );

    // Frozen UpstreamRef with inherited vs overridden description/annotations.
    let mut authored_inherit = authored(upstream_id);
    authored_inherit.description = None;
    authored_inherit.annotations = None;
    let method = discovered();
    let frozen_override = authored_override.freeze_revision(
        Some((upstream_id, &method)),
        100,
        100,
        &EgressPolicy::default(),
    )?;
    let frozen_inherit = authored_inherit.freeze_revision(
        Some((upstream_id, &method)),
        100,
        100,
        &EgressPolicy::default(),
    )?;
    assert_eq!(
        frozen_override.definition_digest()?,
        sha256_hex(&frozen_override.canonical_bytes()?)
    );
    let override_fields = frozen_override.review_fields(Some(&upstream))?;
    let inherit_fields = frozen_inherit.review_fields(Some(&upstream))?;
    assert_ne!(
        override_fields.field_digests["description"],
        inherit_fields.field_digests["description"]
    );
    assert_ne!(
        override_fields.field_digests["annotations"],
        inherit_fields.field_digests["annotations"]
    );
    // Mismatched upstream identity or missing upstream is rejected, and
    // contract_digest() is cached and round-tripped cleanly across decode().
    let upstream_bytes = frozen_override.canonical_bytes()?;
    let decoded_upstream = ToolRevisionDefinition::decode(&upstream_bytes, ToolKind::UpstreamRef)?;
    assert_eq!(decoded_upstream, frozen_override);
    assert_eq!(
        decoded_upstream.contract_digest(),
        Some(method.contract_digest()?.as_str())
    );
    assert!(frozen_override.review_fields(None).is_err());
    let wrong_upstream = Upstream {
        upstream_id: other_upstream_id,
        ..upstream
    };
    assert!(
        frozen_override
            .review_fields(Some(&wrong_upstream))
            .is_err()
    );

    // Managed revision works cleanly with project_managed & decode validates structure + node order.
    let mut nodes = vec![NodeId::new(), NodeId::new()];
    nodes.sort();
    let managed = ToolDefinition {
        description: Some("Echo".into()),
        annotations: None,
        input_schema: Some(json!({"type": "object"})),
        spec: ToolSpec::Command {
            io: IoMode::Text,
            program: "/bin/echo".into(),
            args: vec![],
            cwd: "/work".into(),
            env: Default::default(),
            account_id: None,
            target_selector: TargetSelector::Fixed {
                node_ids: nodes.clone(),
            },
            runtime_ms: 1000,
            max_output_bytes: 1024,
        },
    };
    let frozen_managed = managed.freeze_revision(None, 1000, 1000, &EgressPolicy::default())?;
    assert_eq!(frozen_managed.contract_digest(), None);
    assert_eq!(
        RevisionFields::project_managed(&managed)?,
        frozen_managed.review_fields(None)?
    );
    assert_eq!(
        frozen_managed.definition_digest()?,
        sha256_hex(&frozen_managed.canonical_bytes()?)
    );

    // Decode rejects structurally corrupt managed definitions, Tag selectors,
    // non-object input schemas, and unsorted Fixed.node_ids.
    let valid_bytes = frozen_managed.canonical_bytes()?;
    assert_eq!(
        ToolRevisionDefinition::decode(&valid_bytes, ToolKind::Command)?,
        frozen_managed
    );
    let mut unsorted = managed.clone();
    unsorted.spec.set_target_selector(TargetSelector::Fixed {
        node_ids: vec![nodes[1], nodes[0]],
    })?;
    assert!(
        unsorted
            .freeze_revision(None, 1000, 1000, &EgressPolicy::default())
            .is_err()
    );
    let unsorted_bytes = canonical_json_bytes(&serde_json::to_value(&unsorted)?)?;
    assert!(ToolRevisionDefinition::decode(&unsorted_bytes, ToolKind::Command).is_err());

    let mut tag_selector = managed.clone();
    tag_selector
        .spec
        .set_target_selector(TargetSelector::Tag { tag: "blue".into() })?;
    assert!(
        tag_selector
            .freeze_revision(None, 1000, 1000, &EgressPolicy::default())
            .is_err()
    );
    let tag_bytes = canonical_json_bytes(&serde_json::to_value(&tag_selector)?)?;
    assert!(ToolRevisionDefinition::decode(&tag_bytes, ToolKind::Command).is_err());

    let mut bad_schema = managed.clone();
    bad_schema.input_schema = Some(json!({"type": "string"}));
    let bad_schema_bytes = canonical_json_bytes(&serde_json::to_value(&bad_schema)?)?;
    assert!(ToolRevisionDefinition::decode(&bad_schema_bytes, ToolKind::Command).is_err());

    let mut bad_cwd = managed.clone();
    if let ToolSpec::Command { cwd, .. } = &mut bad_cwd.spec {
        *cwd = "relative/path".into();
    }
    let bad_cwd_bytes = canonical_json_bytes(&serde_json::to_value(&bad_cwd)?)?;
    assert!(ToolRevisionDefinition::decode(&bad_cwd_bytes, ToolKind::Command).is_err());

    // Decode rejects lossy JSON numbers in raw revision bytes.
    let valid_text = String::from_utf8(valid_bytes)?;
    let lossy_text = valid_text.replace(
        r#""type":"object""#,
        r#""minimum":1.0000000000000001e18,"type":"object""#,
    );
    assert_ne!(lossy_text, valid_text);
    assert!(ToolRevisionDefinition::decode(lossy_text.as_bytes(), ToolKind::Command).is_err());

    // check_example rejects ToolSpec::UpstreamRef and returns a borrow-bound
    // CheckedExample<'_> -> PolicyCheckedExample<'_> pipeline so callers cannot
    // substitute another ToolDefinition or mutate fields between stages.
    let upstream_ref = ToolDefinition {
        description: Some("up".into()),
        annotations: None,
        input_schema: None,
        spec: ToolSpec::UpstreamRef {
            upstream_id: UpstreamId::new(),
            upstream_tool_name: "ping".into(),
            account_mode: UpstreamAccountMode::None,
            shared_account_id: None,
            runtime_ms: 1000,
        },
    };
    let Err(err) = upstream_ref.check_example(&serde_json::Map::new()) else {
        return Err("expected check_example to reject UpstreamRef".into());
    };
    assert_eq!(err.path, "/spec/kind");

    let mut http_plain = ToolDefinition {
        description: Some("plain http".into()),
        annotations: None,
        input_schema: Some(
            json!({"type": "object", "properties": {}, "additionalProperties": false}),
        ),
        spec: ToolSpec::Http {
            method: HttpMethod::Get,
            base_url: "http://public.example/api".into(),
            path_segments: vec![ArgBinding::Arg { name: "".into() }],
            query: BTreeMap::new(),
            headers: BTreeMap::new(),
            body: None,
            account_id: None,
            target_selector: TargetSelector::Fixed {
                node_ids: vec![nodes[0]],
            },
            runtime_ms: 1000,
            max_output_bytes: 1024,
        },
    };
    let mut http_args = serde_json::Map::new();
    http_args.insert("".into(), json!("seg"));
    let policy_checked = http_plain
        .check_example(&http_args)?
        .validate_managed_policy(1000, &EgressPolicy::default())?;
    policy_checked.validate_managed_example_after_source(None)?;
    // Adding an account switches egress policy from Plain to
    // RequireHttpsByDefault so http:// is rejected at validate_managed_policy.
    if let ToolSpec::Http { account_id, .. } = &mut http_plain.spec {
        *account_id = Some(AccountId::new());
    }
    let Err(err) = http_plain
        .check_example(&http_args)?
        .validate_managed_policy(1000, &EgressPolicy::default())
    else {
        return Err("expected RequireHttpsByDefault to reject plain http://".into());
    };
    assert_eq!(err.path, "/spec/base_url");

    // RevisionReview::validate accepts Arg { name: "" } in Http.path_segments
    // (matching ToolDefinition) and rejects oversized Http URLs and excessive
    // path_segments arrays.
    let http_review = RevisionReview {
        tool_id: ToolId::new(),
        tool_version: std::num::NonZeroU64::MIN,
        definition_digest: "a".repeat(64),
        input_schema_sha256: "b".repeat(64),
        runtime_ms: 1000,
        node_ids: vec![nodes[0]],
        max_output_bytes: Some(1024),
        account_id: None,
        details: RevisionDetails::Http {
            method: HttpMethod::Get,
            base_url: "https://api.example/v1".into(),
            path_segments: vec![ArgBinding::Arg { name: "".into() }],
        },
        field_digests: ["annotations", "body", "description", "headers", "query"]
            .into_iter()
            .map(|k| (k.to_owned(), "c".repeat(64)))
            .collect(),
    };
    http_review.validate()?;
    // Oversized base_url (including dot-segments that collapse after parsing),
    // excessive path_segments count, and oversized literal segments must all
    // fail pre-checks before URL construction.
    let mut bad_url = http_review.clone();
    if let RevisionDetails::Http { base_url, .. } = &mut bad_url.details {
        *base_url = format!(
            "https://api.example/{}",
            "../".repeat(efferian_protocol::MAX_TOOL_DEFINITION_BYTES / 3 + 2)
        );
    }
    assert_eq!(
        bad_url.validate(),
        Err(ValidationError::InvalidField("revision review"))
    );
    let mut too_many_segments = http_review.clone();
    if let RevisionDetails::Http { path_segments, .. } = &mut too_many_segments.details {
        *path_segments = vec![
            ArgBinding::Arg { name: "".into() };
            efferian_protocol::MAX_HTTP_URL_BYTES / 2 + 1
        ];
    }
    assert_eq!(
        too_many_segments.validate(),
        Err(ValidationError::InvalidField("revision review"))
    );
    let mut oversized_literal = http_review;
    if let RevisionDetails::Http { path_segments, .. } = &mut oversized_literal.details {
        *path_segments = vec![ArgBinding::Literal {
            value: " ".repeat(efferian_protocol::MAX_HTTP_URL_BYTES + 16),
        }];
    }
    assert_eq!(
        oversized_literal.validate(),
        Err(ValidationError::InvalidField("revision review"))
    );

    // canonical_bytes rejects lossy numbers and UpstreamRef decode requires
    // type=object on both input_schema and output_schema (verified with real
    // canonical bytes and matching contract_digest so the guard is unmasked).
    let mut lossy_def = managed.clone();
    lossy_def.input_schema = Some(serde_json::from_str(
        r#"{"type":"object","properties":{"n":{"type":"number","minimum":1.0000000000000001e18}}}"#,
    )?);
    let frozen_lossy = lossy_def.freeze_revision(None, 1000, 1000, &EgressPolicy::default())?;
    assert!(frozen_lossy.canonical_bytes().is_err());

    for (input_schema, output_schema) in [
        (json!({"type": "string"}), None),
        (json!({"type": "object"}), Some(json!({"type": "array"}))),
    ] {
        let bad_discovered = DiscoveredUpstreamTool {
            name: "ping".into(),
            description: None,
            annotations: None,
            input_schema,
            output_schema,
        };
        let digest = bad_discovered.contract_digest()?;
        let bad_up_value = json!({
            "contract_digest": digest,
            "spec": {
                "kind": "upstream_ref",
                "upstream_id": UpstreamId::new(),
                "upstream_tool_name": "ping",
                "account_mode": "none",
                "runtime_ms": 1000,
            },
            "upstream": bad_discovered,
        });
        let bad_up_bytes = efferian_protocol::canonical_json_bytes(&bad_up_value)?;
        let Err(err) = ToolRevisionDefinition::decode(&bad_up_bytes, ToolKind::UpstreamRef) else {
            return Err("expected UpstreamRef decode to reject non-object schema".into());
        };
        assert_eq!(err, ValidationError::InvalidField("upstream schema"));
    }

    // Http LiteralJson enforces MAX_JSON_DEPTH (64 allowed, 65 rejected) and
    // preserves exact PartialEq round-trip including 0.0/-0.0 normalization.
    let nested = |depth: usize| {
        let mut value = json!(0.0);
        for _ in 0..depth {
            value = Value::Array(vec![value]);
        }
        value
    };
    let http_tool = |body_value: Value| ToolDefinition {
        description: Some("http tool".into()),
        input_schema: Some(json!({
            "type": "object",
            "properties": {"x": {"type": "number", "minimum": -0.0}},
            "additionalProperties": false
        })),
        annotations: None,
        spec: ToolSpec::Http {
            method: HttpMethod::Post,
            base_url: "https://api.example/v1".into(),
            path_segments: vec![],
            query: BTreeMap::new(),
            headers: BTreeMap::new(),
            body: Some(HttpBodyBinding::LiteralJson { value: body_value }),
            account_id: None,
            target_selector: TargetSelector::Fixed {
                node_ids: vec![nodes[0]],
            },
            runtime_ms: 1000,
            max_output_bytes: 1024,
        },
    };
    let ok_http = http_tool(nested(MAX_JSON_DEPTH)).freeze_revision(
        None,
        1000,
        1000,
        &EgressPolicy::default(),
    )?;
    assert_eq!(
        ToolRevisionDefinition::decode(&ok_http.canonical_bytes()?, ToolKind::Http)?,
        ok_http
    );
    let Err(deep_err) = http_tool(nested(MAX_JSON_DEPTH + 1)).freeze_revision(
        None,
        1000,
        1000,
        &EgressPolicy::default(),
    ) else {
        return Err("expected HTTP JSON body depth error".into());
    };
    assert_eq!(
        deep_err.error,
        ValidationError::InvalidField("HTTP JSON body depth")
    );

    // DiscoveredUpstreamTool::contract_digest & canonical_json_string match
    // canonical_json_sha256(to_value) across all 8 optional-field masks, escapes, and +-0.0.
    for mask in 0_u8..8 {
        let tool = DiscoveredUpstreamTool {
            name: "run_report".into(),
            description: (mask & 1 != 0).then(|| "line1\n\"quoted\"\\tail".into()),
            input_schema: json!({
                "type": "object",
                "properties": {"z": {"type": "number", "minimum": -0.0}, "a": {"type": "string"}},
                "additionalProperties": false
            }),
            output_schema: (mask & 2 != 0).then(|| {
                json!({
                    "type": "object",
                    "properties": {"b": {"const": 0.0}, "a": {"type": "boolean"}},
                    "additionalProperties": false
                })
            }),
            annotations: (mask & 4 != 0)
                .then(|| json!({"readOnlyHint": true, "x-extra": {"b": -0.0, "a": "ok"}})),
        };
        let value = serde_json::to_value(&tool)?;
        assert_eq!(
            tool.canonical_json_string()?.as_bytes(),
            canonical_json_bytes(&value)?
        );
        assert_eq!(tool.contract_digest()?, canonical_json_sha256(&value)?);
    }

    // `digest_http_body` in `RevisionFields::project_managed` matches
    // `canonical_json_sha256(&to_value(&body))` across all 5 body variants.
    for body in [
        None,
        Some(HttpBodyBinding::LiteralText {
            value: "hello\n\"world\"".into(),
        }),
        Some(HttpBodyBinding::LiteralJson {
            value: json!({"z": -0.0, "a": {"y": 0.0, "x": [1, "ok"]}}),
        }),
        Some(HttpBodyBinding::ArgText {
            name: "payload".into(),
        }),
        Some(HttpBodyBinding::ArgJson {
            name: "data".into(),
        }),
    ] {
        let def = ToolDefinition {
            description: Some("HTTP body digest parity".into()),
            input_schema: Some(json!({
                "type": "object",
                "properties": {
                    "payload": {"type": "string"},
                    "data": {"type": "object"},
                },
                "additionalProperties": false,
            })),
            annotations: None,
            spec: ToolSpec::Http {
                method: HttpMethod::Post,
                base_url: "https://api.example.com".into(),
                path_segments: vec![ArgBinding::Literal {
                    value: "items".into(),
                }],
                query: Default::default(),
                headers: Default::default(),
                body: body.clone(),
                account_id: None,
                runtime_ms: 1000,
                max_output_bytes: 1024,
                target_selector: TargetSelector::Fixed {
                    node_ids: vec![NodeId::new()],
                },
            },
        };
        let fields = RevisionFields::project_managed(&def)?;
        assert_eq!(
            fields.field_digests.get("body").map(String::as_str),
            Some(canonical_json_sha256(&serde_json::to_value(&body)?)?.as_str()),
        );
    }
    Ok(())
}
