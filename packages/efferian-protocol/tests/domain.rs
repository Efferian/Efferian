use std::num::NonZeroU64;

use efferian_protocol::*;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

#[cfg(feature = "openapi")]
mod support;

type Result = std::result::Result<(), Box<dyn std::error::Error>>;

#[test]
fn enrollment_exchange_requires_an_explicit_unambiguous_intent() -> Result {
    let node_id = NodeId::new();
    #[cfg(feature = "openapi")]
    let validator = support::schema_validator::<ExchangeEnrollment>()?;
    for (exchange, wire) in [
        (ExchangeEnrollment::New, json!({"kind":"new"})),
        (
            ExchangeEnrollment::Rotate {
                expected_node_id: node_id,
            },
            json!({"kind":"rotate","expected_node_id":node_id}),
        ),
    ] {
        assert_eq!(json!(exchange), wire);
        assert_eq!(
            serde_json::from_value::<ExchangeEnrollment>(wire.clone())?,
            exchange
        );
        #[cfg(feature = "openapi")]
        assert!(validator.is_valid(&wire));
    }
    for invalid in [
        json!({}),
        json!([]),
        json!(["new"]),
        json!({"kind":"new","expected_node_id":null}),
        json!({"kind":"new","expected_node_id":node_id}),
        json!({"kind":"new","extra":3}),
        json!({"kind":"rotate"}),
        json!({"kind":"rotate","expected_node_id":null}),
        json!({"kind":"rotate","expected_node_id":HubId::new()}),
        json!({"kind":"other"}),
    ] {
        assert!(
            serde_json::from_value::<ExchangeEnrollment>(invalid.clone()).is_err(),
            "{invalid}"
        );
        #[cfg(feature = "openapi")]
        assert!(!validator.is_valid(&invalid), "{invalid}");
    }
    for raw in [
        r#"{"kind":"new","kind":"new"}"#,
        &format!(
            r#"{{"kind":"rotate","expected_node_id":"{node_id}","expected_node_id":"{node_id}"}}"#
        ),
    ] {
        assert!(serde_json::from_str::<ExchangeEnrollment>(raw).is_err());
    }
    Ok(())
}

#[test]
fn grants_bind_whole_limits_and_tokens_bound_their_count() -> Result {
    let principal_id = PrincipalId::new_user();
    let limit = Limit {
        profile_id: ProfileId::new(),
        edition: EditionSelector::Edition {
            edition_id: EditionId::new(),
        },
        target: Target::Node {
            node_id: NodeId::new(),
        },
        capability: AccessCapability::Invoke,
    };
    for entry in [
        GrantEntry::Admin,
        GrantEntry::Limit { limit },
        GrantEntry::Limit {
            limit: Limit {
                edition: EditionSelector::Follow,
                target: Target::Upstream {
                    upstream_id: UpstreamId::new(),
                },
                capability: AccessCapability::Discover,
                ..limit
            },
        },
    ] {
        let grant = Grant {
            principal_id,
            entry,
        };
        let wire = json!(grant);
        assert_eq!(serde_json::from_value::<Grant>(wire.clone())?, grant);
        #[cfg(feature = "openapi")]
        assert!(support::schema_validator::<Grant>()?.is_valid(&wire));
    }
    for invalid in [
        json!({"kind":"admin","limit":null}),
        json!({"kind":"limit"}),
        json!({"kind":"limit","limit":{"profile_id":limit.profile_id,"capability":"invoke"}}),
        json!({"kind":"limit","limit":{ "target":limit.target,"edition":limit.edition,"profile_id":limit.profile_id,"capability":"admin"}}),
    ] {
        assert!(serde_json::from_value::<GrantEntry>(invalid).is_err());
    }
    assert!(serde_json::from_str::<GrantEntry>(r#"{"kind":"admin","kind":"admin"}"#).is_err());

    #[derive(Serialize, Deserialize)]
    struct Token {
        #[serde(default, with = "efferian_protocol::token_limits")]
        limits: Option<Vec<Limit>>,
    }

    assert_eq!(serde_json::from_str::<Token>("{}")?.limits, None);
    assert_eq!(
        serde_json::from_str::<Token>(r#"{"limits":null}"#)?.limits,
        None
    );
    for count in [0, 1, MAX_TOKEN_LIMITS] {
        let token = Token {
            limits: Some(vec![limit; count]),
        };
        let value = serde_json::to_value(&token)?;
        assert_eq!(serde_json::from_value::<Token>(value)?.limits, token.limits);
    }
    let too_many = Token {
        limits: Some(vec![limit; MAX_TOKEN_LIMITS + 1]),
    };
    assert!(serde_json::to_value(&too_many).is_err());
    assert!(serde_json::from_value::<Token>(json!({"limits":too_many.limits})).is_err());
    Ok(())
}

fn binding() -> PublicationBinding {
    PublicationBinding {
        public_name: "tool".into(),
        description_override: None,
        curated_featured: false,
        execution_mode: ExecutionMode::Auto,
        inline_wait_ms: None,
        tool_id: ToolId::new(),
        tool_version: NonZeroU64::MIN,
        definition_digest: "0a".repeat(32),
    }
}

#[test]
fn publication_shape_validation() -> Result {
    let mut plan = Publication {
        hub_id: HubId::new(),
        history_id: HistoryId::new(),
        slug: "demo".into(),
        expected: ProfileExpected::Absent,
        access_revision: 0,
        discovery_mode: DiscoveryMode::Full,
        ordered_bindings: vec![],
        dependencies: PublicationDependencies::default(),
    };
    assert!(plan.validate_shape().is_err());
    plan.ordered_bindings.push(binding());
    plan.validate_shape()?;
    plan.expected = ProfileExpected::Existing {
        profile_id: ProfileId::new(),
        edition_id: EditionId::new(),
    };
    plan.validate_shape()?;
    let existing_wire = json!(plan);
    assert_eq!(
        serde_json::from_value::<Publication>(existing_wire.clone())?,
        plan
    );
    #[cfg(feature = "openapi")]
    assert!(support::schema_validator::<Publication>()?.is_valid(&existing_wire));
    for invalid_expected in [
        json!({"kind":"absent","profile_id":ProfileId::new()}),
        json!({"kind":"existing","profile_id":ProfileId::new()}),
        json!({"kind":"existing","edition_id":EditionId::new()}),
        json!({"kind":"create_if_absent"}),
    ] {
        let mut wire = existing_wire.clone();
        wire["expected"] = invalid_expected;
        assert!(serde_json::from_value::<Publication>(wire).is_err());
    }
    let mut huge_rev = existing_wire.clone();
    huge_rev["access_revision"] = json!(u64::MAX);
    assert!(serde_json::from_value::<Publication>(huge_rev).is_err());
    plan.expected = ProfileExpected::Absent;
    plan.slug = "Invalid".into();
    assert!(plan.validate_shape().is_err());
    plan.slug = "demo".into();
    let binding = binding();
    plan.ordered_bindings = vec![binding.clone(), binding.clone()];
    assert!(plan.validate_shape().is_err());
    plan.ordered_bindings.pop();
    plan.ordered_bindings[0].public_name = "efferian_invoke".into();
    assert!(plan.validate_shape().is_err());

    plan.ordered_bindings[0] = binding.clone();
    plan.dependencies
        .selected_upstreams
        .push(UpstreamContractDependency {
            upstream_id: UpstreamId::new(),
            contract_digest: "b0".repeat(32),
        });
    let wire = json!(plan);
    assert_eq!(serde_json::from_value::<Publication>(wire.clone())?, plan);
    #[cfg(feature = "openapi")]
    assert!(support::schema_validator::<Publication>()?.is_valid(&wire));
    plan.validate_shape()?;
    for invalid in [
        String::new(),
        "a".repeat(63),
        "a".repeat(65),
        "A".repeat(64),
        "z".repeat(64),
    ] {
        let mut bad = plan.clone();
        bad.dependencies.selected_upstreams[0].contract_digest = invalid.clone();
        let issue = bad
            .validate_shape()
            .err()
            .ok_or("accepted bad contract_digest")?;
        assert_eq!(
            issue.path,
            "/dependencies/selected_upstreams/0/contract_digest"
        );
        let mut bad = plan.clone();
        bad.ordered_bindings[0].definition_digest = invalid;
        let issue = bad
            .validate_shape()
            .err()
            .ok_or("accepted bad definition_digest")?;
        assert_eq!(issue.path, "/ordered_bindings/0/definition_digest");
    }
    plan.ordered_bindings = (0..MAX_PROFILE_BINDINGS)
        .map(|i| PublicationBinding {
            public_name: format!("tool-{i}"),
            ..binding.clone()
        })
        .collect();
    plan.validate_shape()?;
    plan.ordered_bindings.push(binding);
    assert!(plan.validate_shape().is_err());
    Ok(())
}

#[test]
fn profile_edition_composition_byte_limit_matches_serialized_composition() -> Result {
    for (mode, deps) in [
        (DiscoveryMode::Full, PublicationDependencies::default()),
        (
            DiscoveryMode::Curated,
            PublicationDependencies {
                static_accounts: vec![StaticAccountDependency {
                    account_id: AccountId::new(),
                    secret_version: NonZeroU64::MIN,
                }],
                selected_upstreams: vec![UpstreamContractDependency {
                    upstream_id: UpstreamId::new(),
                    contract_digest: "c0".repeat(32),
                }],
            },
        ),
    ] {
        let edition = ProfileEdition {
            profile_id: ProfileId::new(),
            edition_id: EditionId::new(),
            history_id: HistoryId::new(),
            version: NonZeroU64::MIN,
            discovery_mode: mode,
            published_by: PrincipalId::new_user(),
            published_at_ms: 1,
            archive_expires_at_ms: None,
            ordered_bindings: vec![PublicationBinding {
                description_override: Some("Summary".into()),
                curated_featured: true,
                inline_wait_ms: Some(15_000),
                ..binding()
            }],
            dependencies: deps,
        };
        let exact_len = serde_json::to_vec(&edition.composition())?.len();
        assert!(edition.composition_fits_byte_limit(exact_len));
        assert!(!edition.composition_fits_byte_limit(exact_len - 1));
    }
    Ok(())
}

fn fact() -> ExecutionFact {
    ExecutionFact {
        execution_id: ExecutionId::new(),
        request_key: RequestKey {
            origin_history_id: HistoryId::new(),
            caller_principal_id: PrincipalId::new_user(),
            request_id: RequestId::new(),
        },
        owner_at_accept: None,
        invoke_kind: InvokeKind::ToolTest,
        profile_id: None,
        edition_id: None,
        public_name: "run".to_owned(),
        tool_id: ToolId::new(),
        tool_version: NonZeroU64::MIN,
        target: Target::Node {
            node_id: NodeId::new(),
        },
        account_id: Some(AccountId::new()),
        credential_version: Some(NonZeroU64::MIN),
    }
}

#[test]
fn positive_version_fields() -> Result {
    fn check<T: DeserializeOwned + Serialize>(data: T, field: &str, optional: bool) -> Result {
        let mut wire = json!(data);
        assert_eq!(wire[field], 1);
        assert!(serde_json::from_value::<T>(wire.clone()).is_ok());
        for invalid in [json!(0), json!(-1), json!(1.5), json!("1"), json!(u64::MAX)] {
            wire[field] = invalid;
            assert!(serde_json::from_value::<T>(wire.clone()).is_err());
        }
        wire[field] = Value::Null;
        assert_eq!(serde_json::from_value::<T>(wire.clone()).is_ok(), optional);
        wire.as_object_mut().ok_or("object")?.remove(field);
        assert_eq!(serde_json::from_value::<T>(wire).is_ok(), optional);
        Ok(())
    }
    check(
        StaticAccountDependency {
            account_id: AccountId::new(),
            secret_version: NonZeroU64::MIN,
        },
        "secret_version",
        false,
    )?;
    check(binding(), "tool_version", false)?;
    check(fact(), "tool_version", false)?;
    check(fact(), "credential_version", true)?;

    // Non-negative int64 wire fields reject u64::MAX across events, results, and bridge frames.
    let overflow = (i64::MAX as u64) + 1;
    let summary_bad = json!({
        "duration_ms": overflow,
        "truncated": false,
        "stdout_truncated": false,
        "stderr_truncated": false,
    });
    assert!(serde_json::from_value::<ExecutionSummary>(summary_bad).is_err());

    let hub_id = HubId::new();
    let history_id = HistoryId::new();
    let event_ok = EventEnvelope {
        seq: 1,
        event_id: EventId::new(),
        source_id: hub_id,
        history_id,
        revision: Some(i64::MAX as u64),
        actor_id: ActorId::Hub(hub_id),
        created_at_ms: 100,
        event: Event::ExecutionFinished(ExecutionEventPayload {
            execution_id: ExecutionId::new(),
            origin_history_id: history_id,
            state: ExecutionState::Succeeded,
            profile_id: None,
            edition_id: None,
            tool_id: ToolId::new(),
            public_name: "run".into(),
            node_id: Some(NodeId::new()),
            upstream_id: None,
            exit_code: Some(0),
            error_code: None,
            duration_ms: Some(i64::MAX as u64),
        }),
    };
    let mut wire_event = serde_json::to_value(&event_ok)?;
    assert!(serde_json::from_value::<EventEnvelope>(wire_event.clone()).is_ok());
    wire_event["revision"] = json!(overflow);
    assert!(serde_json::from_value::<EventEnvelope>(wire_event.clone()).is_err());
    wire_event["revision"] = json!(1);
    wire_event["payload"]["duration_ms"] = json!(overflow);
    assert!(serde_json::from_value::<EventEnvelope>(wire_event).is_err());

    let ack_bad = json!({
        "hub_id": hub_id,
        "history_id": history_id,
        "node_id": NodeId::new(),
        "session_epoch": overflow,
    });
    assert!(serde_json::from_value::<HelloAckPayload>(ack_bad).is_err());

    let frame_ok = serde_json::to_vec(&json!({
        "v": 2,
        "epoch": i64::MAX as u64,
        "kind": "sync_complete",
        "payload": {},
    }))?;
    assert_eq!(
        decode_bridge_frame(&frame_ok, BridgeReceiver::Hub)?.epoch,
        i64::MAX as u64
    );
    let frame_bad = serde_json::to_vec(&json!({
        "v": 2,
        "epoch": overflow,
        "kind": "sync_complete",
        "payload": {},
    }))?;
    assert_eq!(
        decode_bridge_frame(&frame_bad, BridgeReceiver::Hub),
        Err(BridgeCodecError::InvalidFrame)
    );
    assert!(
        encode_bridge_frame(&BridgeEnvelope {
            epoch: i64::MAX as u64,
            message: BridgeMessage::SyncComplete(SyncCompletePayload {}),
        })
        .is_ok()
    );
    assert_eq!(
        encode_bridge_frame(&BridgeEnvelope {
            epoch: overflow,
            message: BridgeMessage::SyncComplete(SyncCompletePayload {}),
        }),
        Err(BridgeCodecError::InvalidFrame)
    );
    let receipt = ExecuteResPayload {
        execution_id: ExecutionId::new(),
        request_key: RequestKey {
            origin_history_id: history_id,
            caller_principal_id: PrincipalId::new_user(),
            request_id: RequestId::new(),
        },
        state: TerminalExecutionState::Succeeded,
        effect_may_have_occurred: true,
        exit_code: Some(0),
        http_status: None,
        error_code: None,
        error_message: None,
        truncated: false,
        stdout_truncated: false,
        stderr_truncated: false,
        body_truncation_reason: None,
        loss_reason: None,
        finished_at_ms: 1,
        stdout_b64: None,
        stderr_b64: None,
    };
    assert!(encode_execute_res_frame(i64::MAX as u64, &receipt, None, None).is_ok());
    assert_eq!(
        encode_execute_res_frame(overflow, &receipt, None, None),
        Err(BridgeCodecError::InvalidFrame)
    );
    for bad_hub in [
        "https://hub.example/\u{202e}evil",
        "https://hub.example/\u{200f}path",
        "https://hub.example/\u{2028}line",
    ] {
        assert!(parse_hub_base_url(bad_hub, false).is_err(), "{bad_hub:?}");
    }
    Ok(())
}

#[cfg(feature = "openapi")]
#[test]
fn positive_version_fields_match_openapi() -> Result {
    fn check<T: utoipa::PartialSchema>(field: &str, optional: bool) -> Result {
        let schema = serde_json::to_value(T::schema())?;
        let required = schema["required"].as_array().ok_or("required fields")?;
        assert_eq!(!required.contains(&json!(field)), optional);
        let property = &schema["properties"][field];
        assert_eq!(property["minimum"], 1, "{property}");
        let validate = jsonschema::validator_for(property)?;
        assert!(validate.is_valid(&json!(1)));
        assert!(!validate.is_valid(&json!(0)));
        assert!(!validate.is_valid(&json!(-1)));
        assert_eq!(validate.is_valid(&Value::Null), optional, "{property}");
        Ok(())
    }
    check::<StaticAccountDependency>("secret_version", false)?;
    check::<PublicationBinding>("tool_version", false)?;
    check::<ExecutionFact>("tool_version", false)?;
    check::<ExecutionFact>("credential_version", true)?;
    Ok(())
}

#[test]
fn invocation_origin_is_independent_of_wait_and_rejects_missing_coordinates() -> Result {
    let fact = fact();
    let mut wire = json!({
        "hub_id": HubId::new(),
        "history_id": fact.request_key.origin_history_id,
        "caller_principal_id": fact.request_key.caller_principal_id,
        "request_id": fact.request_key.request_id,
        "profile_id": ProfileId::new(),
        "edition_id": EditionId::new(),
        "public_name": fact.public_name,
        "target": fact.target,
    });
    let mut request: InvokeRequest = serde_json::from_value(wire.clone())?;
    #[cfg(feature = "openapi")]
    {
        let validator = support::schema_validator::<InvokeRequest>()?;
        assert!(validator.is_valid(&wire));
        assert!(validator.is_valid(&json!(request)));
        assert!(support::schema_validator::<ExecutionFact>()?.is_valid(&json!(fact)));
    }
    assert_eq!(request.request_key(), fact.request_key);
    request.wait_ms = Some(10_000);
    assert_eq!(request.request_key(), fact.request_key);
    request.history_id = HistoryId::new();
    assert_ne!(request.request_key(), fact.request_key);
    for field in [
        "hub_id",
        "history_id",
        "caller_principal_id",
        "request_id",
        "edition_id",
        "profile_id",
        "target",
    ] {
        let mut missing = wire.clone();
        missing.as_object_mut().ok_or("request")?.remove(field);
        assert!(serde_json::from_value::<InvokeRequest>(missing).is_err());
    }
    wire["target"]["upstream_id"] = json!(UpstreamId::new());
    assert!(serde_json::from_value::<InvokeRequest>(wire).is_err());
    Ok(())
}

#[test]
fn hub_modes_agree_on_disk_and_on_the_wire() -> Result {
    for mode in [HubMode::Live, HubMode::Recovery, HubMode::Snapshot] {
        assert_eq!(json!(mode), mode.as_str());
        assert_eq!(mode.as_str().parse::<HubMode>()?, mode);
    }
    for text in ["", "Live", "live ", "unknown"] {
        assert!(text.parse::<HubMode>().is_err());
    }
    Ok(())
}

#[test]
fn review_normalizes_defaults_and_sets_without_sorting_bindings() -> Result {
    let upstream_id = UpstreamId::new();
    let account_id = AccountId::new();
    let first = binding();
    let mut second = first.clone();
    second.public_name = "Tool".into();
    second.inline_wait_ms = Some(15_000);
    let mut request = ProfilePlanRequest {
        discovery_mode: DiscoveryMode::Curated,
        ordered_bindings: vec![first, second],
        dependencies: PublicationDependencies {
            static_accounts: vec![StaticAccountDependency {
                account_id,
                secret_version: NonZeroU64::MIN,
            }],
            selected_upstreams: ["fe", "ab"]
                .map(|v| UpstreamContractDependency {
                    upstream_id,
                    contract_digest: v.repeat(32),
                })
                .into(),
        },
    };
    request.normalize()?;
    assert_eq!(request.ordered_bindings[0].public_name, "tool");
    assert_eq!(request.ordered_bindings[0].inline_wait_ms, Some(15_000));
    assert_eq!(
        request.dependencies.selected_upstreams[0].contract_digest,
        "ab".repeat(32)
    );
    let mut retry = request.clone();
    retry.ordered_bindings[1].inline_wait_ms = None;
    retry.dependencies.selected_upstreams.reverse();
    retry.normalize()?;
    assert_eq!(retry, request);
    retry.ordered_bindings.reverse();
    retry.normalize()?;
    assert_ne!(retry, request);
    for version in [1, 2] {
        let mut bad = request.clone();
        bad.dependencies
            .static_accounts
            .push(StaticAccountDependency {
                account_id,
                secret_version: NonZeroU64::new(version).ok_or("invalid version")?,
            });
        assert!(bad.normalize().is_err());
    }
    let mut bad = request.clone();
    bad.dependencies
        .selected_upstreams
        .push(request.dependencies.selected_upstreams[1].clone());
    assert!(bad.normalize().is_err());

    for field in ["static_accounts", "selected_upstreams"] {
        let mut wire = json!(request);
        wire["dependencies"]
            .as_object_mut()
            .ok_or("dependencies")?
            .remove(field);
        assert!(serde_json::from_value::<ProfilePlanRequest>(wire).is_err());
    }
    for (field, value) in [
        ("description_override", Value::Null),
        ("inline_wait_ms", Value::Null),
        ("tool_version", json!(1_u64 << 63)),
        ("tool_version", json!(1.0)),
        ("tool", json!("latest")),
    ] {
        let mut wire = json!(request);
        wire["ordered_bindings"][0][field] = value;
        assert!(serde_json::from_value::<ProfilePlanRequest>(wire).is_err());
    }
    for name in RESERVED_CONTROL_TOOL_NAMES
        .into_iter()
        .chain(["", ".", "..", "a/b", "α"])
    {
        let mut bad = request.clone();
        bad.ordered_bindings[0].public_name = name.into();
        assert!(bad.normalize().is_err());
    }
    request.ordered_bindings[0].description_override = Some(" \t".into());
    assert!(request.normalize().is_err());
    Ok(())
}

#[test]
fn expected_account_kind_covers_all_tool_kinds_and_upstream_account_modes() -> Result {
    assert_eq!(
        ToolKind::Command.expected_account_kind(),
        AccountKind::SecretKv
    );
    assert_eq!(
        ToolKind::Script.expected_account_kind(),
        AccountKind::SecretKv
    );
    assert_eq!(
        ToolKind::Http.expected_account_kind(),
        AccountKind::HttpAuth
    );
    assert_eq!(ToolKind::Ssh.expected_account_kind(), AccountKind::SshKey);
    assert_eq!(
        ToolKind::UpstreamRef.expected_account_kind(),
        AccountKind::HttpAuth
    );

    let target = TargetSelector::Fixed {
        node_ids: vec![NodeId::new()],
    };
    let command = ToolSpec::Command {
        program: "/bin/echo".into(),
        io: IoMode::Text,
        args: vec![],
        cwd: "/tmp".into(),
        env: Default::default(),
        account_id: None,
        target_selector: target.clone(),
        runtime_ms: 1000,
        max_output_bytes: 1024,
    };
    let script = ToolSpec::Script {
        interpreter: "/bin/sh".into(),
        code: "echo ok".into(),
        io: IoMode::Text,
        args: vec![],
        cwd: "/tmp".into(),
        env: Default::default(),
        account_id: None,
        target_selector: target.clone(),
        runtime_ms: 1000,
        max_output_bytes: 1024,
    };
    let http = ToolSpec::Http {
        method: HttpMethod::Get,
        base_url: "https://example.test".into(),
        path_segments: vec![],
        query: Default::default(),
        headers: Default::default(),
        body: None,
        account_id: None,
        target_selector: target.clone(),
        runtime_ms: 1000,
        max_output_bytes: 1024,
    };
    let ssh = ToolSpec::Ssh {
        host: "example.test".into(),
        port: 22,
        user: "ops".into(),
        command: "/bin/true".into(),
        args: vec![],
        known_hosts_file: "/etc/ssh/known_hosts".into(),
        account_id: None,
        identity_file: None,
        target_selector: target,
        runtime_ms: 1000,
        max_output_bytes: 1024,
    };
    let upstream = |account_mode, shared_account_id| ToolSpec::UpstreamRef {
        upstream_id: UpstreamId::new(),
        upstream_tool_name: "ping".into(),
        account_mode,
        shared_account_id,
        runtime_ms: 1000,
    };

    assert_eq!(command.expected_account_kind(), Some(AccountKind::SecretKv));
    assert_eq!(script.expected_account_kind(), Some(AccountKind::SecretKv));
    assert_eq!(http.expected_account_kind(), Some(AccountKind::HttpAuth));
    assert_eq!(ssh.expected_account_kind(), Some(AccountKind::SshKey));
    assert_eq!(
        upstream(UpstreamAccountMode::None, None).expected_account_kind(),
        None
    );
    assert_eq!(
        upstream(UpstreamAccountMode::CallerBound, None).expected_account_kind(),
        None
    );
    assert_eq!(
        upstream(UpstreamAccountMode::SharedAccount, Some(AccountId::new()))
            .expected_account_kind(),
        Some(AccountKind::HttpAuth)
    );
    Ok(())
}
