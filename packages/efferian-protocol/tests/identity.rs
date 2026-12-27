#![allow(clippy::expect_used)]

use std::{fmt::Debug, num::NonZeroU64, str::FromStr};

use efferian_protocol::*;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::json;

const V7: &str = "01936a00000070008000000000000001";
const V4: &str = "01936a00000040008000000000000001";

fn id_case<T>(value: T, prefix: &str)
where
    T: Debug + PartialEq + ToString + FromStr<Err = IdError> + Serialize + DeserializeOwned,
{
    let generated = value.to_string();
    assert!(generated.starts_with(prefix));
    assert_eq!(generated.len(), prefix.len() + V7.len());
    assert_eq!(generated.parse::<T>(), Ok(value));
    let wire = json!(generated);
    let decoded: T =
        serde_json::from_value(wire.clone()).expect("generated identifier round-trips");
    assert_eq!(json!(decoded), wire);

    let parse = |uuid| format!("{prefix}{uuid}").parse::<T>();
    assert!(parse(V7).is_ok());
    assert_eq!(parse(V4), Err(IdError::NotUuidV7));
    assert_eq!(
        parse("01936a0000007000c000000000000001"),
        Err(IdError::NotUuidV7)
    );
    assert_eq!(
        parse("01936A00000070008000000000000001"),
        Err(IdError::InvalidHex)
    );
    assert_eq!(
        parse("01936a00-0000-7000-8000-000000000001"),
        Err(IdError::InvalidLength)
    );
    assert_eq!(
        format!("unknown_{V7}").parse::<T>(),
        Err(IdError::InvalidPrefix)
    );
}

#[test]
fn branded_ids_validate_all_prefixes_and_uuid_bits() {
    id_case(HubId::new(), "hub_");
    id_case(HistoryId::new(), "hist_");
    id_case(EditionId::new(), "ed_");
    assert!(EditionId::parse(&HistoryId::new().to_string()).is_err());
    assert!(HistoryId::parse(&EditionId::new().to_string()).is_err());
    id_case(PrincipalId::new_user(), "usr_");
    id_case(PrincipalId::new_agent(), "agt_");
    id_case(PrincipalId::new_service(), "sp_");
    id_case(TokenId::new_user_or_agent(), "tok_");
    id_case(TokenId::new_service(), "spk_");
    id_case(EnrollmentId::new(), "enr_");
    id_case(NodeId::new(), "node_");
    id_case(UpstreamId::new(), "up_");
    id_case(AccountId::new(), "acc_");
    id_case(ToolId::new(), "tool_");
    id_case(ProfileId::new(), "prof_");
    id_case(GrantId::new(), "grnt_");
    id_case(ExecutionId::new(), "exec_");
    id_case(EventId::new(), "evt_");
    id_case(TraceId::new(), "req_");

    for kind in [
        PrincipalKind::Admin,
        PrincipalKind::Member,
        PrincipalKind::Agent,
        PrincipalKind::Service,
    ] {
        let principal = PrincipalId::new_for_kind(kind);
        let token = TokenId::new_for_kind(kind);
        assert!(principal.matches_kind(kind));
        assert!(token.matches_kind(kind));
        assert_eq!(
            PrincipalId::new_user().matches_kind(kind),
            matches!(kind, PrincipalKind::Admin | PrincipalKind::Member)
        );
        assert_eq!(
            TokenId::new_service().matches_kind(kind),
            kind == PrincipalKind::Service
        );
    }

    let node = NodeId::new();
    assert_eq!(ActorId::parse(&node.to_string()), Ok(ActorId::Node(node)));
    assert_eq!(
        ActorId::parse(&format!("tool_{V7}")),
        Err(IdError::InvalidPrefix)
    );
    let execution = AggregateId::parse(&format!("exec_{V7}")).expect("execution aggregate");
    assert_eq!(execution.aggregate_type(), AggregateType::Execution);
    assert!(NodeId::parse(&format!("tool_{V7}")).is_err());
}

#[test]
fn request_id_normalizes_and_uses_inclusive_freshness_window() {
    let canonical = "01936a00-0000-7000-8000-000000000001";
    let id = RequestId::parse(canonical).expect("valid UUIDv7");
    for form in [
        V7.to_owned(),
        V7.to_uppercase(),
        canonical.to_owned(),
        canonical.to_uppercase(),
    ] {
        assert_eq!(RequestId::parse(&form), Ok(id));
        assert_eq!(
            serde_json::from_value::<RequestId>(json!(form)).expect("valid wire ID"),
            id
        );
    }
    assert_eq!(id.canonical_str(), canonical);
    assert_eq!(json!(id), json!(canonical));
    for bad in [
        format!("{{{canonical}}}"),
        format!("urn:uuid:{canonical}"),
        format!("req_{V7}"),
        format!(" {V7}"),
        V4.to_owned(),
    ] {
        assert!(RequestId::parse(&bad).is_err(), "accepted {bad}");
    }

    let ts = id.timestamp_ms();
    assert_eq!(ts, 0x0193_6a00_0000);
    let age = DEFAULT_REQUEST_ID_MAX_AGE_MS;
    let skew = DEFAULT_REQUEST_ID_MAX_FUTURE_SKEW_MS;
    assert_eq!(id.validate_freshness(ts + age, age, skew), Ok(()));
    assert_eq!(id.validate_freshness(ts - skew, age, skew), Ok(()));
    assert!(matches!(
        id.validate_freshness(ts + age + 1, age, skew),
        Err(RequestIdFreshnessError::Expired { .. })
    ));
    assert!(matches!(
        id.validate_freshness(ts - skew - 1, age, skew),
        Err(RequestIdFreshnessError::TooFarInFuture { .. })
    ));
}

#[test]
fn problem_has_known_emission_fields_and_accepts_future_extensions() -> serde_json::Result<()> {
    let trace_id = TraceId::parse(&format!("req_{V7}")).expect("valid trace ID");
    let problem = ProblemDetails::new(410, error_codes::RESYNC_REQUIRED, "Resync", true, trace_id)
        .with_extension("oldest_available_seq", 3)
        .with_extension("latest_seq", 8);
    let expected = json!({
        "type": "urn:efferian:problem:resync_required",
        "title": "Resync",
        "status": 410,
        "code": "resync_required",
        "retryable": true,
        "trace_id": format!("req_{V7}"),
        "extensions": {"oldest_available_seq": 3, "latest_seq": 8}
    });
    let positional = json!([
        problem.problem_type,
        problem.title,
        problem.status,
        problem.code,
        null,
        null,
        problem.retryable,
        trace_id,
        problem.extensions,
    ]);
    assert!(serde_json::from_value::<ProblemDetails>(positional).is_err());
    assert_eq!(serde_json::to_value(&problem)?, expected);
    let mut newer = expected.clone();
    newer["extra"] = json!(1);
    let decoded: ProblemDetails = serde_json::from_value(newer.clone())?;
    assert_eq!(decoded, problem);
    assert_eq!(serde_json::to_value(decoded)?, expected);

    newer["status"] = json!("410");
    assert!(serde_json::from_value::<ProblemDetails>(newer.clone()).is_err());
    newer["status"] = json!(410);
    newer.as_object_mut().expect("object").remove("trace_id");
    assert!(serde_json::from_value::<ProblemDetails>(newer).is_err());
    let duplicate =
        expected
            .to_string()
            .replacen("\"status\":410", "\"status\":410,\"status\":410", 1);
    assert!(serde_json::from_str::<ProblemDetails>(&duplicate).is_err());
    Ok(())
}

#[test]
fn canonical_digests_retain_client_intent() -> Result<(), Box<dyn std::error::Error>> {
    let schema = json!({
        "type": "object",
        "properties": {"z": {"type": "integer"}, "a": {"type": "string"}}
    });
    let properties = schema["properties"].as_object().expect("properties");
    assert_eq!(
        properties.keys().map(String::as_str).collect::<Vec<_>>(),
        ["z", "a"]
    );
    assert_eq!(
        canonical_json_bytes(&schema)?,
        br#"{"properties":{"a":{"type":"string"},"z":{"type":"integer"}},"type":"object"}"#
    );
    assert_eq!(
        compute_input_schema_sha256(&schema)?,
        "8ddb924cb6a3a84b7ec4ae24e099c457d0431637580a4055c6afdb165ff0a477"
    );
    let array = json!([{"z": 1, "a": 2}, "next"]);
    assert_eq!(canonical_json_bytes(&array)?, br#"[{"a":2,"z":1},"next"]"#);
    assert_ne!(
        canonical_json_sha256(&array)?,
        canonical_json_sha256(&json!(["next", {"a":2,"z":1}]))?
    );

    Ok(())
}

#[test]
fn action_digests_pin_exact_coordinates_and_canonical_arguments()
-> Result<(), Box<dyn std::error::Error>> {
    let args = json!({"z": [{"b":2,"a":1},true,null,"text"],"a":{"y":"hello","x":42}});
    let reordered = json!({"a":{"x":42,"y":"hello"},"z":[{"a":1,"b":2},true,null,"text"]});
    let tool_id = ToolId::parse(&format!("tool_{V7}"))?;
    let node_id = NodeId::parse(&format!("node_{V7}"))?;
    let upstream_id = UpstreamId::parse(&format!("up_{V7}"))?;
    let input = RequestDigestInput {
        invoke_kind: InvokeKind::Profile,
        profile_id: Some(ProfileId::parse(&format!("prof_{V7}"))?),
        edition_id: Some(EditionId::parse(&format!("ed_{V7}"))?),
        public_name: "run",
        tool_id,
        tool_version: NonZeroU64::MIN,
        target: Target::Node { node_id },
        binding_ref: None,
        arguments: args.as_object().expect("arguments"),
    };
    let expected = json!({
        "arguments": reordered,
        "binding_ref": null,
        "edition_id": format!("ed_{V7}"),
        "invoke_kind": "profile",
        "profile_id": format!("prof_{V7}"),
        "public_name": "run",
        "target": {"kind":"node","node_id":format!("node_{V7}")},
        "tool_id": format!("tool_{V7}"),
        "tool_version": 1
    });
    let baseline = canonical_json_sha256(&expected)?;
    assert_eq!(json!(input), expected);
    assert_eq!(compute_request_digest(&input)?, baseline);
    assert_eq!(
        compute_request_digest(&RequestDigestInput {
            arguments: reordered.as_object().expect("reordered arguments"),
            ..input.clone()
        })?,
        baseline
    );
    let prepared = PreparedArgumentsDigest::new(input.arguments)?;
    assert_eq!(
        prepared.canonical_bytes(),
        canonical_json_bytes(&args)?.len()
    );
    let tool_test = RequestDigestInput {
        invoke_kind: InvokeKind::ToolTest,
        profile_id: None,
        edition_id: None,
        target: Target::Upstream { upstream_id },
        binding_ref: Some("binding"),
        ..input.clone()
    };
    for request in [&input, &tool_test] {
        let metadata = RequestDigestMetadata {
            binding_ref: request.binding_ref,
            edition_id: request.edition_id,
            invoke_kind: request.invoke_kind,
            profile_id: request.profile_id,
            public_name: request.public_name,
            target: request.target,
            tool_id: request.tool_id,
            tool_version: request.tool_version,
        };
        let expected = canonical_json_sha256(&json!(request))?;
        assert_eq!(compute_request_digest(request)?, expected);
        assert_eq!(prepared.finish(&metadata)?, expected);
    }

    let empty = serde_json::Map::new();
    for changed in [
        RequestDigestInput {
            public_name: "different",
            ..input.clone()
        },
        RequestDigestInput {
            target: Target::Node {
                node_id: NodeId::new(),
            },
            ..input.clone()
        },
        RequestDigestInput {
            target: Target::Upstream { upstream_id },
            ..input.clone()
        },
        RequestDigestInput {
            tool_id: ToolId::new(),
            ..input.clone()
        },
        RequestDigestInput {
            tool_version: NonZeroU64::new(2).expect("positive"),
            ..input.clone()
        },
        RequestDigestInput {
            profile_id: Some(ProfileId::new()),
            ..input.clone()
        },
        RequestDigestInput {
            edition_id: Some(EditionId::new()),
            ..input.clone()
        },
        RequestDigestInput {
            binding_ref: Some("binding"),
            ..input.clone()
        },
        RequestDigestInput {
            arguments: &empty,
            ..input.clone()
        },
    ] {
        assert_ne!(compute_request_digest(&changed)?, baseline);
    }

    for invalid in [
        RequestDigestInput {
            invoke_kind: InvokeKind::ToolTest,
            ..input.clone()
        },
        RequestDigestInput {
            profile_id: None,
            ..input.clone()
        },
        RequestDigestInput {
            edition_id: None,
            ..input.clone()
        },
        RequestDigestInput {
            invoke_kind: InvokeKind::Profile,
            ..tool_test
        },
    ] {
        assert!(matches!(
            compute_request_digest(&invalid),
            Err(DigestError::InvalidInvocation)
        ));
    }
    Ok(())
}

#[cfg(feature = "openapi")]
#[test]
fn openapi_identifier_schemas_agree_with_parsers() -> Result<(), Box<dyn std::error::Error>> {
    fn check<T: utoipa::PartialSchema + FromStr>(
        prefixes: &[&str],
    ) -> Result<(), Box<dyn std::error::Error>> {
        let validator = jsonschema::validator_for(&serde_json::to_value(T::schema())?)?;
        for prefix in prefixes {
            for suffix in [
                V7,
                V4,
                "00000000000000000000000000000000",
                "01936a00000070000000000000000001",
                "01936A00000070008000000000000001",
                "01936a00-0000-7000-8000-000000000001",
            ] {
                let input = format!("{prefix}_{suffix}");
                assert_eq!(
                    validator.is_valid(&json!(input)),
                    input.parse::<T>().is_ok(),
                    "{input}"
                );
            }
        }
        for input in [format!("bad_{V7}"), format!("{}_{V7}\n", prefixes[0])] {
            assert!(!validator.is_valid(&json!(input)));
        }
        Ok(())
    }

    check::<HubId>(&["hub"])?;
    check::<HistoryId>(&["hist"])?;
    check::<EditionId>(&["ed"])?;
    check::<PrincipalId>(&["usr", "agt", "sp"])?;
    check::<TokenId>(&["tok", "spk"])?;
    check::<EnrollmentId>(&["enr"])?;
    check::<NodeId>(&["node"])?;
    check::<UpstreamId>(&["up"])?;
    check::<AccountId>(&["acc"])?;
    check::<ToolId>(&["tool"])?;
    check::<ProfileId>(&["prof"])?;
    check::<GrantId>(&["grnt"])?;
    check::<ExecutionId>(&["exec"])?;
    check::<EventId>(&["evt"])?;
    check::<TraceId>(&["req"])?;
    check::<ActorId>(&["usr", "agt", "sp", "node", "hub"])?;
    check::<AggregateId>(&["exec", "node", "prof", "usr", "agt", "sp", "tok", "spk"])?;

    use utoipa::PartialSchema as _;
    let input = jsonschema::validator_for(&serde_json::to_value(RequestId::schema())?)?;
    let output = jsonschema::validator_for(&serde_json::to_value(RequestId::canonical_schema())?)?;
    let canonical = "01936a00-0000-7000-8000-000000000001";
    for value in [
        V7.to_owned(),
        V7.to_uppercase(),
        canonical.to_owned(),
        canonical.to_uppercase(),
        V4.to_owned(),
        format!(" {V7}"),
        format!("{{{canonical}}}"),
    ] {
        let parsed = RequestId::parse(&value);
        assert_eq!(input.is_valid(&json!(value)), parsed.is_ok(), "{value}");
        assert_eq!(
            output.is_valid(&json!(value)),
            value == canonical,
            "{value}"
        );
        if let Ok(id) = parsed {
            assert!(output.is_valid(&json!(id)));
        }
    }

    let problem = serde_json::to_value(ProblemDetails::schema())?;
    let mut required = problem["required"]
        .as_array()
        .expect("required fields")
        .clone();
    required.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
    assert_eq!(
        required,
        ["code", "retryable", "status", "title", "trace_id", "type"].map(serde_json::Value::from)
    );
    Ok(())
}
