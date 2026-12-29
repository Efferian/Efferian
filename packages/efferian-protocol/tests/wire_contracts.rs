#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use efferian_protocol::*;
use serde_json::{Value, json};

#[cfg(feature = "openapi")]
mod support;

type Result = std::result::Result<(), Box<dyn std::error::Error>>;

fn request_key() -> RequestKey {
    RequestKey {
        origin_history_id: HistoryId::new(),
        caller_principal_id: PrincipalId::new_user(),
        request_id: RequestId::new(),
    }
}

fn request() -> ExecuteReqPayload {
    ExecuteReqPayload {
        execution_id: ExecutionId::new(),
        request_key: request_key(),
        action: ResolvedAction::Http {
            method: HttpMethod::Post,
            url: "https://example.org/api".into(),
            headers: BTreeMap::from([("content-type".into(), "text/plain".into())]),
            body: Some("body-marker".into()),
        },
        env_secrets: BTreeMap::new(),
        http_auth_headers: vec![("X-Key".into(), SecretString::new("secret-marker"))],
        ssh_key_pem: None,
        runtime_ms: 1000,
        max_output_bytes: 12,
    }
}

fn roster() -> RosterSyncPayload {
    RosterSyncPayload {
        platform_os: PlatformOs::Linux,
        platform_arch: "x86_64".into(),
        allowed_cwd_roots: vec!["/tmp/workspace".into()],
        max_concurrent_executions: 2,
        active_execution_ids: vec![ExecutionId::new()],
        pending_receipt_count: 1,
    }
}

fn receipt() -> ExecuteResPayload {
    ExecuteResPayload {
        execution_id: ExecutionId::new(),
        request_key: request_key(),
        state: TerminalExecutionState::Succeeded,
        effect_may_have_occurred: true,
        exit_code: Some(0),
        http_status: None,
        error_code: None,
        error_message: None,
        stdout_b64: Some(STANDARD.encode("output-marker")),
        stderr_b64: None,
        truncated: false,
        stdout_truncated: false,
        stderr_truncated: false,
        body_truncation_reason: None,
        loss_reason: None,
        finished_at_ms: 100,
    }
}

#[test]
fn bridge_round_trips_all_frames_through_the_typed_codec() -> Result {
    let fixtures = [
        (
            "hello_ack",
            BridgeReceiver::Node,
            BridgeMessage::HelloAck(HelloAckPayload {
                hub_id: HubId::new(),
                history_id: HistoryId::new(),
                node_id: NodeId::new(),
                session_epoch: 7,
            }),
        ),
        (
            "execute_req",
            BridgeReceiver::Node,
            BridgeMessage::ExecuteReq(request()),
        ),
        (
            "cancel_req",
            BridgeReceiver::Node,
            BridgeMessage::CancelReq(CancelReqPayload {
                execution_id: ExecutionId::new(),
            }),
        ),
        (
            "receipt_ack",
            BridgeReceiver::Node,
            BridgeMessage::ReceiptAck(ReceiptAckPayload {
                execution_ids: vec![ExecutionId::new()],
            }),
        ),
        (
            "roster_sync",
            BridgeReceiver::Hub,
            BridgeMessage::RosterSync(roster()),
        ),
        (
            "execute_ack",
            BridgeReceiver::Hub,
            BridgeMessage::ExecuteAck(ExecuteAckPayload {
                execution_id: ExecutionId::new(),
                started_at_ms: 6,
            }),
        ),
        (
            "execute_res",
            BridgeReceiver::Hub,
            BridgeMessage::ExecuteRes(receipt()),
        ),
        (
            "sync_complete",
            BridgeReceiver::Hub,
            BridgeMessage::SyncComplete(SyncCompletePayload {}),
        ),
    ];

    for (kind, receiver, message) in fixtures {
        let envelope = BridgeEnvelope { epoch: 7, message };
        let encoded = encode_bridge_frame(&envelope)?;
        let json: Value = serde_json::from_slice(&encoded)?;
        assert_eq!(
            json,
            json!({
                "v":2, "epoch":7, "kind":kind, "payload":match &envelope.message {
                    BridgeMessage::HelloAck(payload) => json!(payload),
                    BridgeMessage::ExecuteReq(payload) => json!(payload),
                    BridgeMessage::CancelReq(payload) => json!(payload),
                    BridgeMessage::ReceiptAck(payload) => json!(payload),
                    BridgeMessage::RosterSync(payload) => json!(payload),
                    BridgeMessage::ExecuteAck(payload) => json!(payload),
                    BridgeMessage::ExecuteRes(payload) => json!(payload),
                    BridgeMessage::SyncComplete(_) => json!({}),
                }
            })
        );
        assert_eq!(decode_bridge_frame(&encoded, receiver)?, envelope);
        let opposite = match receiver {
            BridgeReceiver::Hub => BridgeReceiver::Node,
            BridgeReceiver::Node => BridgeReceiver::Hub,
        };
        assert_eq!(
            decode_bridge_frame(&encoded, opposite),
            Err(BridgeCodecError::WrongDirection(envelope.kind(), opposite))
        );
    }
    Ok(())
}

#[test]
fn bridge_rejects_wrong_direction_before_decoding_payload_and_hides_input() -> Result {
    let malformed =
        br#"{"payload":{"token":"secret-marker"},"kind":"execute_req","epoch":7,"v":2}"#;
    assert_eq!(
        decode_bridge_frame(malformed, BridgeReceiver::Hub),
        Err(BridgeCodecError::WrongDirection(
            BridgeKind::ExecuteReq,
            BridgeReceiver::Hub
        ))
    );
    let err = decode_bridge_frame(malformed, BridgeReceiver::Node).expect_err("invalid payload");
    assert_eq!(err, BridgeCodecError::InvalidFrame);
    assert!(!format!("{err:?} {err}").contains("secret-marker"));

    let req = request();
    for debug in [
        format!("{req:?}"),
        format!("{:?}", req.action),
        format!(
            "{:?}",
            BridgeEnvelope {
                epoch: 7,
                message: BridgeMessage::ExecuteReq(req)
            }
        ),
    ] {
        assert!(!debug.contains("secret-marker") && !debug.contains("body-marker"));
    }
    let res = receipt();
    assert!(
        !format!("{res:?}").contains(res.stdout_b64.as_deref().ok_or("missing fixture output")?)
    );
    Ok(())
}

#[test]
fn bridge_enforces_frame_shape_version_epoch_and_bounds() -> Result {
    let mut good = br#"{"payload":{},"kind":"sync_complete","epoch":7,"v":2}"#.to_vec();
    assert_eq!(
        decode_bridge_frame(&good, BridgeReceiver::Hub)?.kind(),
        BridgeKind::SyncComplete
    );
    for bytes in [
        br#"{"v":2,"epoch":7,"kind":"sync_complete","payload":{"extra":false}}"#.as_slice(),
        br#"{"v":2,"epoch":7,"kind":"sync_complete","payload":[]}"#,
        br#"{"v":2,"epoch":7,"kind":"sync_complete","payload":null}"#,
        br#"{"v":2,"epoch":7,"kind":"sync_complete","payload":{},"extra":0}"#,
        br#"{"v":2,"epoch":7,"kind":"sync_complete","payload":{},"v":2}"#,
        br#"{"v":2,"epoch":7,"kind":"sync_complete","payload":{},"payload":{}}"#,
        br#"{"v":2,"epoch":7,"kind":"future_kind","payload":{}}"#,
        br#"{"v":3,"v":2,"options":{}}"#,
        br#"{"v":3} null"#,
        br#"[3]"#,
        br#"[2,7,"sync_complete",{}]"#,
    ] {
        assert_eq!(
            decode_bridge_frame(bytes, BridgeReceiver::Hub),
            Err(BridgeCodecError::InvalidFrame)
        );
    }
    for bytes in [
        b"{\"v\":3,\"options\":\"\xff\"}".as_slice(),
        b"{\"v\":3,\"payload\":\"\xff\"}",
    ] {
        for receiver in [BridgeReceiver::Hub, BridgeReceiver::Node] {
            assert_eq!(
                decode_bridge_frame(bytes, receiver),
                Err(BridgeCodecError::InvalidFrame)
            );
        }
    }
    assert_eq!(
        decode_bridge_frame(
            br#"{"v":3,"epoch":7,"kind":"sync_complete","payload":{}}"#,
            BridgeReceiver::Hub
        ),
        Err(BridgeCodecError::UnsupportedVersion(3))
    );
    // A new version may change the envelope as well as the message kind.
    for frame in [
        br#"{"v":3,"epoch":7,"kind":"future_kind","payload":{}}"#.as_slice(),
        br#"{"v":3,"epoch":7,"kind":"future_kind","payload":{},"options":{}}"#,
        br#"{"options":{},"v":3}"#,
    ] {
        for receiver in [BridgeReceiver::Hub, BridgeReceiver::Node] {
            assert_eq!(
                decode_bridge_frame(frame, receiver),
                Err(BridgeCodecError::UnsupportedVersion(3))
            );
        }
    }
    let no_match = json!({"v":2,"epoch":7,"kind":"hello_ack","payload":{
        "hub_id":HubId::new(), "history_id":HistoryId::new(), "node_id":NodeId::new(), "session_epoch":8
    }});
    assert_eq!(
        decode_bridge_frame(no_match.to_string().as_bytes(), BridgeReceiver::Node),
        Err(BridgeCodecError::EpochMismatch)
    );

    good.resize(MAX_BRIDGE_FRAME_BYTES, b' ');
    assert!(decode_bridge_frame(&good, BridgeReceiver::Hub).is_ok());
    good.push(b' ');
    assert_eq!(
        decode_bridge_frame(&good, BridgeReceiver::Hub),
        Err(BridgeCodecError::FrameTooLarge)
    );

    let mut req = request();
    let ResolvedAction::Http { body, .. } = &mut req.action else {
        return Err("wrong request fixture".into());
    };
    *body = Some(String::new());
    let mut frame = BridgeEnvelope {
        epoch: 7,
        message: BridgeMessage::ExecuteReq(req),
    };
    let overhead = encode_bridge_frame(&frame)?.len();
    for size in [MAX_BRIDGE_FRAME_BYTES, MAX_BRIDGE_FRAME_BYTES + 1] {
        let BridgeMessage::ExecuteReq(req) = &mut frame.message else {
            return Err("wrong frame fixture".into());
        };
        let ResolvedAction::Http { body, .. } = &mut req.action else {
            return Err("wrong action fixture".into());
        };
        *body = Some("x".repeat(size - overhead));
        let encoded = encode_bridge_frame(&frame);
        if size == MAX_BRIDGE_FRAME_BYTES {
            assert_eq!(encoded?.len(), size);
        } else {
            assert_eq!(encoded, Err(BridgeCodecError::FrameTooLarge));
        }
    }
    Ok(())
}

#[test]
fn bridge_checks_roster_limits_on_encode_and_decode() -> Result {
    fn check(roster: RosterSyncPayload, allowed: bool) -> Result {
        let fixture = json!({ "v":2, "epoch":7, "kind":"roster_sync", "payload":roster });
        let frame = BridgeEnvelope {
            epoch: 7,
            message: BridgeMessage::RosterSync(roster),
        };
        assert_eq!(encode_bridge_frame(&frame).is_ok(), allowed);
        assert_eq!(
            decode_bridge_frame(&serde_json::to_vec(&fixture)?, BridgeReceiver::Hub).is_ok(),
            allowed
        );
        Ok(())
    }

    let mut roster = roster();
    roster.allowed_cwd_roots = vec!["x".repeat(128); MAX_ROSTER_CWD_ROOTS];
    check(roster.clone(), true)?;
    roster.allowed_cwd_roots[0].push('x');
    check(roster.clone(), false)?;
    roster.allowed_cwd_roots[0].pop();
    roster.allowed_cwd_roots.push(String::new());
    check(roster.clone(), false)?;
    roster.allowed_cwd_roots.pop();
    roster.max_concurrent_executions = 0;
    check(roster.clone(), false)?;
    roster.max_concurrent_executions = 1;
    roster.active_execution_ids.push(ExecutionId::new());
    check(roster.clone(), true)?;
    roster.active_execution_ids.push(ExecutionId::new());
    check(roster, false)
}

#[test]
fn receipts_keep_unknown_pre_start_empty_and_discarded_distinct() -> Result {
    let active = ExecutionSummary::default();
    assert_eq!(active.effect_may_have_occurred, None);
    assert_eq!(
        json!(active),
        json!({"truncated":false, "stdout_truncated":false, "stderr_truncated":false})
    );
    assert!(serde_json::from_str::<ExecutionSummary>("{}").is_err());

    let mut receipt = receipt();
    receipt.stdout_b64 = None;
    assert!(receipt.decode_and_validate_output(0)?.stdout.is_empty());
    assert_eq!(receipt.summary(None)?.loss_reason, None);
    receipt.state = TerminalExecutionState::Unknown;
    receipt.effect_may_have_occurred = false;
    assert_eq!(
        receipt.decode_and_validate_output(0).unwrap_err(),
        ValidationError::InvalidReceipt
    );
    receipt.effect_may_have_occurred = true;
    assert_eq!(receipt.summary(None)?.effect_may_have_occurred, Some(true));
    receipt.state = TerminalExecutionState::Failed;
    receipt.effect_may_have_occurred = false;
    receipt.exit_code = None;
    for code in [
        error_codes::NODE_BUSY,
        error_codes::NODE_STORAGE_PRESSURE,
        error_codes::NODE_STORAGE_ERROR,
    ] {
        receipt.error_code = Some(code.into());
        assert_eq!(receipt.summary(None)?.effect_may_have_occurred, Some(false));
        receipt.effect_may_have_occurred = true;
        assert_eq!(receipt.summary(None), Err(ValidationError::InvalidReceipt));
        receipt.effect_may_have_occurred = false;
        receipt.state = TerminalExecutionState::Succeeded;
        assert_eq!(receipt.summary(None), Err(ValidationError::InvalidReceipt));
        receipt.state = TerminalExecutionState::Failed;
    }
    receipt.effect_may_have_occurred = true;
    receipt.error_code = Some("process_failed".into());
    receipt.exit_code = Some(97);
    receipt.loss_reason = Some(OutputLossReason::RamCap);
    assert_eq!(
        receipt.decode_and_validate_output(0).unwrap_err(),
        ValidationError::InvalidReceipt
    );
    receipt.truncated = true;
    let valid = BridgeEnvelope {
        epoch: 7,
        message: BridgeMessage::ExecuteRes(receipt.clone()),
    };
    assert_eq!(
        decode_bridge_frame(&encode_bridge_frame(&valid)?, BridgeReceiver::Hub)?,
        valid
    );
    let summary = receipt.summary(Some(10))?;
    assert_eq!(summary.loss_reason, Some(ResultLossReason::RamCap));
    assert_eq!(summary.exit_code, Some(97));
    assert_eq!(summary.error_code.as_deref(), Some("process_failed"));
    let mut malformed = json!({"v":2,"epoch":7,"kind":"execute_res","payload":receipt});
    for (key, value) in [
        ("stdout_b64", json!("")),
        ("truncated", json!(false)),
        ("state", json!("running")),
    ] {
        let mut invalid = malformed.clone();
        invalid["payload"][key] = value;
        assert!(decode_bridge_frame(invalid.to_string().as_bytes(), BridgeReceiver::Hub).is_err());
    }
    malformed["payload"]
        .as_object_mut()
        .ok_or("receipt object")?
        .remove("effect_may_have_occurred");
    assert!(decode_bridge_frame(malformed.to_string().as_bytes(), BridgeReceiver::Hub).is_err());
    Ok(())
}

#[test]
fn receipt_checks_canonical_base64_and_combined_limits_before_lossy_decoding() -> Result {
    let mut receipt = receipt();
    receipt.stdout_b64 = Some("8A==".into());
    receipt.stderr_b64 = Some("n4iA".into());
    let out = receipt.decode_and_validate_output(4)?;
    assert_eq!(&out.stdout[..], &[0xf0]);
    assert_eq!(&out.stderr[..], &[0x9f, 0x88, 0x80]);
    assert_eq!(
        receipt.decode_and_validate_output(3).unwrap_err(),
        ValidationError::OutputLimit
    );
    for invalid in ["💣", "xxx", "xxx&", "8B==", "====", "____"] {
        let bytes = serde_json::to_vec(&json!({
            "v":2, "epoch":7, "kind":"execute_res", "payload":{
                "execution_id":receipt.execution_id, "request_key":receipt.request_key, "state":"succeeded", "finished_at_ms":7,
                "effect_may_have_occurred":true, "truncated":false, "stdout_b64":invalid,
                "stdout_truncated":false, "stderr_truncated":false
            }
        }))?;
        assert_eq!(
            decode_bridge_frame(&bytes, BridgeReceiver::Hub),
            Err(BridgeCodecError::Validation(
                ValidationError::InvalidOutputEncoding
            )),
            "{invalid}"
        );
    }
    receipt.error_message = Some("é".repeat(256));
    assert!(receipt.decode_and_validate_output(4).is_ok());
    receipt
        .error_message
        .as_mut()
        .ok_or("error detail")?
        .push('x');
    assert!(receipt.decode_and_validate_output(4).is_err());
    receipt.error_message = None;

    let max_code = "a".repeat(MAX_EXECUTION_ERROR_CODE_BYTES);
    assert!(validate_error_code(Some(&max_code)).is_ok());
    assert!(validate_error_code(None).is_ok());
    receipt.state = TerminalExecutionState::Failed;
    receipt.error_code = Some(max_code.clone());
    assert!(receipt.decode_and_validate_output(4).is_ok());
    let summary = receipt.summary(Some(5))?;
    assert!(validate_terminal_summary(receipt.state, &summary, true).is_ok());
    let make_event_json = |code: &str| {
        json!({
            "type": "event",
            "next_cursor": "cur2_A",
            "event": {
                "seq": 1,
                "event_id": EventId::new(),
                "source_kind": "hub",
                "source_id": HubId::new(),
                "history_id": receipt.request_key.origin_history_id,
                "kind": "execution.finished",
                "aggregate_type": "execution",
                "aggregate_id": receipt.execution_id,
                "actor_id": ActorId::Node(NodeId::new()),
                "created_at_ms": 1,
                "payload": {
                    "execution_id": receipt.execution_id,
                    "origin_history_id": receipt.request_key.origin_history_id,
                    "state": "failed",
                    "profile_id": null,
                    "tool_id": ToolId::new(),
                    "public_name": "run",
                    "error_code": code
                }
            }
        })
    };
    assert!(serde_json::from_value::<EventStreamFrame>(make_event_json(&max_code)).is_ok());
    let summary_wire = json!(summary);
    assert!(serde_json::from_value::<ExecutionSummary>(summary_wire.clone()).is_ok());
    for bad_code in [
        String::new(),
        "has space".to_owned(),
        "has\nnewline".to_owned(),
        "has\x00nul".to_owned(),
        "é".to_owned(),
        "a".repeat(MAX_EXECUTION_ERROR_CODE_BYTES + 1),
    ] {
        assert!(
            validate_error_code(Some(&bad_code)).is_err(),
            "{bad_code:?}"
        );
        let mut bad_receipt = receipt.clone();
        bad_receipt.error_code = Some(bad_code.clone());
        assert_eq!(
            bad_receipt.decode_and_validate_output(4).unwrap_err(),
            ValidationError::InvalidField("execution error code")
        );
        let wire = json!({
            "v": 2, "epoch": 7, "kind": "execute_res", "payload": bad_receipt
        });
        assert!(decode_bridge_frame(&serde_json::to_vec(&wire)?, BridgeReceiver::Hub).is_err());
        let bad_summary = ExecutionSummary {
            error_code: Some(bad_code.clone()),
            effect_may_have_occurred: Some(true),
            ..ExecutionSummary::default()
        };
        assert!(
            validate_terminal_summary(TerminalExecutionState::Failed, &bad_summary, false).is_err()
        );
        let mut bad_summary_wire = summary_wire.clone();
        bad_summary_wire["error_code"] = json!(bad_code);
        assert!(serde_json::from_value::<ExecutionSummary>(bad_summary_wire).is_err());
        assert!(serde_json::from_value::<EventStreamFrame>(make_event_json(&bad_code)).is_err());
    }
    assert!(
        validate_terminal_summary(
            TerminalExecutionState::Unknown,
            &ExecutionSummary {
                effect_may_have_occurred: Some(false),
                ..ExecutionSummary::default()
            },
            false,
        )
        .is_err()
    );
    assert!(
        validate_terminal_summary(
            TerminalExecutionState::Succeeded,
            &ExecutionSummary {
                effect_may_have_occurred: Some(true),
                loss_reason: Some(ResultLossReason::RamCap),
                truncated: true,
                ..ExecutionSummary::default()
            },
            true,
        )
        .is_err()
    );
    receipt.error_code = None;

    let mut raw = vec![0; MAX_OUTPUT_BYTES as usize];
    let stored = StoredResult::TextStreams {
        stdout: String::from_utf8(raw.clone())?,
        stderr: String::new(),
    };
    let encoded = STANDARD.encode(&raw);
    assert_eq!(encoded.len(), 1_398_104);
    let overhead = r#"{"kind":"text_streams","stdout":"","stderr":""}"#.len();
    assert_eq!(serde_json::to_vec(&stored)?.len(), raw.len() * 6 + overhead);
    receipt.stdout_b64 = Some(encoded);
    receipt.stderr_b64 = None;
    receipt.error_message = None;
    assert_eq!(
        receipt
            .decode_and_validate_output(MAX_OUTPUT_BYTES)?
            .stdout
            .len(),
        raw.len()
    );
    raw.push(0);
    receipt.stdout_b64 = Some(STANDARD.encode(&raw));
    assert_eq!(
        receipt
            .decode_and_validate_output(MAX_OUTPUT_BYTES)
            .unwrap_err(),
        ValidationError::OutputLimit
    );
    assert!(
        serde_json::from_value::<StoredResult>(
            json!({"kind":"text_streams","stdout":"","stderr":"","foreign":1})
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn upstream_results_round_trip_sdk_wire_values() -> Result {
    let text = json!({"content":[{"type":"text","text":"hello"}]});
    let complete = json!({
        "resultType":"complete", "structuredContent":null, "isError":false,
        "_meta":{"progressToken":"p1"},
        "content":[{"type":"image","data":"AA==","mimeType":"image/png",
            "annotations":{"audience":["user"],"priority":0.9}, "_meta":{"image":"a"}}]
    });
    let structured =
        json!({"resultType":"complete","content":[],"structuredContent":{"list":[1,null]}});
    let error_flag = json!({"content":[],"isError":false});
    let empty = json!({"content":[]});
    for sdk in [&text, &complete, &structured, &error_flag, &empty] {
        let decoded: UpstreamMcpResult = serde_json::from_value(sdk.clone())?;
        let back = json!(decoded);
        assert_eq!(back, *sdk);
        assert_eq!(back.get("structuredContent"), sdk.get("structuredContent"));
    }
    let null_only: UpstreamMcpResult =
        serde_json::from_value(json!({"structuredContent":null,"future":1}))?;
    assert_eq!(
        json!(null_only),
        json!({"content":[],"structuredContent":null})
    );
    let flag_only: UpstreamMcpResult = serde_json::from_value(json!({"isError":false}))?;
    assert_eq!(json!(flag_only), error_flag);
    for bad in [
        "{}",
        r#"{"_meta":{}}"#,
        r#"{"resultType":"complete"}"#,
        r#"{"resultType":"pending","content":[]}"#,
        r#"{"content":{},"structuredContent":null}"#,
        r#"{"content":[],"isError":"false"}"#,
        r#"{"structuredContent":null,"structuredContent":5}"#,
    ] {
        assert!(
            serde_json::from_str::<UpstreamMcpResult>(bad).is_err(),
            "{bad}"
        );
    }
    Ok(())
}

#[test]
fn wire_discriminators_require_json_strings() -> Result {
    let sync = BridgeEnvelope {
        epoch: 7,
        message: BridgeMessage::SyncComplete(SyncCompletePayload {}),
    };
    let mut frame: Value = serde_json::from_slice(&encode_bridge_frame(&sync)?)?;
    frame["kind"] = json!({"sync_complete":null});
    assert!(decode_bridge_frame(&serde_json::to_vec(&frame)?, BridgeReceiver::Hub).is_err());
    assert!(
        serde_json::from_value::<UpstreamMcpResult>(
            json!({"resultType":{"complete":null}, "content":[]})
        )
        .is_err()
    );
    assert!(
        serde_json::from_value::<AccountSecretPayload>(
            json!({"kind":"http_auth","auth":{"kind":0,"token":"fixture"}})
        )
        .is_err()
    );
    assert!(serde_json::from_value::<TerminalExecutionState>(json!({"succeeded":null})).is_err());
    Ok(())
}

#[test]
fn tagged_wire_objects_reject_positional_arrays() -> Result {
    assert!(serde_json::from_str::<EventStreamFrame>(r#"["ping"]"#).is_err());
    assert!(serde_json::from_str::<GrantEntry>(r#"["admin"]"#).is_err());
    assert!(serde_json::from_str::<StoredResult>(r#"["text_streams","a","b"]"#).is_err());
    assert!(serde_json::from_str::<ArgBinding>(r#"["literal","value"]"#).is_err());
    let mut payload = json!(request());
    payload["action"] = json!(["command", "/bin/true", [], "/work", {}]);
    let bytes =
        serde_json::to_vec(&json!({"v":2, "epoch":7, "kind":"execute_req", "payload":payload}))?;
    assert_eq!(
        decode_bridge_frame(&bytes, BridgeReceiver::Node),
        Err(BridgeCodecError::InvalidFrame)
    );
    Ok(())
}

#[test]
fn event_frames_enforce_per_kind_payloads_and_aggregate_ids() -> Result {
    let origin_history_id = HistoryId::new();
    let payload = ExecutionEventPayload {
        origin_history_id,
        edition_id: None,
        upstream_id: None,
        execution_id: ExecutionId::new(),
        state: ExecutionState::Succeeded,
        profile_id: None,
        tool_id: ToolId::new(),
        public_name: "run".into(),
        node_id: Some(NodeId::new()),
        exit_code: Some(0),
        error_code: None,
        duration_ms: Some(11),
    };
    let fixtures = [
        (
            Event::ExecutionStarted(payload.clone()),
            "execution.started",
            "execution",
            "arguments",
        ),
        (
            Event::ExecutionFinished(ExecutionEventPayload {
                profile_id: Some(ProfileId::new()),
                edition_id: Some(EditionId::new()),
                node_id: None,
                upstream_id: Some(UpstreamId::new()),
                ..payload.clone()
            }),
            "execution.finished",
            "execution",
            "error_message",
        ),
        (
            Event::ExecutionCancelled(payload.clone()),
            "execution.cancelled",
            "execution",
            "arguments",
        ),
        (
            Event::ExecutionLateReceipt(payload),
            "execution.late_receipt",
            "execution",
            "error_message",
        ),
        (
            Event::NodeConnected(NodeId::new()),
            "node.connected",
            "node",
            "allowed_cwd_roots",
        ),
        (
            Event::NodeDisconnected(NodeId::new()),
            "node.disconnected",
            "node",
            "allowed_cwd_roots",
        ),
        (
            Event::NodeRevoked(NodeId::new()),
            "node.revoked",
            "node",
            "allowed_cwd_roots",
        ),
        (
            Event::ProfilePublished(ProfileId::new()),
            "profile.published",
            "profile",
            "tools",
        ),
        (
            Event::PrincipalRevoked(PrincipalId::new_user()),
            "auth.revoked",
            "principal",
            "token",
        ),
        (
            Event::TokenRevoked(TokenId::new_user_or_agent()),
            "auth.revoked",
            "token",
            "token",
        ),
    ];
    #[cfg(feature = "openapi")]
    let schema = support::schema_validator::<EventStreamFrame>()?;
    for (event, kind, aggregate_type, forbidden) in fixtures {
        let aggregate_id = event.aggregate_id();
        let cursor = EventCursor {
            hub_id: HubId::new(),
            history_id: origin_history_id,
            subject: PrincipalId::new_user(),
            scope_digest: event_scope_digest(None)?,
            seq: 5,
        };
        let frame = EventStreamFrame::Event {
            next_cursor: cursor.encode()?,
            event: EventEnvelope {
                seq: 5,
                event_id: EventId::new(),
                source_id: cursor.hub_id,
                history_id: cursor.history_id,
                revision: (aggregate_type == "execution").then_some(2),
                actor_id: ActorId::Node(NodeId::new()),
                created_at_ms: 6,
                event,
            },
        };
        let ndjson = format!("{}\n", serde_json::to_string(&frame)?);
        assert_eq!(serde_json::from_str::<EventStreamFrame>(&ndjson)?, frame);
        let valid: Value = serde_json::from_str(&ndjson)?;
        assert_eq!(valid["event"]["kind"], kind);
        assert_eq!(valid["event"]["history_id"], json!(cursor.history_id));
        assert_eq!(
            valid["event"].get("revision").is_some(),
            aggregate_type == "execution"
        );
        assert_eq!(valid["next_cursor"], cursor.encode()?);
        for (parent, field) in [("", "next_cursor"), ("/event", "history_id")] {
            let mut missing = valid.clone();
            missing
                .pointer_mut(parent)
                .and_then(Value::as_object_mut)
                .ok_or("frame object")?
                .remove(field);
            assert!(serde_json::from_value::<EventStreamFrame>(missing.clone()).is_err());
            #[cfg(feature = "openapi")]
            assert!(!schema.is_valid(&missing));
        }
        assert_eq!(valid["event"]["source_kind"], "hub");
        assert_eq!(valid["event"]["aggregate_type"], aggregate_type);
        assert_eq!(valid["event"]["aggregate_id"], json!(aggregate_id));
        #[cfg(feature = "openapi")]
        assert!(
            schema.is_valid(&valid),
            "{kind}: {:?}",
            schema.validate(&valid)
        );

        #[cfg(feature = "openapi")]
        {
            let mut bad = valid.clone();
            for cursor in [
                "7",
                "cur1_AAAA",
                "cur2_A=",
                &format!("cur2_{}", "a".repeat(508)),
            ] {
                bad["next_cursor"] = json!(cursor);
                assert!(!schema.is_valid(&bad));
            }
        }
        let mut bad = valid.clone();
        bad["event"]["payload"][forbidden] = json!(true);
        assert!(serde_json::from_value::<EventStreamFrame>(bad.clone()).is_err());
        #[cfg(feature = "openapi")]
        assert!(!schema.is_valid(&bad), "{kind}: {forbidden}");
        let mut wrong = valid.clone();
        wrong["event"]["aggregate_id"] = json!(HubId::new());
        assert!(serde_json::from_value::<EventStreamFrame>(wrong.clone()).is_err());
        #[cfg(feature = "openapi")]
        assert!(!schema.is_valid(&wrong));
        if aggregate_type == "execution" {
            for required in ["origin_history_id", "profile_id"] {
                let mut missing = valid.clone();
                missing["event"]["payload"]
                    .as_object_mut()
                    .ok_or("event payload")?
                    .remove(required);
                assert!(serde_json::from_value::<EventStreamFrame>(missing.clone()).is_err());
                #[cfg(feature = "openapi")]
                assert!(!schema.is_valid(&missing));
            }
            let mut wrong = valid.clone();
            wrong["event"]["payload"]["execution_id"] = json!(ExecutionId::new());
            assert!(serde_json::from_value::<EventStreamFrame>(wrong).is_err());
        }
    }
    assert_eq!(
        serde_json::to_string(&EventStreamFrame::Ping {})?,
        r#"{"type":"ping"}"#
    );
    for value in [
        json!({"type":"ping"}),
        json!({"type":"resync_required","oldest_available_seq":3,"latest_seq":8}),
    ] {
        let decoded: EventStreamFrame = serde_json::from_value(value.clone())?;
        assert_eq!(json!(decoded), value);
        #[cfg(feature = "openapi")]
        assert!(schema.is_valid(&value));
        let mut bad = value;
        bad["extra"] = json!(null);
        assert!(serde_json::from_value::<EventStreamFrame>(bad.clone()).is_err());
        #[cfg(feature = "openapi")]
        assert!(!schema.is_valid(&bad));
    }
    Ok(())
}

#[test]
fn hub_base_url_and_ssh_paths_use_the_same_literal_policy_on_both_sides() -> Result {
    use efferian_protocol::{parse_hub_base_url, validate_ssh_path};

    assert_eq!(
        parse_hub_base_url("https://HUB.example:443/efferian/", false)?.as_str(),
        "https://hub.example/efferian"
    );
    for url in [
        "http://localhost:8080",
        "http://127.0.0.1",
        "http://[::1]",
        "http://[::ffff:127.0.0.1]:8080",
    ] {
        assert!(parse_hub_base_url(url, false).is_ok(), "{url}");
    }
    assert!(parse_hub_base_url("http://hub.example/subpath", true).is_ok());
    for url in [
        "https:hub.example/path://tail",
        "http://hub.example",
        "http://[::ffff:192.0.2.1]:8080",
        "http://127.0.0.1:0",
        "https://%65xample.com",
        "https://user@hub.example",
        "https://@hub.example",
        "https:///hub.example",
        "https://hub.example//a",
        "https://hub.example/a?q=1",
        "https://hub.example/a#fragment",
        "ws://hub.example",
        "https://hub.example\\@other",
    ] {
        assert!(parse_hub_base_url(url, false).is_err(), "{url}");
    }
    for path in ["/srv/a_b-1+2,3:4@key=foo", "/srv/ключ"] {
        assert!(validate_ssh_path(path).is_ok(), "{path}");
    }
    for extra in [
        "'", "\"", "\\", "$", "%", "~", "#", "*", "?", "[", " ", "\u{2003}", "\n",
    ] {
        assert!(
            validate_ssh_path(&format!("/srv/a{extra}b")).is_err(),
            "{extra:?}"
        );
    }
    Ok(())
}

#[test]
fn roster_limits_bound_architecture_roots_and_concurrency() {
    use efferian_protocol::{MAX_NODE_CONCURRENT_EXECUTIONS, PlatformOs, RosterSyncPayload};
    let fixture = || RosterSyncPayload {
        platform_os: PlatformOs::Linux,
        platform_arch: "x86_64".into(),
        allowed_cwd_roots: vec!["/srv/test".into()],
        max_concurrent_executions: MAX_NODE_CONCURRENT_EXECUTIONS,
        active_execution_ids: vec![],
        pending_receipt_count: 0,
    };
    assert!(fixture().validate_wire().is_ok());
    for roster in [
        RosterSyncPayload {
            max_concurrent_executions: MAX_NODE_CONCURRENT_EXECUTIONS + 1,
            ..fixture()
        },
        RosterSyncPayload {
            platform_arch: "a".repeat(65),
            ..fixture()
        },
        RosterSyncPayload {
            platform_arch: "a\0b".into(),
            ..fixture()
        },
        RosterSyncPayload {
            allowed_cwd_roots: vec!["/control\u{007f}".into()],
            ..fixture()
        },
    ] {
        assert!(roster.validate_wire().is_err());
    }
}

#[test]
fn bridge_v2_rejects_v1_and_validates_identities() -> Result {
    assert_eq!(API_CONTRACT_VERSION, 2);
    assert_eq!(BRIDGE_PROTOCOL_VERSION, 2);
    let req = request();
    let mut res = receipt();
    res.execution_id = req.execution_id;
    res.request_key = req.request_key;
    let first = res.clone();
    res.request_key.request_id = RequestId::new();
    assert_eq!(first.execution_id, res.execution_id);
    assert_ne!(first.request_key, res.request_key);
    for (message, field) in [
        (
            BridgeMessage::HelloAck(HelloAckPayload {
                hub_id: HubId::new(),
                history_id: req.request_key.origin_history_id,
                node_id: NodeId::new(),
                session_epoch: 7,
            }),
            "history_id",
        ),
        (BridgeMessage::ExecuteReq(req), "request_key"),
        (BridgeMessage::ExecuteRes(first), "request_key"),
        (BridgeMessage::ExecuteRes(res), "request_key"),
    ] {
        let frame = BridgeEnvelope { epoch: 7, message };
        let receiver = frame.kind().receiver();
        let encoded = encode_bridge_frame(&frame)?;
        assert_eq!(decode_bridge_frame(&encoded, receiver)?, frame);
        let mut wire: Value = serde_json::from_slice(&encoded)?;
        wire["payload"]
            .as_object_mut()
            .ok_or("payload")?
            .remove(field);
        assert_eq!(
            decode_bridge_frame(&serde_json::to_vec(&wire)?, receiver),
            Err(BridgeCodecError::InvalidFrame)
        );
        wire["v"] = json!(1);
        assert_eq!(
            decode_bridge_frame(&serde_json::to_vec(&wire)?, receiver),
            Err(BridgeCodecError::UnsupportedVersion(1))
        );
    }
    Ok(())
}

#[test]
fn bridge_limits_output_loss_reasons_and_omits_raw_errors_from_summary() -> Result {
    let mut res = receipt();
    res.stdout_b64 = None;
    res.exit_code = None;
    res.state = TerminalExecutionState::Unknown;
    res.error_code = Some(error_codes::NODE_RESTARTED.into());
    res.error_message = Some("private diagnostic".to_owned());
    res.loss_reason = Some(OutputLossReason::NodeRestarted);
    res.truncated = true;
    let frame = BridgeEnvelope {
        epoch: 7,
        message: BridgeMessage::ExecuteRes(res.clone()),
    };
    let encoded = encode_bridge_frame(&frame)?;
    assert_eq!(decode_bridge_frame(&encoded, BridgeReceiver::Hub)?, frame);
    let summary = res.summary(None)?;
    assert_eq!(summary.loss_reason, Some(ResultLossReason::NodeRestarted));
    assert_eq!(summary.effect_may_have_occurred, Some(true));
    assert_eq!(
        json!(summary),
        json!({
            "error_code":"node_restarted",
            "effect_may_have_occurred":true,
            "truncated":true,
            "stdout_truncated":false,
            "stderr_truncated":false,
            "loss_reason":"node_restarted"
        })
    );
    let mut leaking = json!(summary);
    leaking["error_message"] = json!("private");
    assert!(serde_json::from_value::<ExecutionSummary>(leaking).is_err());

    let wire: Value = serde_json::from_slice(&encoded)?;
    for (field, invalid) in [
        ("loss_reason", json!("storage_pressure")),
        ("loss_reason", json!("ram_cap")),
        ("loss_reason", Value::Null),
        ("effect_may_have_occurred", json!(false)),
        ("state", json!("failed")),
        ("error_code", json!("different")),
        ("truncated", json!(false)),
        ("stderr_b64", json!("")),
    ] {
        let mut bad = wire.clone();
        bad["payload"][field] = invalid;
        assert!(
            decode_bridge_frame(&serde_json::to_vec(&bad)?, BridgeReceiver::Hub).is_err(),
            "{field}"
        );
    }
    let pressure: ExecutionSummary = serde_json::from_value(json!({
        "effect_may_have_occurred":true,
        "truncated":true,
        "stdout_truncated":false,
        "stderr_truncated":false,
        "loss_reason":"storage_pressure"
    }))?;
    assert_eq!(
        pressure.loss_reason,
        Some(ResultLossReason::StoragePressure)
    );
    assert!(validate_terminal_summary(TerminalExecutionState::Succeeded, &pressure, false).is_ok());
    Ok(())
}

#[test]
fn stored_results_preserve_null_and_reject_superseded_payloads() -> Result {
    #[cfg(feature = "openapi")]
    let schema = support::schema_validator::<StoredResult>()?;
    for wire in [
        json!({"kind":"text_streams", "stdout":"marker", "stderr":""}),
        json!({"kind":"http", "body":"marker"}),
    ] {
        #[cfg(feature = "openapi")]
        assert!(schema.is_valid(&wire));
        let payload = serde_json::from_value::<StoredResult>(wire.clone())?;
        assert!(!format!("{payload:?}").contains("marker"));
        assert_eq!(json!(payload), wire);
    }
    for value in [
        None,
        Some(Value::Null),
        Some(json!(0)),
        Some(json!(false)),
        Some(json!("marker")),
        Some(json!([1, 2, null])),
        Some(json!({"items":[{"sku":"marker","quantity":2}]})),
    ] {
        let payload = StoredResult::JsonValueAndStderr {
            value: value.clone(),
            stderr: "stderr-marker".to_owned(),
        };
        let wire = json!(payload);
        assert_eq!(wire.get("value"), value.as_ref());
        assert_eq!(wire["kind"], "json_value_and_stderr");
        assert!(!format!("{payload:?}").contains("marker"));
        #[cfg(feature = "openapi")]
        assert!(
            schema.is_valid(&wire),
            "{wire:?} failed {:?}",
            schema.validate(&wire)
        );
        assert_eq!(serde_json::from_value::<StoredResult>(wire)?, payload);
    }
    for wire in [
        json!({"kind":"managed","stdout":"", "stderr":""}),
        json!({"kind":"upstream_mcp","result":{"content":[]}}),
        json!({"kind":"http","body":"", "stderr":""}),
        json!({"kind":"json_value_and_stderr","stdout":"", "stderr":""}),
        json!({"kind":"json_value_and_stderr","value":false}),
        json!({"kind":"text_streams","stdout":"", "stderr":"", "exit_code":0}),
    ] {
        #[cfg(feature = "openapi")]
        assert!(!schema.is_valid(&wire));
        assert!(serde_json::from_value::<StoredResult>(wire).is_err());
    }
    for bad in [
        r#"{"kind":"json_value_and_stderr","value":null,"value":null,"stderr":""}"#,
        r#"{"kind":"json_value_and_stderr","value":[{"k":true,"k":false}],"stderr":""}"#,
    ] {
        assert!(serde_json::from_str::<StoredResult>(bad).is_err());
    }
    for depth in [64, 65] {
        let encoded = format!(
            r#"{{"kind":"json_value_and_stderr","value":{}null{},"stderr":""}}"#,
            "[".repeat(depth),
            "]".repeat(depth)
        );
        assert_eq!(
            serde_json::from_str::<StoredResult>(&encoded).is_ok(),
            depth == 64
        );
    }
    Ok(())
}

#[test]
fn receipt_flags_are_required_and_match_the_source_of_truncation() -> Result {
    let mut res = receipt();
    for field in ["truncated", "stdout_truncated", "stderr_truncated"] {
        let mut wire = json!(res);
        wire.as_object_mut().ok_or("receipt")?.remove(field);
        assert!(serde_json::from_value::<ExecuteResPayload>(wire).is_err());
        let mut meta = json!(res.summary(None)?);
        meta.as_object_mut().ok_or("summary")?.remove(field);
        assert!(serde_json::from_value::<ExecutionSummary>(meta).is_err());
    }
    for stdout in [false, true] {
        for stderr in [false, true] {
            for truncated in [false, true] {
                res.stdout_truncated = stdout;
                res.stderr_truncated = stderr;
                res.truncated = truncated;
                assert_eq!(res.summary(None).is_ok(), truncated == (stdout || stderr));
            }
        }
    }
    res.exit_code = None;
    res.truncated = true;
    res.stdout_truncated = true;
    res.stderr_truncated = false;
    res.body_truncation_reason = Some(BodyTruncationReason::BodyLimit);
    assert_eq!(res.summary(None), Err(ValidationError::InvalidReceipt));
    res.http_status = Some(200);
    for reason in [
        BodyTruncationReason::BodyLimit,
        BodyTruncationReason::BodyReadFailed,
        BodyTruncationReason::DeadlineExceeded,
        BodyTruncationReason::Cancelled,
        BodyTruncationReason::NodeRevoked,
    ] {
        res.body_truncation_reason = Some(reason);
        let frame = BridgeEnvelope {
            epoch: 1,
            message: BridgeMessage::ExecuteRes(res.clone()),
        };
        let summary = res.summary(Some(87))?;
        assert_eq!(summary.body_truncation_reason, Some(reason));
        assert!(summary.truncated && summary.stdout_truncated && !summary.stderr_truncated);
        assert_eq!(
            decode_bridge_frame(&encode_bridge_frame(&frame)?, BridgeReceiver::Hub)?,
            frame
        );
    }
    res.body_truncation_reason = None;
    assert_eq!(res.summary(None), Err(ValidationError::InvalidReceipt));
    res.stdout_truncated = false;
    res.truncated = false;
    res.body_truncation_reason = Some(BodyTruncationReason::DeadlineExceeded);
    assert_eq!(res.summary(None), Err(ValidationError::InvalidReceipt));
    Ok(())
}

#[test]
fn raw_receipt_encoder_matches_wire_and_enforces_both_limits() -> Result {
    let mut metadata = receipt();
    assert!(encode_execute_res_frame(1, &metadata, None, None).is_err());
    metadata.stdout_b64 = None;
    metadata.error_message = Some("\n\"".repeat(256));
    let large = vec![0xff; MAX_OUTPUT_BYTES as usize];
    for (stdout, stderr) in [
        (None, None),
        (Some(&[][..]), Some(&[][..])),
        (Some(&large[..1]), Some(&large[1..])),
        (Some(&large[..2]), None),
        (Some(&large[..3]), Some(&large[..4])),
        (Some(&large[1..]), None),
        (Some(&large[..]), None),
    ] {
        let payload = ExecuteResPayload {
            stdout_b64: stdout.map(|s| STANDARD.encode(s)),
            stderr_b64: stderr.map(|s| STANDARD.encode(s)),
            ..metadata.clone()
        };
        let frame = BridgeEnvelope {
            epoch: u64::MAX,
            message: BridgeMessage::ExecuteRes(payload),
        };
        let actual = encode_execute_res_frame(frame.epoch, &metadata, stdout, stderr)?;
        assert_eq!(actual, encode_bridge_frame(&frame)?);
        assert!(actual.len() < MAX_BRIDGE_FRAME_BYTES);
        assert_eq!(decode_bridge_frame(&actual, BridgeReceiver::Hub)?, frame);
    }
    assert_eq!(
        encode_execute_res_frame(7, &metadata, Some(&large), Some(&[1])),
        Err(BridgeCodecError::Validation(ValidationError::OutputLimit))
    );
    let mut oversized = json!({"v":2,"epoch":7,"kind":"execute_res","payload":metadata});
    oversized["payload"]["stdout_b64"] = json!(STANDARD.encode(&large));
    oversized["payload"]["stderr_b64"] = json!(STANDARD.encode([1]));
    let encoded = serde_json::to_vec(&oversized)?;
    assert!(encoded.len() < MAX_BRIDGE_FRAME_BYTES);
    assert_eq!(
        decode_bridge_frame(&encoded, BridgeReceiver::Hub),
        Err(BridgeCodecError::Validation(ValidationError::OutputLimit))
    );
    metadata.truncated = true;
    metadata.loss_reason = Some(OutputLossReason::RamCap);
    assert_eq!(
        encode_execute_res_frame(7, &metadata, None, Some(&[])),
        Err(BridgeCodecError::Validation(
            ValidationError::InvalidReceipt
        ))
    );
    let mut padded = encode_execute_res_frame(7, &metadata, None, None)?.to_vec();
    padded.resize(MAX_BRIDGE_FRAME_BYTES, b' ');
    assert!(decode_bridge_frame(&padded, BridgeReceiver::Hub).is_ok());
    padded.push(b' ');
    assert_eq!(
        decode_bridge_frame(&padded, BridgeReceiver::Hub),
        Err(BridgeCodecError::FrameTooLarge)
    );
    Ok(())
}

#[test]
fn json_input_is_bounded_after_escaping_the_entire_bridge_frame() -> Result {
    let mut req = request();
    req.http_auth_headers.clear();
    req.action = ResolvedAction::Command {
        program: "worker".to_owned(),
        cwd: "/work".to_owned(),
        env: BTreeMap::new(),
        io: ProcessInput::Json {
            stdin_json: SecretString::new(r#"{"k":""}"#),
        },
    };
    let mut frame = BridgeEnvelope {
        epoch: u64::MAX,
        message: BridgeMessage::ExecuteReq(req),
    };
    let overhead = encode_bridge_frame(&frame)?.len();
    for size in [
        MAX_BRIDGE_FRAME_BYTES - 1,
        MAX_BRIDGE_FRAME_BYTES,
        MAX_BRIDGE_FRAME_BYTES + 1,
    ] {
        let BridgeMessage::ExecuteReq(req) = &mut frame.message else {
            return Err("wrong frame fixture".into());
        };
        let ResolvedAction::Command {
            io: ProcessInput::Json { stdin_json },
            ..
        } = &mut req.action
        else {
            return Err("wrong input fixture".into());
        };
        // One quoted double-quote inside the input occupies four bytes on the bridge.
        let available = size - overhead;
        *stdin_json = SecretString::new(format!(
            r#"{{"k":"{}{}"}}"#,
            "\\\"".repeat(available / 4),
            "x".repeat(available % 4)
        ));
        assert!(stdin_json.len() < MAX_BRIDGE_FRAME_BYTES);
        let wire = encode_bridge_frame(&frame);
        if size > MAX_BRIDGE_FRAME_BYTES {
            assert_eq!(wire, Err(BridgeCodecError::FrameTooLarge));
        } else {
            let bytes = wire?;
            assert_eq!(bytes.len(), size);
            assert_eq!(decode_bridge_frame(&bytes, BridgeReceiver::Node)?, frame);
        }
    }
    Ok(())
}

#[test]
fn api_encoder_enforces_the_measured_size_on_the_final_write() -> Result {
    use serde::{Serialize, Serializer};
    use std::cell::Cell;

    struct ChangingLength(Cell<bool>);
    impl Serialize for ChangingLength {
        fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
            let shorten = self.0.get();
            self.0.set(!shorten);
            serializer.serialize_str(if shorten { "" } else { "x" })
        }
    }
    for initial in [false, true] {
        assert_eq!(
            encode_api_body(&ChangingLength(Cell::new(initial))),
            Err(ValidationError::InvalidJson)
        );
    }
    for len in [
        MAX_API_BODY_BYTES - 1,
        MAX_API_BODY_BYTES,
        MAX_API_BODY_BYTES + 1,
    ] {
        let wire = encode_api_body(&"x".repeat(len - 2));
        if len <= MAX_API_BODY_BYTES {
            assert_eq!(wire?.len(), len);
        } else {
            assert_eq!(wire, Err(ValidationError::BodyLimit));
        }
    }
    Ok(())
}

#[test]
fn contradictory_execute_res_summaries_are_rejected_at_the_bridge_codec() -> Result {
    let base = ExecuteResPayload {
        execution_id: ExecutionId::new(),
        request_key: RequestKey {
            origin_history_id: HistoryId::new(),
            caller_principal_id: PrincipalId::new_user(),
            request_id: RequestId::new(),
        },
        state: TerminalExecutionState::Succeeded,
        exit_code: None,
        http_status: None,
        error_code: None,
        error_message: None,
        effect_may_have_occurred: true,
        truncated: false,
        stdout_truncated: false,
        stderr_truncated: false,
        body_truncation_reason: None,
        loss_reason: None,
        finished_at_ms: 100,
        stdout_b64: None,
        stderr_b64: None,
    };
    let cases = [
        // Succeeded with effect=false
        ExecuteResPayload {
            effect_may_have_occurred: false,
            ..base.clone()
        },
        // Simultaneous exit_code and http_status
        ExecuteResPayload {
            exit_code: Some(0),
            http_status: Some(200),
            ..base.clone()
        },
        // Informational 1xx HTTP status
        ExecuteResPayload {
            state: TerminalExecutionState::Failed,
            http_status: Some(101),
            error_code: Some(error_codes::HTTP_STATUS.into()),
            ..base.clone()
        },
        // Out-of-range HTTP status
        ExecuteResPayload {
            state: TerminalExecutionState::Failed,
            http_status: Some(9999),
            error_code: Some(error_codes::HTTP_STATUS.into()),
            ..base.clone()
        },
        // HTTP status with stderr_truncated
        ExecuteResPayload {
            http_status: Some(200),
            stderr_truncated: true,
            truncated: true,
            ..base.clone()
        },
        // HTTP status with stderr bytes
        ExecuteResPayload {
            http_status: Some(200),
            stderr_b64: Some(STANDARD.encode(b"err")),
            ..base.clone()
        },
        // node_restarted with exit_code
        ExecuteResPayload {
            state: TerminalExecutionState::Unknown,
            error_code: Some(error_codes::NODE_RESTARTED.into()),
            loss_reason: Some(OutputLossReason::NodeRestarted),
            exit_code: Some(42),
            truncated: true,
            ..base.clone()
        },
        // node_restarted with http_status and stream truncation
        ExecuteResPayload {
            state: TerminalExecutionState::Unknown,
            error_code: Some(error_codes::NODE_RESTARTED.into()),
            loss_reason: Some(OutputLossReason::NodeRestarted),
            http_status: Some(500),
            stdout_truncated: true,
            body_truncation_reason: Some(BodyTruncationReason::BodyLimit),
            truncated: true,
            ..base.clone()
        },
        // Succeeded with non-2xx HTTP status
        ExecuteResPayload {
            http_status: Some(500),
            ..base.clone()
        },
        // Failed with 2xx HTTP status
        ExecuteResPayload {
            state: TerminalExecutionState::Failed,
            http_status: Some(200),
            error_code: Some(error_codes::HTTP_STATUS.into()),
            ..base.clone()
        },
        // Unknown with 2xx HTTP status
        ExecuteResPayload {
            state: TerminalExecutionState::Unknown,
            http_status: Some(200),
            error_code: Some(error_codes::NODE_HTTP_REQUEST_FAILED.into()),
            ..base.clone()
        },
        // Succeeded with non-zero exit_code
        ExecuteResPayload {
            exit_code: Some(99),
            ..base.clone()
        },
        // Succeeded with error_code
        ExecuteResPayload {
            error_code: Some(error_codes::HTTP_STATUS.into()),
            ..base.clone()
        },
        // Failed with effect=false carrying execution evidence
        ExecuteResPayload {
            state: TerminalExecutionState::Failed,
            effect_may_have_occurred: false,
            http_status: Some(500),
            error_code: Some(error_codes::NODE_BUSY.into()),
            stdout_b64: Some(STANDARD.encode(b"impossible")),
            stdout_truncated: true,
            truncated: true,
            body_truncation_reason: Some(BodyTruncationReason::BodyLimit),
            ..base.clone()
        },
        // Failed with effect=false and exit_code
        ExecuteResPayload {
            state: TerminalExecutionState::Failed,
            effect_may_have_occurred: false,
            exit_code: Some(1),
            error_code: Some(error_codes::NODE_POLICY_DENIED.into()),
            ..base.clone()
        },
    ];
    for (index, bad) in cases.into_iter().enumerate() {
        let raw = serde_json::to_vec(&json!({
            "v": 2,
            "epoch": 7,
            "kind": "execute_res",
            "payload": bad,
        }))?;
        assert_eq!(
            decode_bridge_frame(&raw, BridgeReceiver::Hub),
            Err(BridgeCodecError::Validation(
                ValidationError::InvalidReceipt
            )),
            "case {index} should have failed"
        );
    }
    Ok(())
}
