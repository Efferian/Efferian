use efferian_protocol::{
    BridgeMessage, BridgeReceiver, ExecutionId, HistoryId, OutputLossReason, PrincipalId,
    RequestId, RequestKey, decode_bridge_frame, encode_execute_res_frame,
};
use serde_json::{Value, json};

use super::*;
use crate::{storage::MAX_WORK_BYTES, test_support::TestResult};

fn command(mode: IoMode, total: u32) -> OutputSpec {
    let stderr_bytes = total / if mode == IoMode::Json { 4 } else { 2 };
    OutputSpec {
        format: if mode == IoMode::Json {
            Format::Json
        } else {
            Format::Text
        },
        budget: OutputBudget {
            stdout_bytes: total - stderr_bytes,
            stderr_bytes,
        },
        runtime_ms: 1000,
        max_output_bytes: total,
    }
}

fn success() -> ExecuteResPayload {
    ExecuteResPayload {
        execution_id: ExecutionId::new(),
        request_key: RequestKey {
            origin_history_id: HistoryId::new(),
            caller_principal_id: PrincipalId::new_user(),
            request_id: RequestId::new(),
        },
        state: TerminalExecutionState::Succeeded,
        effect_may_have_occurred: true,
        exit_code: Some(0),
        http_status: None,
        error_code: None,
        error_message: None,
        stdout_b64: None,
        stderr_b64: None,
        truncated: false,
        stdout_truncated: false,
        stderr_truncated: false,
        body_truncation_reason: None,
        loss_reason: None,
        finished_at_ms: 100,
    }
}

fn frame(
    metadata: &ExecuteResPayload,
    stdout: Option<&[u8]>,
    stderr: Option<&[u8]>,
) -> TestResult<ExecuteResPayload> {
    let frame = encode_execute_res_frame(7, metadata, stdout, stderr)?;
    match decode_bridge_frame(&frame, BridgeReceiver::Hub)?.message {
        BridgeMessage::ExecuteRes(payload) => Ok(payload),
        _ => Err("expected a receipt".into()),
    }
}

#[test]
fn json_requires_one_complete_value_before_sealing() -> TestResult {
    let output = command(IoMode::Json, 16);
    for bytes in [
        &b""[..],
        b"false null",
        b"\xff",
        b"[1",
        b"{\"\":1,\"\":2}",
        b"true         ", // one byte beyond stdout's 12-byte share
    ] {
        let receipt = frame(&success(), Some(bytes), None)?;
        assert!(matches!(
            prepare_result_sync(receipt, Some(output)),
            Err(InvalidPayload)
        ));
    }
    let diagnostic = frame(&success(), Some(b"0"), Some(b"12345"))?;
    assert!(matches!(
        prepare_result_sync(diagnostic, Some(output)),
        Err(InvalidPayload)
    ));
    for (bytes, value) in [
        (&b"false"[..], json!(false)),
        (b"\n null \t", Value::Null),
        (b"0", json!(0)),
        (b"[1,{}]", json!([1, {}])),
        (b"\"x\"", json!("x")),
        (b"true        ", json!(true)),
    ] {
        let receipt = frame(&success(), Some(bytes), Some(b"warn"))?;
        let body = prepare_result_sync(receipt, Some(output))?.ok_or("missing value")?;
        let decoded = decode(&body, output, ExecutionState::Succeeded)?;
        assert_eq!(
            decoded,
            StoredResult::JsonValueAndStderr {
                value: Some(value),
                stderr: "warn".into()
            }
        );
    }
    Ok(())
}

#[test]
fn failed_json_retains_only_diagnostics_and_lost_json_retains_no_bytes() -> TestResult {
    let output = command(IoMode::Json, 32);
    let mut error = success();
    error.state = TerminalExecutionState::Failed;
    error.error_code = Some(code::INVALID_OUTPUT.into());
    for bytes in [&b"null"[..], b"partial", b""] {
        let receipt = frame(&error, Some(bytes), Some(b"stderr"))?;
        assert!(matches!(
            prepare_result_sync(receipt, Some(output)),
            Err(InvalidPayload)
        ));
    }
    let receipt = frame(&error, None, Some(b"stderr"))?;
    let body = prepare_result_sync(receipt, Some(output))?.ok_or("missing stderr")?;
    let decoded = decode(&body, output, ExecutionState::Failed)?;
    let wire = serde_json::to_value(decoded)?;
    assert_eq!(
        wire,
        json!({"kind":"json_value_and_stderr","stderr":"stderr"})
    );
    assert!(decode(&body, output, ExecutionState::Succeeded).is_err());

    let mut lost = success();
    lost.truncated = true;
    lost.loss_reason = Some(OutputLossReason::RamCap);
    let receipt = frame(&lost, None, None)?;
    assert!(prepare_result_sync(receipt, Some(output))?.is_none());
    lost.exit_code = Some(3);
    assert!(frame(&lost, None, None).is_err());
    Ok(())
}

#[test]
fn revision_constrains_status_codes_streams_and_loss_reasons() -> TestResult {
    let output = OutputSpec {
        format: Format::Http,
        budget: OutputBudget {
            stdout_bytes: 4,
            stderr_bytes: 0,
        },
        runtime_ms: 1000,
        max_output_bytes: 4,
    };
    let mut result = success();
    for (status, succeeded) in [(200, true), (299, true), (301, false), (500, false)] {
        result.http_status = Some(status);
        result.exit_code = None;
        result.state = if succeeded {
            TerminalExecutionState::Succeeded
        } else {
            TerminalExecutionState::Failed
        };
        result.error_code = (!succeeded).then(|| code::HTTP_STATUS.to_owned());
        result.stdout_truncated = true;
        result.truncated = true;
        result.body_truncation_reason = Some(BodyTruncationReason::BodyReadFailed);
        let receipt = frame(&result, Some(b"123"), None)?;
        let body = prepare_result_sync(receipt, Some(output))?.ok_or("missing HTTP body")?;
        assert_eq!(
            decode(&body, output, result.state.into())?,
            StoredResult::Http { body: "123".into() }
        );
        let receipt = frame(&result, Some(b"123"), None)?;
        assert!(matches!(
            prepare_result_sync(receipt, Some(command(IoMode::Text, 8))),
            Err(InvalidPayload)
        ));

        result.body_truncation_reason = Some(BodyTruncationReason::BodyLimit);
        let receipt = frame(&result, Some(b"123"), None)?;
        assert!(matches!(
            prepare_result_sync(receipt, Some(output)),
            Err(InvalidPayload)
        ));
        let receipt = frame(&result, Some(b"1234"), None)?;
        assert!(prepare_result_sync(receipt, Some(output))?.is_some());
        result.state = if succeeded {
            TerminalExecutionState::Failed
        } else {
            TerminalExecutionState::Succeeded
        };
        result.error_code = succeeded.then(|| code::HTTP_STATUS.to_owned());
        assert!(frame(&result, Some(b"1234"), None).is_err());
    }
    let receipt = frame(&success(), None, None)?;
    assert!(matches!(
        prepare_result_sync(receipt, Some(output)),
        Err(InvalidPayload)
    ));
    Ok(())
}

#[test]
fn text_counts_raw_bytes_and_decodes_streams_separately() -> TestResult {
    let output = command(IoMode::Text, 6);
    let receipt = frame(&success(), Some(&[0xf0]), Some(&[0x9f, 0x88, 0x80]))?;
    let body = prepare_result_sync(receipt, Some(output))?.ok_or("missing text")?;
    assert_eq!(
        decode(&body, output, ExecutionState::Succeeded)?,
        StoredResult::TextStreams {
            stdout: "�".into(),
            stderr: "���".into(),
        }
    );
    let receipt = frame(&success(), Some(&[0xf0]), Some(&[0x9f, 0x88, 0x80]))?;
    assert!(matches!(
        prepare_result_sync(receipt, Some(command(IoMode::Text, 5))),
        Err(InvalidPayload)
    ));
    Ok(())
}

#[test]
fn binary_result_requires_exact_discriminators_lengths_and_no_surplus_bytes() -> TestResult {
    let output = command(IoMode::Json, 16);
    let bytes = encode(Format::Json, true, b"null", b"warn");
    assert_eq!(
        decode(&bytes, output, ExecutionState::Succeeded)?,
        StoredResult::JsonValueAndStderr {
            value: Some(Value::Null),
            stderr: "warn".into()
        }
    );
    for end in 0..bytes.len() {
        assert!(decode(&bytes[..end], output, ExecutionState::Succeeded).is_err());
    }
    let mut excess = bytes.clone();
    excess.push(0);
    assert!(decode(&excess, output, ExecutionState::Succeeded).is_err());
    for (offset, replacement) in [
        (0, 1),
        (1, 0),
        (1, b'T'),
        (2, 0),
        (2, 2),
        (3, 0xff),
        (7, b'x'),
        (11, 0xff),
    ] {
        let mut malformed = bytes.clone();
        malformed[offset] = replacement;
        assert!(decode(&malformed, output, ExecutionState::Succeeded).is_err());
    }
    assert!(decode(&bytes, command(IoMode::Json, 12), ExecutionState::Succeeded).is_err());

    // Exercise the same truncated, surplus, and corrupted buffers through the
    // production detail serializer so discriminator/length regressions cannot
    // hide behind the test-only `decode` helper.
    use std::num::NonZeroU64;

    use efferian_protocol::{ExecutionSummary, HubId, InvokeKind, ResultAccess, ToolId};

    let detail = ExecutionDetail {
        hub_id: HubId::new(),
        history_id: HistoryId::new(),
        origin_history_id: HistoryId::new(),
        caller_principal_id: PrincipalId::new_user(),
        request_id: RequestId::new(),
        execution_id: ExecutionId::new(),
        invoke_kind: InvokeKind::ToolTest,
        tool_id: ToolId::new(),
        tool_version: NonZeroU64::MIN,
        definition_digest: "a".repeat(64),
        public_name: "bin-neg".into(),
        node_id: NodeId::new(),
        account_id: None,
        account_kind: None,
        credential_version: None,
        runtime_ms: 5_000,
        max_output_bytes: 16,
        output_budget: output.budget,
        revision: 1,
        state: ExecutionState::Succeeded,
        error_code: None,
        effect_may_have_occurred: Some(true),
        cancel_requested_at_ms: None,
        summary: ExecutionSummary {
            exit_code: Some(0),
            effect_may_have_occurred: Some(true),
            ..ExecutionSummary::default()
        },
        access: ResultAccess::Available,
        preview_truncated: false,
        payload: None,
    };
    assert!(
        serialize_detail_with_payload(&detail, &bytes, output, ExecutionState::Succeeded).is_ok()
    );
    for end in 0..bytes.len() {
        assert!(
            serialize_detail_with_payload(
                &detail,
                &bytes[..end],
                output,
                ExecutionState::Succeeded
            )
            .is_err()
        );
    }
    assert!(
        serialize_detail_with_payload(&detail, &excess, output, ExecutionState::Succeeded).is_err()
    );
    for (offset, replacement) in [
        (0, 1),
        (1, 0),
        (1, b'T'),
        (2, 0),
        (2, 2),
        (3, 0xff),
        (7, b'x'),
        (11, 0xff),
    ] {
        let mut malformed = bytes.clone();
        malformed[offset] = replacement;
        assert!(
            serialize_detail_with_payload(&detail, &malformed, output, ExecutionState::Succeeded)
                .is_err()
        );
    }
    assert!(
        serialize_detail_with_payload(
            &detail,
            &bytes,
            command(IoMode::Json, 12),
            ExecutionState::Succeeded
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn maximum_raw_streams_fit_the_work_batch_and_escaped_api_response() -> TestResult {
    use crate::vault::VaultKeys;
    use efferian_protocol::HubId;

    let output = command(IoMode::Text, MAX_OUTPUT_BYTES);
    let bytes = vec![0; MAX_OUTPUT_BYTES as usize / 2];
    let metadata = success();
    let receipt = frame(&metadata, Some(&bytes), Some(&bytes))?;
    let body = prepare_result_sync(receipt, Some(output))?.ok_or("missing output")?;
    assert_eq!(body.len(), MAX_OUTPUT_BYTES as usize + 11);
    let vault =
        Arc::new(VaultKeys::derive(zeroize::Zeroizing::new([2; 32]))?.bind_hub(HubId::new()));
    let aad = ExecutionAad {
        execution_id: metadata.execution_id,
        caller_principal_id: metadata.request_key.caller_principal_id,
    };
    let sealed = vault.seal_execution(&aad, &body)?;
    let opened = vault.open_execution(&aad, &sealed)?;
    let result = decode(&opened, output, ExecutionState::Succeeded)?;
    let work = ReceiptWrite {
        execution_id: metadata.execution_id,
        node_id: NodeId::new(),
        request_key: metadata.request_key,
        state: metadata.state,
        frame_epoch: 7,
        summary: metadata.summary(None)?,
        sealed_result_blob: Some(sealed),
    }
    .prepare()?;
    assert!(work.payload_bytes() < MAX_WORK_BYTES);
    let wire_len = serde_json::to_vec(&result)?.len();
    assert!(wire_len > 6 * 1024 * 1024 && wire_len < 8 * 1024 * 1024);
    Ok(())
}

#[tokio::test]
async fn prepare_and_seal_result_uses_cpu_offload_at_threshold() -> TestResult {
    use crate::vault::VaultKeys;
    use efferian_protocol::HubId;

    let vault =
        Arc::new(VaultKeys::derive(zeroize::Zeroizing::new([3; 32]))?.bind_hub(HubId::new()));
    let cpu_offload = Arc::new(Semaphore::new(1));
    let held = Arc::clone(&cpu_offload).acquire_owned().await?;

    // Just below `OFFLOAD_BYTES` (3,069 raw -> 4,092 < 4,096 Base64 bytes)
    // seals inline even when `cpu_offload` is saturated.
    let small_bytes = vec![b's'; 3_069];
    let small_out = command(IoMode::Text, 64 * 1024);
    let small_meta = success();
    let small_aad = ExecutionAad {
        execution_id: small_meta.execution_id,
        caller_principal_id: small_meta.request_key.caller_principal_id,
    };
    let small_receipt = frame(&small_meta, Some(&small_bytes), None)?;
    assert_eq!(
        small_receipt.stdout_b64.as_deref().map(str::len),
        Some(4_092)
    );
    let small_sealed = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        prepare_and_seal_result(
            small_receipt,
            Some(small_out),
            &vault,
            small_aad,
            &cpu_offload,
        ),
    )
    .await??
    .ok_or("missing small sealed result")?;
    let small_opened = vault.open_execution(&small_aad, &small_sealed)?;
    assert_eq!(
        decode(&small_opened, small_out, ExecutionState::Succeeded)?,
        StoredResult::TextStreams {
            stdout: "s".repeat(3_069),
            stderr: String::new(),
        }
    );

    // At `OFFLOAD_BYTES` (3,072 raw -> exactly 4,096 Base64 bytes) waits for
    // `cpu_offload`.
    let big_bytes = vec![b'a'; 3_072];
    let big_out = command(IoMode::Text, 64 * 1024);
    let big_meta = success();
    let big_aad = ExecutionAad {
        execution_id: big_meta.execution_id,
        caller_principal_id: big_meta.request_key.caller_principal_id,
    };
    let big_receipt = frame(&big_meta, Some(&big_bytes), None)?;
    assert_eq!(big_receipt.stdout_b64.as_deref().map(str::len), Some(4_096));
    let big_fut =
        prepare_and_seal_result(big_receipt, Some(big_out), &vault, big_aad, &cpu_offload);
    tokio::pin!(big_fut);
    assert!(
        futures_util::poll!(&mut big_fut).is_pending(),
        "4 KiB prepare_and_seal_result must wait on cpu_offload"
    );
    drop(held);
    assert_eq!(
        cpu_offload.available_permits(),
        0,
        "released cpu_offload permit must transfer immediately to the waiting future"
    );
    let big_sealed = tokio::time::timeout(std::time::Duration::from_secs(3), big_fut)
        .await??
        .ok_or("missing large sealed result")?;
    let big_opened = vault.open_execution(&big_aad, &big_sealed)?;
    assert_eq!(
        decode(&big_opened, big_out, ExecutionState::Succeeded)?,
        StoredResult::TextStreams {
            stdout: "a".repeat(3_072),
            stderr: String::new(),
        }
    );
    Ok(())
}

#[test]
fn empty_text_and_http_body_are_valid_but_a_successful_json_value_is_required() -> TestResult {
    let output = command(IoMode::Text, 0);
    let receipt = frame(&success(), None, None)?;
    assert!(prepare_result_sync(receipt, Some(output))?.is_none());
    let receipt = frame(&success(), None, None)?;
    assert!(matches!(
        prepare_result_sync(receipt, Some(command(IoMode::Json, 1))),
        Err(InvalidPayload)
    ));
    let output = OutputSpec {
        format: Format::Http,
        ..output
    };
    let mut result = success();
    result.exit_code = None;
    result.http_status = Some(204);
    let receipt = frame(&result, None, None)?;
    assert!(prepare_result_sync(receipt, Some(output))?.is_none());
    result.stdout_truncated = true;
    result.truncated = true;
    result.body_truncation_reason = Some(BodyTruncationReason::BodyLimit);
    let receipt = frame(&result, None, None)?;
    assert!(prepare_result_sync(receipt, Some(output))?.is_none());
    Ok(())
}

#[test]
fn active_receipts_accept_only_codes_matching_kind_and_evidence() -> TestResult {
    use TerminalExecutionState::{Cancelled, Failed, TimedOut, Unknown};
    let json = command(IoMode::Json, 8);
    let http = OutputSpec {
        format: Format::Http,
        budget: OutputBudget {
            stdout_bytes: 8,
            stderr_bytes: 0,
        },
        ..json
    };
    for (state, code, effect, exit, process, web) in [
        (Failed, Some(code::NODE_BUSY), false, None, true, true),
        (
            Failed,
            Some(code::NODE_HTTP_CONNECT_FAILED),
            false,
            None,
            false,
            true,
        ),
        (
            Failed,
            Some(code::NODE_HTTP_REQUEST_FAILED),
            true,
            None,
            false,
            false,
        ),
        (
            Unknown,
            Some(code::NODE_HTTP_REQUEST_FAILED),
            true,
            None,
            false,
            true,
        ),
        (
            Unknown,
            Some(code::DEADLINE_EXCEEDED),
            true,
            None,
            false,
            true,
        ),
        (Unknown, Some(code::NODE_REVOKED), true, None, false, true),
        (
            Unknown,
            Some(code::NODE_PROCESS_CLEANUP_FAILED),
            true,
            None,
            true,
            false,
        ),
        (
            TimedOut,
            Some(code::DEADLINE_EXCEEDED),
            true,
            Some(1),
            true,
            false,
        ),
        (Cancelled, None, true, None, true, false),
        (Failed, Some(code::CANCELLED), false, None, false, true),
        (Failed, Some(code::NODE_REVOKED), false, None, false, true),
        (
            Failed,
            Some(code::NODE_EGRESS_DENIED),
            false,
            None,
            false,
            true,
        ),
        (
            Failed,
            Some(code::INPUT_DELIVERY_FAILED),
            true,
            Some(1),
            true,
            false,
        ),
        (
            Failed,
            Some(code::NODE_PROCESS_SIGNALED),
            true,
            Some(0),
            false,
            false,
        ),
        (
            Failed,
            Some(code::OUTPUT_TOO_LARGE),
            true,
            Some(0),
            false,
            false,
        ),
        (Failed, Some("arbitrary_detail"), false, None, false, false),
        (Failed, None, true, Some(1), true, false),
        (Failed, None, true, Some(0), false, false),
    ] {
        let mut metadata = success();
        metadata.state = state;
        metadata.effect_may_have_occurred = effect;
        metadata.exit_code = exit;
        metadata.error_code = code.map(str::to_owned);
        for (output, expected) in [(json, process), (http, web)] {
            let receipt = frame(&metadata, None, None)?;
            assert_eq!(
                prepare_result_sync(receipt, Some(output)).is_ok(),
                expected,
                "{state:?} {code:?}"
            );
        }
        // Already settled executions use only global wire checks.
        assert!(prepare_result_sync(frame(&metadata, None, None)?, None)?.is_none());
    }
    Ok(())
}

#[test]
fn serialize_detail_with_payload_matches_wire_shapes_with_exact_capacity() -> TestResult {
    use std::num::NonZeroU64;

    use efferian_protocol::{ExecutionSummary, HubId, InvokeKind, ResultAccess, ToolId};

    let base_detail = || ExecutionDetail {
        hub_id: HubId::new(),
        history_id: HistoryId::new(),
        origin_history_id: HistoryId::new(),
        caller_principal_id: PrincipalId::new_user(),
        request_id: RequestId::new(),
        execution_id: ExecutionId::new(),
        invoke_kind: InvokeKind::ToolTest,
        tool_id: ToolId::new(),
        tool_version: NonZeroU64::MIN,
        definition_digest: "0".repeat(64),
        public_name: "probe".into(),
        node_id: NodeId::new(),
        account_id: None,
        account_kind: None,
        credential_version: None,
        runtime_ms: 1_000,
        max_output_bytes: 16_384,
        output_budget: OutputBudget::for_tool(ToolKind::Command, Some(IoMode::Text), 16_384),
        revision: 2,
        state: ExecutionState::Succeeded,
        error_code: None,
        effect_may_have_occurred: Some(true),
        cancel_requested_at_ms: None,
        summary: ExecutionSummary::default(),
        access: ResultAccess::Available,
        payload: None,
        preview_truncated: false,
    };

    // 1. Guard rejects callers passing an already-populated `detail.payload`.
    let mut populated = base_detail();
    populated.payload = Some(StoredResult::Http { body: "dup".into() });
    let text_spec = command(IoMode::Text, 16_384);
    let text_blob = encode(Format::Text, false, b"hi", b"");
    assert!(matches!(
        serialize_detail_with_payload(&populated, &text_blob, text_spec, ExecutionState::Succeeded),
        Err(InvalidPayload)
    ));

    // 2. Text streams with every control-char escape (`0x00..=0x1f`, `"`, `\`)
    //    and invalid UTF-8 bytes must match `serde_json::to_vec` byte-for-byte
    //    on the streamed `"payload"` object with exact single-allocation capacity
    //    (zero `Vec` reallocation).
    let mut raw_out = Vec::new();
    raw_out.extend(0x00u8..=0x1fu8);
    raw_out.extend_from_slice(b"line1\"quote\"\\\x7f\xff\xfeok");
    let raw_err = b"err\r\n\x01\x1f\x80!";
    let text_blob = encode(Format::Text, false, &raw_out, raw_err);
    let detail = base_detail();
    let wire =
        serialize_detail_with_payload(&detail, &text_blob, text_spec, ExecutionState::Succeeded)?;
    assert_eq!(
        wire.capacity(),
        wire.len(),
        "text buffer must not reallocate"
    );
    let expected_text_payload = StoredResult::TextStreams {
        stdout: String::from_utf8_lossy(&raw_out).into_owned(),
        stderr: String::from_utf8_lossy(raw_err).into_owned(),
    };
    let expected_suffix = format!(
        ",\"payload\":{}}}",
        serde_json::to_string(&expected_text_payload)?
    );
    assert!(
        wire.ends_with(expected_suffix.as_bytes()),
        "streamed text payload must match serde_json byte-for-byte"
    );
    let parsed: ExecutionDetail = serde_json::from_slice(&wire)?;
    assert_eq!(parsed.payload, Some(expected_text_payload));

    // 3. HTTP body with escaping and invalid UTF-8 bytes matches byte-for-byte.
    let http_spec = OutputSpec {
        format: Format::Http,
        budget: OutputBudget::for_tool(ToolKind::Http, None, 16_384),
        runtime_ms: 1_000,
        max_output_bytes: 16_384,
    };
    let http_blob = encode(Format::Http, false, &raw_out, b"");
    let wire =
        serialize_detail_with_payload(&detail, &http_blob, http_spec, ExecutionState::Succeeded)?;
    assert_eq!(
        wire.capacity(),
        wire.len(),
        "http buffer must not reallocate"
    );
    let expected_http_payload = StoredResult::Http {
        body: String::from_utf8_lossy(&raw_out).into_owned(),
    };
    let expected_suffix = format!(
        ",\"payload\":{}}}",
        serde_json::to_string(&expected_http_payload)?
    );
    assert!(
        wire.ends_with(expected_suffix.as_bytes()),
        "streamed http payload must match serde_json byte-for-byte"
    );
    let parsed: ExecutionDetail = serde_json::from_slice(&wire)?;
    assert_eq!(parsed.payload, Some(expected_http_payload));

    // 4. Successful `IoMode::Json` splices raw trimmed JSON verbatim (including
    //    explicit null, `-0.0`, and `\u2028`) and streams lossy stderr identically
    //    to `serde_json` with exact capacity.
    let json_spec = command(IoMode::Json, 16_384);
    for (raw_json, expected_raw, expected_val) in [
        (&b"  null \n"[..], "null", Value::Null),
        (
            b"{\"a\":-0.0,\"b\":[true,\"\\u2028\",\"\\uD83D\\uDE00\"]}",
            "{\"a\":-0.0,\"b\":[true,\"\\u2028\",\"\\uD83D\\uDE00\"]}",
            json!({"a": 0, "b": [true, "\u{2028}", "😀"]}),
        ),
    ] {
        let blob = encode(Format::Json, true, raw_json, raw_err);
        let wire =
            serialize_detail_with_payload(&detail, &blob, json_spec, ExecutionState::Succeeded)?;
        assert_eq!(
            wire.capacity(),
            wire.len(),
            "json buffer must not reallocate"
        );
        let expected_stderr = serde_json::to_string(&String::from_utf8_lossy(raw_err))?;
        let expected_suffix = format!(
            ",\"payload\":{{\"kind\":\"json_value_and_stderr\",\"value\":{expected_raw},\"stderr\":{expected_stderr}}}}}"
        );
        assert!(
            wire.ends_with(expected_suffix.as_bytes()),
            "raw validated JSON and lossy stderr must match byte-for-byte"
        );
        let parsed: ExecutionDetail = serde_json::from_slice(&wire)?;
        assert_eq!(
            parsed.payload,
            Some(StoredResult::JsonValueAndStderr {
                value: Some(expected_val),
                stderr: String::from_utf8_lossy(raw_err).into_owned(),
            })
        );
    }

    // 4b. Zero-alloc JSON validator enforces RFC 8259 grammar and depth 64/65.
    let depth_64 = format!(
        "{}{}",
        "[".repeat(MAX_JSON_DEPTH),
        "]".repeat(MAX_JSON_DEPTH)
    );
    let depth_65 = format!(
        "{}{}",
        "[".repeat(MAX_JSON_DEPTH + 1),
        "]".repeat(MAX_JSON_DEPTH + 1)
    );
    let depth_64_scalar = format!(
        "{}null{}",
        "[".repeat(MAX_JSON_DEPTH),
        "]".repeat(MAX_JSON_DEPTH)
    );
    let depth_64_obj = format!(
        "{}null{}",
        r#"{"a":"#.repeat(MAX_JSON_DEPTH),
        "}".repeat(MAX_JSON_DEPTH)
    );
    let depth_65_obj = format!(
        "{}{{}}{}",
        r#"{"a":"#.repeat(MAX_JSON_DEPTH),
        "}".repeat(MAX_JSON_DEPTH)
    );
    assert!(validate_single_json_value_no_alloc(depth_64.as_bytes()).is_ok());
    assert!(validate_single_json_value_no_alloc(depth_64_scalar.as_bytes()).is_ok());
    assert!(validate_single_json_value_no_alloc(depth_64_obj.as_bytes()).is_ok());
    assert!(validate_single_json_value_no_alloc(depth_65.as_bytes()).is_err());
    assert!(validate_single_json_value_no_alloc(depth_65_obj.as_bytes()).is_err());
    for bad in [
        &b""[..],
        b"{}{}",
        b"[1,]",
        b"[}",
        b"{]",
        b"[1}",
        b"{\"a\":1]",
        b"{\"a\":[1,{\"b\":2]}",
        b"01",
        b"\"unterminated",
        b"\"\\uD800\"",
        b"\"\\uDC00\"",
        b"\"\\uD800\\u0041\"",
        b"\"\x01\"",
        b"{\"a\":1,}",
        b"1.",
        b"1e+",
    ] {
        assert!(
            validate_single_json_value_no_alloc(bad).is_err(),
            "invalid JSON should be rejected: {:?}",
            String::from_utf8_lossy(bad)
        );
    }

    // 5. Failed `IoMode::Json` omits `"value"` on the wire and matches byte-for-byte.
    let failed_blob = encode(Format::Json, false, b"", raw_err);
    let mut failed_detail = base_detail();
    failed_detail.state = ExecutionState::Failed;
    let wire = serialize_detail_with_payload(
        &failed_detail,
        &failed_blob,
        json_spec,
        ExecutionState::Failed,
    )?;
    assert_eq!(
        wire.capacity(),
        wire.len(),
        "failed json buffer must not reallocate"
    );
    let expected_failed_payload = StoredResult::JsonValueAndStderr {
        value: None,
        stderr: String::from_utf8_lossy(raw_err).into_owned(),
    };
    let expected_suffix = format!(
        ",\"payload\":{}}}",
        serde_json::to_string(&expected_failed_payload)?
    );
    assert!(
        wire.ends_with(expected_suffix.as_bytes()),
        "failed json payload must match serde_json byte-for-byte"
    );
    let parsed: ExecutionDetail = serde_json::from_slice(&wire)?;
    assert_eq!(parsed.payload, Some(expected_failed_payload));
    Ok(())
}
