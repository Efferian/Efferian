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
) -> TestResult<Receipt> {
    let frame = encode_execute_res_frame(7, metadata, stdout, stderr)?;
    match decode_bridge_frame(&frame, BridgeReceiver::Hub)?.message {
        BridgeMessage::ExecuteRes(payload) => Ok(Receipt(payload)),
        _ => Err("expected a receipt".into()),
    }
}

#[tokio::test]
async fn json_requires_one_complete_value_before_sealing() -> TestResult {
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
            prepare_result(receipt, Some(output)).await,
            Err(InvalidPayload)
        ));
    }
    let diagnostic = frame(&success(), Some(b"0"), Some(b"12345"))?;
    assert!(matches!(
        prepare_result(diagnostic, Some(output)).await,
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
        let body = prepare_result(receipt, Some(output))
            .await?
            .ok_or("missing value")?;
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

#[tokio::test]
async fn failed_json_retains_only_diagnostics_and_lost_json_retains_no_bytes() -> TestResult {
    let output = command(IoMode::Json, 32);
    let mut error = success();
    error.state = TerminalExecutionState::Failed;
    error.error_code = Some(code::INVALID_OUTPUT.into());
    for bytes in [&b"null"[..], b"partial", b""] {
        let receipt = frame(&error, Some(bytes), Some(b"stderr"))?;
        assert!(matches!(
            prepare_result(receipt, Some(output)).await,
            Err(InvalidPayload)
        ));
    }
    let receipt = frame(&error, None, Some(b"stderr"))?;
    let body = prepare_result(receipt, Some(output))
        .await?
        .ok_or("missing stderr")?;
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
    assert!(prepare_result(receipt, Some(output)).await?.is_none());
    lost.exit_code = Some(3);
    let receipt = frame(&lost, None, None)?;
    assert!(matches!(
        prepare_result(receipt, Some(output)).await,
        Err(InvalidPayload)
    ));
    Ok(())
}

#[tokio::test]
async fn revision_constrains_status_codes_streams_and_loss_reasons() -> TestResult {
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
        let body = prepare_result(receipt, Some(output))
            .await?
            .ok_or("missing HTTP body")?;
        assert_eq!(
            decode(&body, output, result.state.into())?,
            StoredResult::Http { body: "123".into() }
        );
        let receipt = frame(&result, Some(b"123"), None)?;
        assert!(matches!(
            prepare_result(receipt, Some(command(IoMode::Text, 8))).await,
            Err(InvalidPayload)
        ));

        result.body_truncation_reason = Some(BodyTruncationReason::BodyLimit);
        let receipt = frame(&result, Some(b"123"), None)?;
        assert!(matches!(
            prepare_result(receipt, Some(output)).await,
            Err(InvalidPayload)
        ));
        let receipt = frame(&result, Some(b"1234"), None)?;
        assert!(prepare_result(receipt, Some(output)).await?.is_some());
        result.state = if succeeded {
            TerminalExecutionState::Failed
        } else {
            TerminalExecutionState::Succeeded
        };
        result.error_code = succeeded.then(|| code::HTTP_STATUS.to_owned());
        let receipt = frame(&result, Some(b"1234"), None)?;
        assert!(matches!(
            prepare_result(receipt, Some(output)).await,
            Err(InvalidPayload)
        ));
    }
    let receipt = frame(&success(), None, None)?;
    assert!(matches!(
        prepare_result(receipt, Some(output)).await,
        Err(InvalidPayload)
    ));
    Ok(())
}

#[tokio::test]
async fn text_counts_raw_bytes_and_decodes_streams_separately() -> TestResult {
    let output = command(IoMode::Text, 6);
    let receipt = frame(&success(), Some(&[0xf0]), Some(&[0x9f, 0x88, 0x80]))?;
    let body = prepare_result(receipt, Some(output))
        .await?
        .ok_or("missing text")?;
    assert_eq!(
        decode(&body, output, ExecutionState::Succeeded)?,
        StoredResult::TextStreams {
            stdout: "�".into(),
            stderr: "���".into(),
        }
    );
    let receipt = frame(&success(), Some(&[0xf0]), Some(&[0x9f, 0x88, 0x80]))?;
    assert!(matches!(
        prepare_result(receipt, Some(command(IoMode::Text, 5))).await,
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
    Ok(())
}

#[tokio::test]
async fn maximum_raw_streams_fit_the_work_batch_and_escaped_api_response() -> TestResult {
    use crate::vault::VaultKeys;
    use efferian_protocol::HubId;

    let output = command(IoMode::Text, MAX_OUTPUT_BYTES);
    let bytes = vec![0; MAX_OUTPUT_BYTES as usize / 2];
    let metadata = success();
    let receipt = frame(&metadata, Some(&bytes), Some(&bytes))?;
    let body = prepare_result(receipt, Some(output))
        .await?
        .ok_or("missing output")?;
    assert_eq!(body.len(), MAX_OUTPUT_BYTES as usize + 11);
    let vault = Arc::new(VaultKeys::derive(Zeroizing::new([2; 32]))?.bind_hub(HubId::new()));
    let aad = ExecutionAad {
        execution_id: metadata.execution_id,
        caller_principal_id: metadata.request_key.caller_principal_id,
    };
    let sealed = vault.seal_execution_async(aad, body).await?;
    let opened = vault.open_execution_async(aad, sealed.clone()).await?;
    let result = decode_result(opened, output, ExecutionState::Succeeded).await?;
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
async fn empty_text_and_http_body_are_valid_but_a_successful_json_value_is_required() -> TestResult
{
    let output = command(IoMode::Text, 0);
    let receipt = frame(&success(), None, None)?;
    assert!(prepare_result(receipt, Some(output)).await?.is_none());
    let receipt = frame(&success(), None, None)?;
    assert!(matches!(
        prepare_result(receipt, Some(command(IoMode::Json, 1))).await,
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
    assert!(prepare_result(receipt, Some(output)).await?.is_none());
    result.stdout_truncated = true;
    result.truncated = true;
    result.body_truncation_reason = Some(BodyTruncationReason::BodyLimit);
    let receipt = frame(&result, None, None)?;
    assert!(prepare_result(receipt, Some(output)).await?.is_none());
    Ok(())
}

#[tokio::test]
async fn active_receipts_accept_only_codes_matching_kind_and_evidence() -> TestResult {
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
        let metadata = ExecuteResPayload {
            state,
            effect_may_have_occurred: effect,
            exit_code: exit,
            error_code: code.map(str::to_owned),
            ..success()
        };
        for (output, expected) in [(json, process), (http, web)] {
            let receipt = frame(&metadata, None, None)?;
            assert_eq!(
                prepare_result(receipt, Some(output)).await.is_ok(),
                expected,
                "{state:?} {code:?}"
            );
        }
        // Already settled executions use only global wire checks.
        assert!(
            prepare_result(frame(&metadata, None, None)?, None)
                .await?
                .is_none()
        );
    }
    Ok(())
}
