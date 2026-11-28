use std::collections::BTreeMap;

use efferian_protocol::{
    ExecutionState, OutputDiscardedReason, StoredResult, UpstreamMcpResult, error_codes,
};
use http::StatusCode;
use rmcp::{
    ErrorData,
    model::{CallToolResult, ContentBlock, MetaObject},
};
use serde_json::{Value, json};

use crate::execution::state::{ExecutionDetail, ResultAccess, SafeExecutionSummary};
use crate::http::ApiError;

use super::{ToolFailure, internal};

const PREVIEW_BYTES: usize = 64 * 1024;
const SHORT_STREAM_BYTES: usize = PREVIEW_BYTES / 2;
const TRUNCATED: &str = "\n[OUTPUT TRUNCATED]\n";
const RAM_CAP_BANNER: &str = "[OUTPUT OMITTED: node RAM cap exceeded while offline]";

#[derive(Clone, Copy)]
pub(super) enum Operation {
    Invoke { replayed: bool },
    Get,
}

pub(super) fn structured(payload: Value, is_error: bool) -> CallToolResult {
    let mut result = CallToolResult::success(vec![ContentBlock::text(payload.to_string())]);
    result.structured_content = Some(payload);
    result.is_error = Some(is_error);
    result
}

pub(super) fn tool_error(error: ApiError, handle: &str) -> Result<CallToolResult, ErrorData> {
    if error.status() == StatusCode::INTERNAL_SERVER_ERROR {
        return Err(internal());
    }
    let code = error.code();
    let mut fields = error.into_tool_fields();
    if matches!(
        code,
        error_codes::AMBIGUOUS_TARGET | error_codes::TARGET_REQUIRED
    ) {
        if code == error_codes::AMBIGUOUS_TARGET {
            fields.insert("code".into(), "target_ambiguous".into());
        }
        target_hint(&mut fields, handle);
    }
    Ok(structured(json!(fields), true))
}

fn target_hint(fields: &mut BTreeMap<String, Value>, handle: &str) {
    let Some(Value::Array(targets)) = fields.get_mut("available_targets") else {
        return;
    };
    targets.sort_unstable_by(|a, b| a.as_str().cmp(&b.as_str()));
    if let Some(target) = targets.first().and_then(Value::as_str) {
        let hint =
            format!("Call efferian_invoke(handle='{handle}', target='{target}', arguments=...)");
        fields.insert("hint".into(), hint.into());
    }
}

pub(super) fn execution(
    detail: ExecutionDetail,
    now_ms: i64,
    operation: Operation,
) -> Result<CallToolResult, ToolFailure> {
    let fields = detail.fields;
    let id = fields.execution_id;
    let state = fields.state;
    if !state.is_terminal() {
        let elapsed_ms = now_ms
            .saturating_sub(fields.started_at_ms.unwrap_or(fields.created_at_ms))
            .max(0);
        return Ok(structured(
            json!({
                "execution_id": id, "state": state, "elapsed_ms": elapsed_ms,
                "hint": format!("Still running; call efferian_execution_get(execution_id={id}) to wait. Do not re-invoke.")
            }),
            false,
        ));
    }

    let mut payload = json!({
        "execution_id": id, "state": state, "result_access": detail.result_access,
    });
    let summary = SafeExecutionSummary::from(detail.summary);
    let http_response = summary
        .http_status
        .is_some_and(|code| (100..=599).contains(&code));
    let get = matches!(operation, Operation::Get);
    let replay_without_result = matches!(operation, Operation::Invoke { replayed: true })
        && matches!(
            detail.result_access,
            ResultAccess::Denied | ResultAccess::Expired
        );
    let is_error = !get
        && !replay_without_result
        && (state != ExecutionState::Succeeded
            || (!http_response && summary.exit_code.unwrap_or(0) != 0));
    let summary_fields = serde_json::to_value(&summary).map_err(|_| internal())?;
    if let (Some(payload), Value::Object(summary_fields)) =
        (payload.as_object_mut(), summary_fields)
    {
        payload.extend(summary_fields);
    }
    let result = match detail.result {
        Some(StoredResult::UpstreamMcp { result })
            if detail.result_access == ResultAccess::Available =>
        {
            return upstream(result, id, payload, operation);
        }
        other => other,
    };
    if fields.executor_kind == efferian_protocol::ExecutorKind::Node {
        let mut output = String::new();
        let mut truncated = fields.result_truncated;
        if summary.output_discarded_reason == Some(OutputDiscardedReason::RamCap) {
            output.push('\n');
            output.push_str(RAM_CAP_BANNER);
        }
        if let Some(StoredResult::Managed { stdout, stderr, .. }) = result
            && detail.result_access == ResultAccess::Available
        {
            let (out, err) = stream_budgets(stdout.len(), stderr.len());
            truncated |= append_preview(&mut output, "stdout", &stdout, out);
            truncated |= append_preview(&mut output, "stderr", &stderr, err);
        }
        payload["truncated"] = truncated.into();
        let mut result = structured(payload, is_error);
        if !output.is_empty()
            && let Some(payload) = &result.structured_content
        {
            result.content[0] = ContentBlock::text(format!("{payload}{output}"));
        }
        return Ok(result);
    }

    Ok(structured(payload, is_error))
}

fn upstream(
    result: UpstreamMcpResult,
    id: efferian_protocol::ExecutionId,
    mut payload: Value,
    operation: Operation,
) -> Result<CallToolResult, ToolFailure> {
    let mut content: Vec<ContentBlock> = result
        .content
        .into_iter()
        .map(|value| serde_json::from_value(value).map_err(|_| internal()))
        .collect::<Result<_, _>>()?;
    match operation {
        Operation::Invoke { .. } => {
            let mut output = CallToolResult::success(content);
            output.structured_content = result.structured_content;
            output.is_error = result.is_error;
            let mut meta = result.meta.unwrap_or_default();
            meta.insert("efferian/execution_id".into(), id.to_string().into());
            output.meta = Some(MetaObject(meta.into_iter().collect()));
            Ok(output)
        }
        Operation::Get => {
            content.insert(0, ContentBlock::text(payload.to_string()));
            payload["upstream_is_error"] = result.is_error.unwrap_or_default().into();
            if let Some(value) = result.structured_content {
                payload["upstream_structured_content"] = value;
            }
            if let Some(meta) = result.meta {
                payload["upstream_meta"] = json!(meta);
            }
            let mut output = CallToolResult::success(content);
            output.structured_content = Some(payload);
            Ok(output)
        }
    }
}

fn stream_budgets(stdout: usize, stderr: usize) -> (usize, usize) {
    if stdout <= SHORT_STREAM_BYTES {
        (stdout, PREVIEW_BYTES - stdout)
    } else if stderr <= SHORT_STREAM_BYTES {
        (PREVIEW_BYTES - stderr, stderr)
    } else {
        (SHORT_STREAM_BYTES, SHORT_STREAM_BYTES)
    }
}

fn append_preview(output: &mut String, label: &str, value: &str, budget: usize) -> bool {
    if value.is_empty() {
        return false;
    }
    output.push('\n');
    output.push_str(label);
    output.push_str(":\n");
    if value.len() <= budget {
        output.push_str(value);
        return false;
    }
    let usable = budget.saturating_sub(TRUNCATED.len());
    let head = value.floor_char_boundary(usable / 2);
    let tail = value.ceil_char_boundary(value.len() - (usable - usable / 2));
    output.push_str(&value[..head]);
    output.push_str(TRUNCATED);
    output.push_str(&value[tail..]);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution::state::ExecutionFields;
    use efferian_protocol::{
        ExecutionId, ExecutionSummary, ExecutorKind, InvokeKind, NodeId, PrincipalId, ProfileId,
        RequestId, ToolId,
    };

    fn managed(
        summary: ExecutionSummary,
        access: ResultAccess,
        result: Option<StoredResult>,
    ) -> ExecutionDetail {
        ExecutionDetail {
            fields: ExecutionFields {
                execution_id: ExecutionId::new(),
                request_id: RequestId::new(),
                invoke_kind: InvokeKind::Profile,
                state: ExecutionState::Succeeded,
                caller_principal_id: PrincipalId::new_user(),
                profile_id: Some(ProfileId::new()),
                profile_version: Some(1),
                tool_id: ToolId::new(),
                tool_version: 1,
                public_name: "fixture".to_owned(),
                executor_kind: ExecutorKind::Node,
                node_id: Some(NodeId::new()),
                upstream_id: None,
                result_truncated: false,
                result_expired: false,
                cancel_requested_at_ms: None,
                created_at_ms: 0,
                started_at_ms: Some(100),
                finished_at_ms: Some(200),
            },
            summary,
            result_access: access,
            result,
        }
    }

    #[test]
    fn managed_http_status_and_process_exit_have_distinct_invocation_semantics()
    -> crate::test_support::TestResult {
        let invoke = Operation::Invoke { replayed: false };
        for status in [200, 404, 500] {
            let summary = ExecutionSummary {
                http_status: Some(status),
                ..Default::default()
            };
            let outcome = execution(managed(summary, ResultAccess::Available, None), 200, invoke)
                .map_err(|_| "failed to format managed HTTP result")?;
            assert_eq!(outcome.is_error, Some(false));
            assert_eq!(
                outcome.structured_content.ok_or("missing HTTP metadata")?["http_status"],
                status
            );
        }
        let summary = ExecutionSummary {
            exit_code: Some(42),
            ..Default::default()
        };
        for (operation, is_error) in [(invoke, true), (Operation::Get, false)] {
            let outcome = execution(
                managed(summary.clone(), ResultAccess::Available, None),
                200,
                operation,
            )
            .map_err(|_| "failed to format managed exit status")?;
            assert_eq!(outcome.is_error, Some(is_error));
        }
        Ok(())
    }

    #[test]
    fn managed_preview_preserves_unicode_head_and_tail_and_reports_ram_cap()
    -> crate::test_support::TestResult {
        let stream = format!("head{}tail", "€".repeat(PREVIEW_BYTES));
        let stderr = "short stderr";
        let (out_budget, err_budget) = stream_budgets(stream.len(), stderr.len());
        let mut text = String::new();
        assert!(append_preview(&mut text, "stdout", &stream, out_budget));
        assert!(!append_preview(&mut text, "stderr", stderr, err_budget));
        assert!(text.contains("head€") && text.contains("€tail") && text.contains(stderr));
        assert!(text.contains(TRUNCATED));
        assert!(text.len() <= PREVIEW_BYTES + "\nstdout:\n\nstderr:\n".len());
        for operation in [Operation::Invoke { replayed: false }, Operation::Get] {
            let summary = ExecutionSummary {
                output_discarded_reason: Some(OutputDiscardedReason::RamCap),
                ..Default::default()
            };
            let output = execution(managed(summary, ResultAccess::Denied, None), 200, operation)
                .map_err(|_| "failed to format discarded output")?;
            let wire = serde_json::to_string(&output)?;
            assert!(wire.contains(RAM_CAP_BANNER));
            let metadata = output
                .structured_content
                .ok_or("missing safe result metadata")?;
            assert_eq!(metadata["output_discarded_reason"], "ram_cap");
            assert!(metadata.get("stdout").is_none() && metadata.get("stderr").is_none());
        }
        Ok(())
    }
}
