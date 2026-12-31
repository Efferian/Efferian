use std::collections::BTreeMap;

use serde_json::Value;

use crate::{TraceId, wire::wire_struct};

pub const PROBLEM_JSON_MEDIA_TYPE: &str = "application/problem+json";

wire_struct! {
    []
    /// RFC 9457 response emitted by Efferian. Readers ignore unknown top-level extensions.
    #[derive(Clone, Debug, PartialEq)]
    pub struct ProblemDetails {
        #[serde(rename = "type")]
        pub problem_type: String,
        pub title: String,
        pub status: u16,
        pub code: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub detail: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub instance: Option<String>,
        pub retryable: bool,
        pub trace_id: TraceId,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        pub extensions: BTreeMap<String, Value>,
    }
}

impl ProblemDetails {
    pub fn new(
        status: u16,
        code: impl Into<String>,
        title: impl Into<String>,
        retryable: bool,
        trace_id: TraceId,
    ) -> Self {
        let code = code.into();
        Self {
            problem_type: format!("urn:efferian:problem:{code}"),
            title: title.into(),
            status,
            code,
            detail: None,
            instance: None,
            retryable,
            trace_id,
            extensions: BTreeMap::new(),
        }
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    pub fn with_instance(mut self, instance: impl Into<String>) -> Self {
        self.instance = Some(instance.into());
        self
    }

    pub fn with_extension(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        self.extensions.insert(key.into(), value.into());
        self
    }
}

pub mod error_codes {
    pub const UNAUTHENTICATED: &str = "unauthenticated";
    pub const FORBIDDEN: &str = "forbidden";
    pub const ADMIN_HUMAN_REQUIRED: &str = "admin_human_required";
    pub const TOKEN_NARROWED: &str = "token_narrowed";
    pub const TOKEN_AMPLIFICATION: &str = "token_amplification";
    pub const NODE_TAG_NOT_ALLOWED: &str = "node_tag_not_allowed";
    pub const ACCOUNT_NOT_BOUND: &str = "account_not_bound";
    pub const PRINCIPAL_DISABLED: &str = "principal_disabled";
    pub const OWNER_DISABLED: &str = "owner_disabled";
    pub const MANAGED_BY_DISABLED: &str = "managed_by_disabled";

    pub const NOT_FOUND: &str = "not_found";
    pub const TOOL_NOT_FOUND: &str = "tool_not_found";
    pub const ACCOUNT_NOT_FOUND: &str = "account_not_found";
    pub const TOOL_DISABLED: &str = "tool_disabled";
    pub const RESOURCE_IN_USE: &str = "resource_in_use";
    pub const NODE_NAME_IN_USE: &str = "node_name_in_use";
    pub const NODE_REVOKED: &str = "node_revoked";
    pub const HUB_IDENTITY_MISMATCH: &str = "hub_identity_mismatch";
    pub const HISTORY_CHANGED: &str = "history_changed";
    pub const ENROLLMENT_TARGET_MISMATCH: &str = "enrollment_target_mismatch";
    pub const INCOMPATIBLE_CONTRACT: &str = "incompatible_contract";
    pub const ADMISSION_CLOSED: &str = "admission_closed";
    pub const EDITION_CHANGED: &str = "edition_changed";
    pub const TARGET_AMBIGUOUS: &str = "target_ambiguous";
    pub const HISTORY_RESTORED: &str = "history_restored";
    pub const RECONCILIATION_REQUIRED: &str = "reconciliation_required";
    pub const INVALID_OUTPUT: &str = "invalid_output";
    pub const INPUT_DELIVERY_FAILED: &str = "input_delivery_failed";
    pub const OUTPUT_TOO_LARGE: &str = "output_too_large";
    pub const CANCELLED: &str = "cancelled";
    pub const HTTP_STATUS: &str = "http_status";
    pub const UPSTREAM_TOOL_ERROR: &str = "upstream_tool_error";
    pub const LAST_ADMIN: &str = "last_admin";
    pub const QUOTA_EXCEEDED: &str = "quota_exceeded";

    pub const INVALID_INPUT: &str = "invalid_input";
    pub const INVALID_ARGUMENTS: &str = "invalid_arguments";
    pub const TARGET_REQUIRED: &str = "target_required";
    pub const REQUEST_ID_CONFLICT: &str = "request_id_conflict";
    pub const REVISION_CONFLICT: &str = "revision_conflict";
    pub const REQUEST_ID_EXPIRED: &str = "request_id_expired";
    pub const NODE_OFFLINE: &str = "node_offline";
    pub const NODE_BUSY: &str = "node_busy";
    pub const UPSTREAM_BUSY: &str = "upstream_busy";
    pub const UPSTREAM_AUTH_FAILED: &str = "upstream_auth_failed";
    pub const UPSTREAM_TIMEOUT: &str = "upstream_timeout";
    pub const UPSTREAM_INVALID_RESPONSE: &str = "upstream_invalid_response";
    pub const UPSTREAM_UNAVAILABLE: &str = "upstream_unavailable";
    pub const UPSTREAM_DISCONNECTED: &str = "upstream_disconnected";
    pub const RESULT_STORAGE_FAILED: &str = "result_storage_failed";
    pub const NODE_WS_BACKPRESSURE: &str = "node_ws_backpressure";
    pub const NODE_DISCONNECTED_BEFORE_DISPATCH: &str = "node_disconnected_before_dispatch";
    pub const NODE_EXECUTION_LOST: &str = "node_execution_lost";
    pub const NODE_INVALID_REQUEST: &str = "node_invalid_request";
    pub const NODE_POLICY_DENIED: &str = "node_policy_denied";
    pub const NODE_STORAGE_PRESSURE: &str = "node_storage_pressure";
    pub const NODE_STORAGE_ERROR: &str = "node_storage_error";
    pub const NODE_SPAWN_FAILED: &str = "node_spawn_failed";
    pub const NODE_PROCESS_SIGNALED: &str = "node_process_signaled";
    pub const NODE_PROCESS_CLEANUP_FAILED: &str = "node_process_cleanup_failed";
    pub const NODE_EGRESS_DENIED: &str = "node_egress_denied";
    pub const NODE_HTTP_CONNECT_FAILED: &str = "node_http_connect_failed";
    pub const NODE_HTTP_REQUEST_FAILED: &str = "node_http_request_failed";
    pub const NODE_SHUTTING_DOWN: &str = "node_shutting_down";
    pub const NODE_RESTARTED: &str = "node_restarted";
    pub const DEADLINE_EXCEEDED: &str = "deadline_exceeded";
    pub const HUB_RESTARTED: &str = "hub_restarted";
    pub const HUB_SHUTTING_DOWN: &str = "hub_shutting_down";
    pub const OVERLOADED: &str = "overloaded";
    pub const STORAGE_PRESSURE: &str = "storage_pressure";
    pub const RESYNC_REQUIRED: &str = "resync_required";
    pub const BODY_TOO_LARGE: &str = "body_too_large";
    pub const METHOD_NOT_ALLOWED: &str = "method_not_allowed";
    pub const UNSUPPORTED_MEDIA_TYPE: &str = "unsupported_media_type";
    pub const REQUEST_TIMEOUT: &str = "request_timeout";
    pub const INTERNAL_ERROR: &str = "internal_error";
}
