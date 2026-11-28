use efferian_protocol::HubId;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HubHealth {
    pub status: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HubInfo {
    pub hub_id: HubId,
    pub version: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AdminStatus {
    #[serde(flatten)]
    pub storage: StorageStatus,
    pub gc_error_count: u64,
    pub online_nodes_count: usize,
    pub upstream_pool_connections: usize,
    pub active_upstream_executions: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct StorageStatus {
    pub page_count: u32,
    pub freelist_count: u32,
    pub max_page_count: u32,
    pub used_percent: u32,
    pub storage_pressure: StoragePressure,
    pub events_head_seq: i64,
    pub events_pruned_through_seq: i64,
    pub active_waiters_count: usize,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StoragePressure {
    Normal,
    Soft,
    Hard,
}

/// The result of fetching the Hub's OpenAPI document, optionally with a known ETag.
#[derive(Clone, Debug)]
pub enum OpenApiResponse {
    Document {
        etag: Option<String>,
        document: Value,
    },
    NotModified {
        etag: Option<String>,
    },
}
