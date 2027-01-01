use efferian_protocol::{HistoryId, HubId, HubMode};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HubHealth {
    pub status: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HubInfo {
    pub hub_id: HubId,
    pub history_id: HistoryId,
    pub contract_version: u32,
    #[serde(deserialize_with = "hub_version")]
    pub version: String,
}

fn hub_version<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let version = String::deserialize(deserializer)?;
    if version.is_empty() {
        return Err(serde::de::Error::custom("empty Hub version"));
    }
    Ok(version)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AdminStatus {
    pub hub_id: HubId,
    pub history_id: HistoryId,
    pub mode: HubMode,
    #[serde(deserialize_with = "efferian_protocol::deserialize_nonneg_i64")]
    pub access_revision: u64,
    pub history_floor_seq: i64,
    #[serde(flatten)]
    pub storage: StorageStatus,
    #[serde(deserialize_with = "efferian_protocol::deserialize_nonneg_i64")]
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
