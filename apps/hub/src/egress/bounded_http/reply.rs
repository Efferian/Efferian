//! Validate the provider's JSON before rmcp can reinterpret a result or
//! remove a method. Only the canonical contracts are retained across pages.

use std::sync::Arc;

use bytes::Bytes;
use efferian_protocol::{
    DiscoveredUpstreamTool, MAX_DISCOVERED_BYTES, MAX_DISCOVERED_TOOLS, MAX_JSON_DEPTH,
    deserialize_strict_json_with_depth, first_lossy_json_number_offset, sha256_hex,
};
use rmcp::model::{
    DiscoverResult, ListToolsResult, ProtocolVersion, RequestId, ServerJsonRpcMessage, ServerResult,
};
use serde_json::Value;

use super::{ApiError, ApiResult, BoundedHttpClient, Expected, discovery::Catalog, invalid};
use crate::http::JSON_OFFLOAD_BYTES;

const MAX_CURSOR_BYTES: usize = 4 * 1024;

pub(super) struct PageCheck {
    pub names: Vec<String>,
    pub cursor_digest: Option<String>,
}

pub(super) struct Reply {
    pub message: ServerJsonRpcMessage,
    pub page: Option<PageCheck>,
}

pub(super) enum Frame {
    Notification,
    Response(Box<Reply>),
}

impl BoundedHttpClient {
    pub(super) async fn decode(
        &self,
        raw: Bytes,
        id: &RequestId,
        expected: Expected,
    ) -> ApiResult<Frame> {
        let cumulative = self.scan.record_decoded_bytes(raw.len());
        let catalog_bytes = match expected {
            Expected::Discover => 0,
            Expected::List => self.scan.catalog_bytes(),
        };
        let offload = cumulative >= JSON_OFFLOAD_BYTES || catalog_bytes >= JSON_OFFLOAD_BYTES;
        if !offload {
            let mut catalog = match expected {
                Expected::Discover => None,
                Expected::List => Some(self.scan.take_catalog()?),
            };
            let result = decode(&raw, id, catalog.as_mut());
            if let Some(catalog) = catalog {
                self.scan.put_catalog(catalog);
            }
            return result;
        }
        #[cfg(test)]
        let _waiter = self.scan.track_cpu_waiter();
        let permit = self
            .scan
            .cpu
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| ApiError::internal())?;
        #[cfg(test)]
        drop(_waiter);
        let scan = Arc::clone(&self.scan);
        let worker_alive = self._worker_alive.clone();
        let id = id.clone();
        tokio::task::spawn_blocking(move || {
            // Reverse drop order frees `raw`/AST, then `scan` (under
            // `_permit`), then `_permit`, and `_worker_alive` last so
            // `worker_done.closed()` only wakes after both `Arc<Scan>` and
            // `cpu_offload` are released.
            let _worker_alive = worker_alive;
            let _permit = permit;
            let scan = scan;
            let raw = raw;
            let mut catalog = match expected {
                Expected::Discover => None,
                Expected::List => match scan.take_catalog() {
                    Ok(catalog) => Some(catalog),
                    Err(err) => return Err(err),
                },
            };
            let result = decode(&raw, &id, catalog.as_mut());
            drop(raw);
            if let Some(catalog) = catalog {
                scan.put_catalog(catalog);
            }
            result
        })
        .await
        .map_err(|_| ApiError::internal())?
    }
}

fn decode(raw: &[u8], id: &RequestId, catalog: Option<&mut Catalog>) -> ApiResult<Frame> {
    // RPC object, result object, tools array and tool object precede each schema.
    let mut decoder = serde_json::Deserializer::from_slice(raw);
    let Value::Object(mut object) =
        deserialize_strict_json_with_depth(&mut decoder, MAX_JSON_DEPTH + 4)
            .map_err(|_| invalid())?
    else {
        return Err(invalid());
    };
    decoder.end().map_err(|_| invalid())?;
    if first_lossy_json_number_offset(raw).is_some()
        || object.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || object.contains_key("error")
    {
        return Err(invalid());
    }
    if let Some(method) = object.get("method") {
        // A notification on an SSE response cannot replace a page or trigger
        // another refresh. This short-lived client accepts no server requests.
        if !object.contains_key("id")
            && !object.contains_key("result")
            && method
                .as_str()
                .is_some_and(|s| s.starts_with("notifications/"))
            && object.get("params").is_none_or(Value::is_object)
        {
            return Ok(Frame::Notification);
        }
        return Err(invalid());
    }
    if object.contains_key("params") || object.remove("id") != Some(id.clone().into_json_value()) {
        return Err(invalid());
    }
    let mut result = object
        .remove("result")
        .filter(Value::is_object)
        .ok_or_else(invalid)?;
    let (typed, page) = match catalog {
        None => {
            if !result.get("capabilities").is_some_and(Value::is_object) {
                return Err(invalid());
            }
            let mut hello: DiscoverResult =
                serde_json::from_value(result).map_err(|_| invalid())?;
            if !hello.result_type.is_complete() {
                return Err(invalid());
            }
            if !hello
                .supported_versions
                .contains(&ProtocolVersion::V_2026_07_28)
            {
                return Err(invalid());
            }
            // Peer info is retained and logged by rmcp. Drop arbitrary
            // provider metadata, including extension configuration and
            // unrequested protocol versions, before crossing back to Tokio.
            hello.meta = None;
            hello.instructions = None;
            hello.supported_versions = vec![ProtocolVersion::V_2026_07_28];
            let tools = hello.capabilities.tools;
            hello.capabilities = Default::default();
            hello.capabilities.tools = tools;
            (ServerResult::DiscoverResult(hello), None)
        }
        Some(catalog) => {
            let names = project(&mut result, catalog)?;
            let mut list: ListToolsResult =
                serde_json::from_value(result).map_err(|_| invalid())?;
            let cursor_digest = list
                .next_cursor
                .as_deref()
                .map(|cursor| sha256_hex(cursor.as_bytes()));
            if cursor_digest.is_none() {
                // Finalize the JSON array and free deduplication keys off Tokio.
                catalog.json.push(']');
                catalog.seen.clear();
                catalog.closed = true;
            }
            // Drop unneeded provider metadata before crossing back to the worker.
            list.meta = None;
            for tool in &mut list.tools {
                let name = std::mem::take(&mut tool.name);
                *tool = Default::default();
                tool.name = name;
            }
            (
                ServerResult::ListToolsResult(list),
                Some(PageCheck {
                    names,
                    cursor_digest,
                }),
            )
        }
    };
    Ok(Frame::Response(Box::new(Reply {
        message: ServerJsonRpcMessage::response(typed, id.clone()),
        page,
    })))
}

fn project(result: &mut Value, catalog: &mut Catalog) -> ApiResult<Vec<String>> {
    if catalog.closed
        || result.get("resultType").is_some_and(|v| v != "complete")
        || result
            .get("nextCursor")
            .is_some_and(|v| v.as_str().is_none_or(|s| s.len() > MAX_CURSOR_BYTES))
    {
        return Err(invalid());
    }
    let tools = result
        .get_mut("tools")
        .and_then(Value::as_array_mut)
        .ok_or_else(invalid)?;
    if tools.len() > MAX_DISCOVERED_TOOLS - catalog.seen.len() {
        return Err(invalid());
    }
    let mut names = Vec::with_capacity(tools.len());
    for tool in tools {
        let tool = tool.as_object_mut().ok_or_else(invalid)?;
        // Move the original trees into the checked contract. The SDK retains
        // input schemas for parameter headers even with caching disabled.
        // This client never calls tools, so an empty object suffices there.
        let contract = DiscoveredUpstreamTool {
            name: tool
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(invalid)?
                .to_owned(),
            description: tool
                .get("description")
                .map(|v| v.as_str().map(str::to_owned).ok_or_else(invalid))
                .transpose()?,
            input_schema: tool
                .insert("inputSchema".into(), Value::Object(Default::default()))
                .ok_or_else(invalid)?,
            output_schema: tool.remove("outputSchema"),
            annotations: tool.remove("annotations"),
        };
        contract.validate_shape().map_err(|_| invalid())?;
        let comma = !catalog.seen.is_empty();
        if !catalog.seen.insert(contract.name.clone()) {
            return Err(invalid());
        }
        let json = contract.canonical_json_string().map_err(|_| invalid())?;
        // Include the closing bracket even if the provider sends more pages.
        let additional = json.len() + usize::from(comma) + 1;
        let needed = catalog
            .json
            .len()
            .checked_add(additional)
            .ok_or_else(invalid)?;
        if needed > MAX_DISCOVERED_BYTES {
            return Err(invalid());
        }
        if needed > catalog.json.capacity() {
            let target = catalog
                .json
                .capacity()
                .saturating_mul(2)
                .max(needed)
                .min(MAX_DISCOVERED_BYTES);
            catalog
                .json
                .try_reserve_exact(target - catalog.json.len())
                .map_err(|_| ApiError::internal())?;
        }
        if comma {
            catalog.json.push(',');
        }
        let start = catalog.json.len();
        catalog.json.push_str(&json);
        let end = catalog.json.len();
        catalog
            .entries
            .push(((start, end), sha256_hex(json.as_bytes())));
        names.push(contract.name);
    }
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestResult;
    use serde_json::json;

    #[test]
    fn only_names_and_the_next_cursor_are_needed_in_the_sdk_page() -> TestResult {
        let payload = json!({
            "jsonrpc": "2.0", "id": 3,
            "result": {
                "ttlMs": 60000,
                "_meta": {"private": "x".repeat(262144)},
                "nextCursor": "next",
                "tools": [{
                    "name": "sample", "description": "help",
                    "inputSchema": {"const": vec![0; 32768]},
                    "_meta": {"private": "y".repeat(262144)}
                }]
            }
        });
        let raw = serde_json::to_vec(&payload)?;
        let mut catalog = Catalog::default();
        let Frame::Response(reply) = decode(&raw, &RequestId::Number(3), Some(&mut catalog))?
        else {
            return Err("missing reply".into());
        };
        assert!(serde_json::to_vec(&reply.message)?.len() < 256);
        let page = reply.page.as_ref().ok_or("missing page metadata")?;
        assert_eq!(page.names, ["sample"]);
        assert_eq!(
            page.cursor_digest.as_deref(),
            Some(sha256_hex(b"next").as_str())
        );
        assert!(!catalog.closed);
        assert!(catalog.json.capacity() <= MAX_DISCOVERED_BYTES);
        let tool: DiscoveredUpstreamTool = serde_json::from_str(&catalog.json[1..])?;
        assert_eq!(
            tool.input_schema,
            payload["result"]["tools"][0]["inputSchema"]
        );
        assert_eq!(tool.description.as_deref(), Some("help"));
        assert!(decode(&raw, &RequestId::Number(3), Some(&mut catalog)).is_err());

        // Final page (no nextCursor) closes the JSON array and frees `seen` inside `decode`.
        let final_page = json!({
            "jsonrpc": "2.0", "id": 4,
            "result": { "tools": [] }
        });
        let Frame::Response(final_reply) = decode(
            &serde_json::to_vec(&final_page)?,
            &RequestId::Number(4),
            Some(&mut catalog),
        )?
        else {
            return Err("missing final reply".into());
        };
        assert!(
            final_reply
                .page
                .as_ref()
                .ok_or("missing final page metadata")?
                .cursor_digest
                .is_none()
        );
        assert!(catalog.closed);
        assert!(catalog.seen.is_empty());
        assert!(catalog.json.ends_with(']'));
        assert!(
            decode(
                &serde_json::to_vec(&final_page)?,
                &RequestId::Number(5),
                Some(&mut catalog),
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn discover_reply_drops_unrequested_protocol_versions_and_rejects_incompatible_lists()
    -> TestResult {
        let mut noisy_versions: Vec<String> =
            (0..4096).map(|i| format!("2099-01-{i:04}")).collect();
        let incompatible = json!({
            "jsonrpc": "2.0", "id": 1,
            "result": {
                "supportedVersions": noisy_versions,
                "resultType": "complete",
                "capabilities": {"tools": {}},
                "ttlMs": 0,
                "cacheScope": "private"
            }
        });
        assert!(
            decode(
                &serde_json::to_vec(&incompatible)?,
                &RequestId::Number(1),
                None
            )
            .is_err()
        );

        noisy_versions.push("2026-07-28".to_owned());
        let compatible = json!({
            "jsonrpc": "2.0", "id": 1,
            "result": {
                "supportedVersions": noisy_versions,
                "resultType": "complete",
                "capabilities": {"tools": {}},
                "ttlMs": 0,
                "cacheScope": "private"
            }
        });
        let Frame::Response(reply) = decode(
            &serde_json::to_vec(&compatible)?,
            &RequestId::Number(1),
            None,
        )?
        else {
            return Err("missing reply".into());
        };
        assert!(serde_json::to_vec(&reply.message)?.len() < 256);
        let ServerJsonRpcMessage::Response(response) = reply.message else {
            return Err("expected response".into());
        };
        let ServerResult::DiscoverResult(hello) = response.result else {
            return Err("expected discover result".into());
        };
        assert_eq!(
            hello.supported_versions,
            vec![ProtocolVersion::V_2026_07_28]
        );
        Ok(())
    }
}
