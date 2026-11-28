use std::{ops::ControlFlow, sync::OnceLock};

use efferian_protocol::{
    DEFAULT_MCP_EXECUTION_GET_WAIT_MS, DiscoveryMode, ExecutionMode, MAX_WAIT_MS,
    RESERVED_CONTROL_TOOL_NAMES, validate_public_tool_name,
};
use rmcp::model::{CacheScope, ListToolsResult, Tool, ToolAnnotations};
use serde::Serialize;
use serde_json::{Value, json};

use crate::catalog::profiles::read_edition;
use crate::execution::invoke::discovery::{
    CatalogFilter, inspect_profile_tool, visit_visible_tools,
};
use crate::http::{ApiError, ApiResult, AppState};

use super::RouteContext;

const PAGE_BYTES: usize = 256 * 1024;
const SEARCH_DESCRIPTION_BYTES: usize = 512;

pub(super) async fn list(
    state: &AppState,
    route: &RouteContext,
    cursor: Option<String>,
) -> ApiResult<ListToolsResult> {
    let target = route.target;
    route
        .snapshot(state, move |conn, ctx, version| {
            let prefix = format!("{}:{version}:", target.profile_id);
            let after = cursor
                .as_deref()
                .map(|cursor| {
                    let after = cursor
                        .strip_prefix(&prefix)
                        .ok_or_else(ApiError::bad_input)?;
                    if !after.is_empty() {
                        validate_public_tool_name(after).map_err(|_| ApiError::bad_input())?;
                    }
                    Ok::<_, ApiError>(after)
                })
                .transpose()?;
            let tools = if after.is_none() {
                controls().to_vec()
            } else {
                Vec::new()
            };
            let mut page = ListToolsResult::with_all_items(tools)
                .with_ttl_ms(0)
                .with_cache_scope(CacheScope::Private);
            let mode: DiscoveryMode = conn.prepare_cached(
            "SELECT discovery_mode FROM profile_editions WHERE profile_id = ?1 AND version = ?2",
        )?.query_row(rusqlite::params![target.profile_id.to_string(), version], |row|
            crate::storage::scalar(row, 0),
        )?;
            if mode == DiscoveryMode::Search {
                return Ok(page);
            }
            let edition =
                read_edition(conn, target.profile_id, version)?.ok_or_else(ApiError::not_found)?;
            // Leave room for the continuation cursor, including the longest tool name.
            let mut bytes = serde_json::to_vec(&page)
                .map_err(|_| ApiError::internal())?
                .len()
                + 256;
            let mut last = after.unwrap_or_default().to_owned();
            visit_visible_tools(
                conn,
                ctx,
                edition,
                CatalogFilter {
                    after,
                    search: None,
                    direct_tools_with_schema: true,
                },
                |summary, schema| {
                    let mut schema = schema.ok_or_else(ApiError::internal)?;
                    strip_routing_hints(&mut schema);
                    let Value::Object(schema) = schema else {
                        return Err(ApiError::internal());
                    };
                    let mut tool = Tool::new_with_raw(
                        summary.public_name,
                        summary.description.map(Into::into),
                        schema,
                    );
                    tool.annotations = summary.annotations.map(|a| {
                        ToolAnnotations::from_raw(
                            a.title,
                            a.read_only_hint,
                            a.destructive_hint,
                            a.idempotent_hint,
                            a.open_world_hint,
                        )
                    });
                    let size = serde_json::to_vec(&tool)
                        .map_err(|_| ApiError::internal())?
                        .len()
                        + 1;
                    if bytes + size > PAGE_BYTES && !page.tools.is_empty() {
                        page.next_cursor = Some(format!("{prefix}{last}"));
                        return Ok(ControlFlow::Break(()));
                    }
                    bytes += size;
                    last = tool.name.to_string();
                    page.tools.push(tool);
                    Ok(ControlFlow::Continue(()))
                },
            )?;
            Ok(page)
        })
        .await
}

#[derive(Serialize)]
pub(super) struct SearchItem {
    handle: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    execution_mode: ExecutionMode,
}

pub(super) async fn search(
    state: &AppState,
    route: &RouteContext,
    query: Option<String>,
    limit: usize,
) -> ApiResult<Vec<SearchItem>> {
    let profile_id = route.target.profile_id;
    let query = query.map(|query| query.to_lowercase());
    route
        .snapshot(state, move |conn, ctx, version| {
            let edition =
                read_edition(conn, profile_id, version)?.ok_or_else(ApiError::not_found)?;
            let mut items = Vec::with_capacity(limit);
            visit_visible_tools(
                conn,
                ctx,
                edition,
                CatalogFilter {
                    after: None,
                    search: query.as_deref(),
                    direct_tools_with_schema: false,
                },
                |summary, _| {
                    items.push(SearchItem {
                        handle: summary.public_name,
                        description: summary.description.map(|description| {
                            if description.len() <= SEARCH_DESCRIPTION_BYTES {
                                return description;
                            }
                            let end = description
                                .floor_char_boundary(SEARCH_DESCRIPTION_BYTES - "…".len());
                            format!("{}…", &description[..end])
                        }),
                        execution_mode: summary.execution_mode,
                    });
                    Ok(if items.len() == limit {
                        ControlFlow::Break(())
                    } else {
                        ControlFlow::Continue(())
                    })
                },
            )?;
            Ok(items)
        })
        .await
}

pub(super) async fn inspect(
    state: &AppState,
    route: &RouteContext,
    handle: String,
) -> ApiResult<Value> {
    let profile_id = route.target.profile_id;
    route
        .snapshot(state, move |conn, ctx, version| {
            let edition =
                read_edition(conn, profile_id, version)?.ok_or_else(ApiError::not_found)?;
            let mut detail = inspect_profile_tool(conn, ctx, &edition, &handle)?;
            strip_routing_hints(&mut detail.input_schema);
            let mut value = serde_json::to_value(detail).map_err(|_| ApiError::internal())?;
            let fields = value.as_object_mut().ok_or_else(ApiError::internal)?;
            fields.remove("public_name");
            fields.remove("curated_featured");
            fields.insert("handle".into(), Value::String(handle));
            Ok(value)
        })
        .await
}

fn strip_routing_hints(schema: &mut Value) {
    match schema {
        Value::Object(fields) => {
            fields.remove("x-mcp-header");
            for (key, value) in fields {
                match key.as_str() {
                    "default" | "const" | "enum" | "examples" | "dependentRequired" => {}
                    "properties" | "$defs" | "definitions" | "dependencies"
                    | "dependentSchemas" | "patternProperties" => {
                        if let Some(map) = value.as_object_mut() {
                            map.values_mut().for_each(strip_routing_hints);
                        }
                    }
                    _ => strip_routing_hints(value),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(strip_routing_hints),
        _ => {}
    }
}

fn controls() -> &'static [Tool; 5] {
    static CONTROLS: OnceLock<[Tool; 5]> = OnceLock::new();
    CONTROLS.get_or_init(|| {
        let [search, inspect, invoke, get, cancel] = RESERVED_CONTROL_TOOL_NAMES;
        let read = ToolAnnotations::from_raw(None, Some(true), Some(false), Some(true), Some(false));
        [
            control(search, "Find tools visible in this profile edition.", json!({
                "type":"object", "additionalProperties":false, "properties":{
                    "query":{"type":"string"}, "limit":{"type":"integer","minimum":1,"maximum":200,"default":50}
                }
            }), read.clone()),
            control(inspect, "Read a tool's input schema and available targets.", json!({
                "type":"object", "additionalProperties":false, "required":["handle"],
                "properties":{"handle":{"type":"string"}}
            }), read.clone()),
            control(invoke, "Start a tool. If it is still running, use efferian_execution_get with the returned execution ID.", json!({
                "type":"object", "additionalProperties":false, "required":["handle"], "properties":{
                    "handle":{"type":"string"}, "arguments":{"type":"object"}, "target":{"type":"string","description":"Node name or ID"},
                    "request_id":{"type":"string","description":"Optional idempotency key supplied by the client (UUIDv7)"},
                    "wait_ms":{"type":"integer","minimum":0,"maximum":MAX_WAIT_MS}
                }
            }), ToolAnnotations::from_raw(None, Some(false), None, None, None)),
            control(get, "Wait for an execution and read its result if authorized.", json!({
                "type":"object", "additionalProperties":false, "required":["execution_id"], "properties":{
                    "execution_id":{"type":"string"}, "wait_ms":{"type":"integer","minimum":0,"maximum":MAX_WAIT_MS,"default":DEFAULT_MCP_EXECUTION_GET_WAIT_MS},
                    "sensitive":{"type":"boolean","default":true,"description":"Include the result when authorized. Use false for metadata only."}
                }
            }), read),
            control(cancel, "Request cancellation of an execution in this profile.", json!({
                "type":"object", "additionalProperties":false, "required":["execution_id"],
                "properties":{"execution_id":{"type":"string"}}
            }), ToolAnnotations::from_raw(None, Some(false), Some(false), Some(true), None)),
        ]
    })
}

fn control(
    name: &'static str,
    description: &'static str,
    schema: Value,
    annotations: ToolAnnotations,
) -> Tool {
    Tool::new(
        name,
        description,
        schema.as_object().cloned().unwrap_or_default(),
    )
    .with_annotations(annotations)
}
