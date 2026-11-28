use std::collections::BTreeMap;

use efferian_protocol::{
    mcp_headers, validate_http_tool_header_name, validate_upstream_mcp_auth_header_name,
    validate_upstream_mcp_header_name,
};
use serde_json::{Map, Value, json};

#[test]
fn projects_only_present_primitives_from_nested_properties()
-> Result<(), Box<dyn std::error::Error>> {
    let schema = json!({
        "type":"object",
        "properties": {
            "nested":{"type":"object","properties":{
                "tenant":{"type":"string","x-mcp-header":"Tenant"},
                "attempt":{"type":"integer","x-mcp-header":"Attempt"},
                "reuse":{"type":"boolean","x-mcp-header":"Reuse"}
            }},
            "text":{"type":"string","x-mcp-header":"Text"},
            "omitted":{"type":"string","x-mcp-header":"Omitted"}
        },
        "default":{"x-mcp-header":"literal data"}
    });
    let arguments: Map<String, Value> = serde_json::from_value(json!({
        "nested":{"tenant":"π ","attempt":2,"reuse":false},
        "text":"=?base64?not-an-encoding?="
    }))?;
    let headers: BTreeMap<_, _> = mcp_headers::project(&schema, &arguments)?
        .into_iter()
        .collect();
    assert_eq!(headers["Mcp-Param-Attempt"], "2");
    assert_eq!(headers["Mcp-Param-Reuse"], "false");
    assert_eq!(headers["Mcp-Param-Tenant"], "=?base64?z4Ag?=");
    assert!(headers["Mcp-Param-Text"].starts_with("=?base64?PT9iYXNlNjQ"));
    assert_eq!(headers.len(), 4);
    Ok(())
}

#[test]
fn rejects_ambiguous_annotations_and_transport_headers() {
    for schema in [
        json!({"x-mcp-header":"Root"}),
        json!({"items":{"type":"string","x-mcp-header":"OffChain"}}),
        json!({"properties":{"nested":{"type":"number","x-mcp-header":"Number"}}}),
        json!({"properties":{
            "a":{"type":"string","x-mcp-header":"Duplicate"},
            "b":{"type":"string","x-mcp-header":"duplicate"}
        }}),
        json!({"properties":{"nested":{"type":"string","x-mcp-header":"bad header"}}}),
    ] {
        assert!(mcp_headers::validate(&schema).is_err(), "{schema}");
    }
    for name in [
        "Accept",
        "Content-Type",
        "mcP-param-Tenant",
        "mcp-Session-ID",
        "Last-Event-ID",
    ] {
        assert!(validate_upstream_mcp_header_name(name).is_err(), "{name}");
        assert!(
            validate_upstream_mcp_auth_header_name(name).is_err(),
            "{name}"
        );
    }
    assert!(validate_http_tool_header_name("Content-Type").is_ok());
    assert!(validate_http_tool_header_name("Accept").is_ok());
    assert!(validate_upstream_mcp_auth_header_name("Authorization").is_ok());
}
