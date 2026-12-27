//! Pure validators used on both sides of the Hub–Node bridge.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use serde_json::Value;
use url::Url;

use crate::{
    EgressPolicy, EgressUrlMode, ToolValidationError, ValidationError, canonicalize_ip,
    profile::RESERVED_CONTROL_TOOL_NAMES, validate_egress_url,
};

/// Parse the origin and optional path prefix of a pinned Hub. A caller allowing
/// plaintext localhost must also ensure that its DNS answers are loopback.
pub fn parse_hub_base_url(raw: &str, allow_insecure_http: bool) -> Result<Url, ValidationError> {
    let invalid = ValidationError::InvalidField("Hub base URL");
    let (scheme, location) = raw.split_once("://").ok_or(invalid)?;
    let authority = location.split('/').next().ok_or(invalid)?;
    if !(scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http"))
        || authority.is_empty()
        || authority.contains(['@', '%'])
        || location.contains("//")
        || raw.contains(['?', '#', '\\'])
        || raw.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(invalid);
    }
    let mut url = Url::parse(raw).map_err(|_| invalid)?;
    if url.host().is_none() || url.port() == Some(0) {
        return Err(invalid);
    }
    match url.scheme() {
        "https" => {}
        "http" if allow_insecure_http || hub_url_is_loopback(&url) => {}
        _ => return Err(invalid),
    }
    if url.path().ends_with('/') {
        url.path_segments_mut().map_err(|_| invalid)?.pop_if_empty();
    }
    Ok(url)
}

/// Count the certificate sections declared by a Hub trust bundle. Callers must
/// decode and load exactly this many certificates, and require at least one.
pub fn ca_certificate_count(pem: &[u8]) -> Result<usize, ValidationError> {
    let mut in_certificate = false;
    let mut boundaries = 0;
    for line in pem.split(|byte| matches!(*byte, b'\n' | b'\r')) {
        let line = line.trim_ascii();
        if line.starts_with(b"-----BEGIN ") {
            if in_certificate || line != b"-----BEGIN CERTIFICATE-----" {
                return Err(ValidationError::InvalidField("CA PEM boundaries"));
            }
            in_certificate = true;
        } else if line.starts_with(b"-----END ") {
            if !in_certificate || line != b"-----END CERTIFICATE-----" {
                return Err(ValidationError::InvalidField("CA PEM boundaries"));
            }
            in_certificate = false;
            boundaries += 1;
        }
    }
    if in_certificate {
        return Err(ValidationError::InvalidField("CA PEM boundaries"));
    }
    Ok(boundaries)
}

/// Classify the Hub host without resolving DNS.
pub fn hub_url_is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(name)) => name == "localhost",
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => canonicalize_ip(IpAddr::V6(ip)).is_loopback(),
        None => false,
    }
}

pub fn validate_http_base_url(
    raw: &str,
    policy: &EgressPolicy,
    has_account: bool,
) -> Result<Url, ValidationError> {
    let url = validate_egress_url(raw, policy, http_egress_mode(has_account))?;
    check_http_base_url(url)
}

pub(crate) fn check_http_base_url(url: Url) -> Result<Url, ValidationError> {
    if url.query().is_some() {
        return Err(ValidationError::InvalidField("HTTP base URL query"));
    }
    Ok(url)
}

pub(crate) const fn http_egress_mode(has_credentials: bool) -> EgressUrlMode {
    if has_credentials {
        EgressUrlMode::RequireHttpsByDefault
    } else {
        EgressUrlMode::Plain
    }
}

pub fn validate_http_path_segment(segment: &str) -> Result<(), ValidationError> {
    if matches!(segment, "" | "." | "..")
        || segment
            .bytes()
            .any(|b| b.is_ascii_control() || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'%' | b';'))
    {
        return Err(ValidationError::InvalidField("HTTP path segment"));
    }
    Ok(())
}

/// Add only path segments and query pairs to a validated HTTP base URL.
/// Exact `http::Uri` maximum representable byte length (`u16::MAX - 1`).
pub const MAX_HTTP_URL_BYTES: usize = 65_534;

pub fn resolve_http_url(
    base: &Url,
    dynamic_segments: &[String],
    query: &BTreeMap<String, String>,
) -> Result<Url, ValidationError> {
    let invalid = ValidationError::InvalidField("resolved HTTP URL");
    if base.query().is_some()
        || !base.username().is_empty()
        || base.password().is_some()
        || base.fragment().is_some()
    {
        return Err(invalid);
    }
    dynamic_segments
        .iter()
        .try_for_each(|segment| validate_http_path_segment(segment))?;

    let mut url = base.clone();
    if !dynamic_segments.is_empty() {
        url.path_segments_mut()
            .map_err(|()| invalid)?
            .pop_if_empty()
            .extend(dynamic_segments);
    }
    if !query.is_empty() {
        url.query_pairs_mut().extend_pairs(query);
    }

    let parsed = Url::parse(url.as_str()).map_err(|_| invalid)?;
    if parsed.as_str().len() > MAX_HTTP_URL_BYTES {
        return Err(ValidationError::InvalidField("HTTP URL length"));
    }
    if parsed.scheme() != base.scheme()
        || parsed.host() != base.host()
        || parsed.port_or_known_default() != base.port_or_known_default()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
    {
        return Err(invalid);
    }

    if dynamic_segments.is_empty() {
        if parsed.path() != base.path() {
            return Err(invalid);
        }
    } else {
        let base_path = base.path().strip_suffix('/').unwrap_or(base.path());
        let suffix = parsed
            .path()
            .strip_prefix(base_path)
            .and_then(|suffix| suffix.strip_prefix('/'))
            .ok_or(invalid)?;
        let mut actual = suffix.split('/');
        for expected in dynamic_segments {
            let segment = actual.next().ok_or(invalid)?;
            if !decoded_segment_eq(segment, expected) {
                return Err(invalid);
            }
        }
        if actual.next().is_some() {
            return Err(invalid);
        }
    }
    if parsed.query().is_some() == query.is_empty()
        || !parsed.query_pairs().eq(query
            .iter()
            .map(|(key, value)| (key.as_str().into(), value.as_str().into())))
    {
        return Err(invalid);
    }
    Ok(parsed)
}

fn decoded_segment_eq(encoded: &str, expected: &str) -> bool {
    let mut bytes = encoded.bytes();
    for expected in expected.bytes() {
        let decoded = match bytes.next() {
            Some(b'%') => match (
                bytes.next().and_then(hex_digit),
                bytes.next().and_then(hex_digit),
            ) {
                (Some(high), Some(low)) => high * 16 + low,
                _ => return false,
            },
            Some(byte) => byte,
            None => return false,
        };
        if decoded != expected {
            return false;
        }
    }
    bytes.next().is_none()
}

fn hex_digit(byte: u8) -> Option<u8> {
    char::from(byte).to_digit(16).map(|value| value as u8)
}

const TRANSPORT_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "upgrade",
];

pub fn validate_http_header_name(name: &str) -> Result<(), ValidationError> {
    if !(1..=128).contains(&name.len())
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_|~".contains(&b) || b == 0x60)
    {
        return Err(ValidationError::InvalidField("HTTP header name"));
    }
    Ok(())
}

pub(crate) fn validate_secret_header_name(name: &str) -> Result<(), ValidationError> {
    validate_http_header_name(name)?;
    if TRANSPORT_HEADERS
        .iter()
        .any(|forbidden| name.eq_ignore_ascii_case(forbidden))
    {
        return Err(ValidationError::InvalidField("reserved HTTP header"));
    }
    Ok(())
}

pub fn validate_http_tool_header_name(name: &str) -> Result<(), ValidationError> {
    validate_secret_header_name(name)?;
    if ["authorization", "proxy-authorization", "cookie"]
        .iter()
        .any(|forbidden| name.eq_ignore_ascii_case(forbidden))
    {
        return Err(ValidationError::InvalidField("reserved HTTP header"));
    }
    Ok(())
}

pub fn validate_upstream_mcp_header_name(name: &str) -> Result<(), ValidationError> {
    validate_http_tool_header_name(name)?;
    reject_mcp_transport_header(name)
}

pub fn validate_upstream_mcp_auth_header_name(name: &str) -> Result<(), ValidationError> {
    validate_secret_header_name(name)?;
    reject_mcp_transport_header(name)
}

fn reject_mcp_transport_header(name: &str) -> Result<(), ValidationError> {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("mcp-param-")
        || [
            "accept",
            "accept-encoding",
            "content-type",
            "mcp-session-id",
            "mcp-protocol-version",
            "last-event-id",
            "mcp-method",
            "mcp-name",
        ]
        .contains(&lower.as_str())
    {
        return Err(ValidationError::InvalidField("reserved MCP header"));
    }
    Ok(())
}

pub fn validate_http_header_value(value: &str) -> Result<(), ValidationError> {
    if value.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
        return Err(ValidationError::InvalidField("HTTP header value"));
    }
    Ok(())
}

pub fn validate_http_headers_no_auth_collision<V>(
    headers: &BTreeMap<String, V>,
    auth_header_name: Option<&str>,
) -> Result<(), ValidationError> {
    let mut seen = BTreeSet::new();
    if let Some(auth_header_name) = auth_header_name {
        seen.insert(auth_header_name.to_ascii_lowercase());
    }
    for name in headers.keys() {
        if !seen.insert(name.to_ascii_lowercase()) {
            return Err(ValidationError::HeaderCollision);
        }
    }
    Ok(())
}

pub fn validate_env_var_name(name: &str) -> Result<(), ValidationError> {
    const PREFIXES: &[&str] = &["LD_", "DYLD_", "BASH_FUNC_", "SSH_ASKPASS"];
    const NAMES: &[&str] = &[
        "PATH",
        "BASH_ENV",
        "ENV",
        "PROMPT_COMMAND",
        "SHELLOPTS",
        "BASHOPTS",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONSAFEPATH",
        "NODE_OPTIONS",
        "RUBYOPT",
        "PERL5OPT",
        "IFS",
        "GCONV_PATH",
        "SSH_AUTH_SOCK",
        "SSH_AGENT_PID",
    ];
    let mut bytes = name.bytes();
    if name.len() > 128
        || !bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        || !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(ValidationError::InvalidField("environment variable name"));
    }
    let upper = name.to_ascii_uppercase();
    if NAMES.contains(&upper.as_str()) || PREFIXES.iter().any(|prefix| upper.starts_with(prefix)) {
        return Err(ValidationError::InvalidField(
            "reserved environment variable",
        ));
    }
    Ok(())
}

pub fn validate_env_var_value(value: &str) -> Result<(), ValidationError> {
    if value.contains('\0') {
        return Err(ValidationError::InvalidField("environment variable value"));
    }
    Ok(())
}

pub(crate) fn validate_secret_key(key: &str) -> Result<(), ValidationError> {
    if key.is_empty() || key.contains(['\0', '=']) {
        return Err(ValidationError::InvalidField("secret key name"));
    }
    Ok(())
}

pub fn validate_command_program(program: &str) -> Result<(), ValidationError> {
    if program.starts_with('/') {
        return validate_executable_path(program);
    }
    if matches!(program, "" | "." | "..") || program.contains(['/', '\0', '\r', '\n']) {
        return Err(ValidationError::InvalidField("command program"));
    }
    Ok(())
}

pub fn validate_script_interpreter(interpreter: &str) -> Result<(), ValidationError> {
    validate_executable_path(interpreter)
}

fn validate_executable_path(path: &str) -> Result<(), ValidationError> {
    validate_absolute_path_syntax(path)?;
    if path.ends_with('/') {
        return Err(ValidationError::InvalidField("executable path"));
    }
    Ok(())
}

pub fn validate_absolute_path_syntax(path: &str) -> Result<(), ValidationError> {
    if !path.starts_with('/')
        || path.contains(['\0', '\r', '\n'])
        || path.split('/').any(|segment| segment == "..")
    {
        return Err(ValidationError::InvalidField("absolute path"));
    }
    Ok(())
}

pub fn validate_process_arg(arg: &str) -> Result<(), ValidationError> {
    if arg.contains('\0') {
        return Err(ValidationError::InvalidField("process argument"));
    }
    Ok(())
}

pub(crate) fn valid_dns_name(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

pub fn validate_ssh_host(host: &str) -> Result<(), ValidationError> {
    if host.parse::<IpAddr>().is_ok() || valid_dns_name(host) {
        return Ok(());
    }
    Err(ValidationError::InvalidField("SSH host"))
}

pub fn validate_ssh_port(port: u16) -> Result<(), ValidationError> {
    if port == 0 {
        return Err(ValidationError::InvalidField("SSH port"));
    }
    Ok(())
}

pub fn validate_ssh_user(user: &str) -> Result<(), ValidationError> {
    let mut bytes = user.bytes();
    let first = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_');
    if user.len() > 64 || !bytes.next().is_some_and(first) || !bytes.all(|b| first(b) || b == b'-')
    {
        return Err(ValidationError::InvalidField("SSH user"));
    }
    Ok(())
}

pub fn validate_ssh_path(path: &str) -> Result<(), ValidationError> {
    validate_absolute_path_syntax(path)?;
    if path.chars().any(|ch| {
        if ch.is_ascii() {
            !ch.is_ascii_alphanumeric() && !"/._-+,:@=".contains(ch)
        } else {
            ch.is_whitespace() || ch.is_control()
        }
    }) {
        return Err(ValidationError::InvalidField("SSH path"));
    }
    Ok(())
}

pub fn validate_ssh_command_token(token: &str, allow_empty: bool) -> Result<(), ValidationError> {
    if (!allow_empty && token.is_empty()) || token.contains(['\0', '\r', '\n']) {
        return Err(ValidationError::InvalidField("SSH command token"));
    }
    Ok(())
}

pub(crate) fn validate_ssh_fields(
    host: &str,
    port: u16,
    user: &str,
    command: &str,
    known_hosts_file: &str,
    identity_file: Option<&str>,
) -> Result<(), ToolValidationError> {
    use crate::validation_error::at;

    validate_ssh_host(host).map_err(at("/host"))?;
    validate_ssh_port(port).map_err(at("/port"))?;
    validate_ssh_user(user).map_err(at("/user"))?;
    validate_ssh_command_token(command, false).map_err(at("/command"))?;
    validate_ssh_path(known_hosts_file).map_err(at("/known_hosts_file"))?;
    if let Some(path) = identity_file {
        validate_ssh_path(path).map_err(at("/identity_file"))?;
    }
    Ok(())
}

/// Quote one argument for a POSIX shell.
pub fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

pub fn build_ssh_remote_command(command: &str, args: &[String]) -> Result<String, ValidationError> {
    validate_ssh_command_token(command, false)?;
    let mut quoted = shell_quote(command);
    for arg in args {
        validate_ssh_command_token(arg, true)?;
        quoted.push(' ');
        quoted.push_str(&shell_quote(arg));
    }
    Ok(quoted)
}

fn lower_alphanumeric(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit()
}

fn validate_name(
    name: &str,
    start: impl Fn(u8) -> bool,
    rest: impl Fn(u8) -> bool,
    field: &'static str,
) -> Result<(), ValidationError> {
    let mut bytes = name.bytes();
    if name.len() > 64 || !bytes.next().is_some_and(start) || !bytes.all(rest) {
        return Err(ValidationError::InvalidField(field));
    }
    Ok(())
}

pub fn validate_slug(slug: &str) -> Result<(), ValidationError> {
    validate_name(
        slug,
        lower_alphanumeric,
        |b| lower_alphanumeric(b) || matches!(b, b'_' | b'-'),
        "slug",
    )
}

pub fn validate_resource_name(name: &str) -> Result<(), ValidationError> {
    validate_name(
        name,
        |b| b.is_ascii_alphanumeric(),
        |b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'),
        "resource name",
    )
}

pub fn validate_node_tag(tag: &str) -> Result<(), ValidationError> {
    validate_name(
        tag,
        lower_alphanumeric,
        |b| lower_alphanumeric(b) || matches!(b, b'.' | b'_' | b'-'),
        "node tag",
    )
}

pub fn validate_public_tool_name(name: &str) -> Result<(), ValidationError> {
    if !(1..=128).contains(&name.len())
        || matches!(name, "." | "..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        || RESERVED_CONTROL_TOOL_NAMES.contains(&name)
    {
        return Err(ValidationError::InvalidField("public tool name"));
    }
    Ok(())
}

const DRAFT_2020_12_SCHEMA_URI: &str = "https://json-schema.org/draft/2020-12/schema";

/// Check Draft 2020-12 schema positions and forbid non-local references.
/// Consumers compile the schema separately with external resolution disabled.
pub fn validate_input_schema_structure(schema: &Value) -> Result<(), ValidationError> {
    check_input_schema(schema).map_err(|issue| issue.error)
}

pub(crate) fn check_input_schema(schema: &Value) -> Result<(), ToolValidationError> {
    if schema.get("type").and_then(Value::as_str) != Some("object") {
        return Err(schema_issue("object input schema").under("type"));
    }
    check_schema_node(schema, true, 0)
}

fn schema_issue(field: &'static str) -> ToolValidationError {
    ToolValidationError::new("", ValidationError::InvalidField(field))
}

// Unknown keywords and nested definitions may be reached by local pointers.
// Also check them for references, without assigning schema semantics to their
// contents. Literal data and property names are not schema keywords.
fn check_schema_node(value: &Value, schema: bool, depth: usize) -> Result<(), ToolValidationError> {
    if depth >= crate::MAX_JSON_DEPTH && (value.is_array() || value.is_object()) {
        return Err(schema_issue("input schema depth"));
    }
    let Some(node) = value.as_object() else {
        if schema && !value.is_boolean() {
            return Err(schema_issue("input subschema"));
        }
        if let Some(items) = value.as_array() {
            check_schema_array(items, false, depth + 1)?;
        }
        return Ok(());
    };

    for (key, child) in node {
        let result = match key.as_str() {
            "const" | "default" | "examples" | "enum" => continue,
            "$schema" if child.as_str() != Some(DRAFT_2020_12_SCHEMA_URI) => {
                Err(schema_issue("input schema draft"))
            }
            "$ref" | "$dynamicRef" if !child.as_str().is_some_and(|s| s.starts_with('#')) => {
                Err(schema_issue("non-local input schema reference"))
            }
            "$defs" | "properties" | "patternProperties" | "dependentSchemas" | "definitions" => {
                let schema_map = schema && key != "definitions";
                match child.as_object() {
                    Some(entries) => entries.iter().try_for_each(|(name, entry)| {
                        check_schema_node(entry, schema_map, depth + 2)
                            .map_err(|issue| issue.under(name))
                    }),
                    None if schema_map => Err(schema_issue("input subschema map")),
                    None => check_schema_node(child, false, depth + 1),
                }
            }
            "allOf" | "anyOf" | "oneOf" | "prefixItems" if schema => match child.as_array() {
                Some(items) => check_schema_array(items, true, depth + 2),
                None => Err(schema_issue("input subschema array")),
            },
            "not"
            | "if"
            | "then"
            | "else"
            | "items"
            | "contains"
            | "additionalProperties"
            | "propertyNames"
            | "unevaluatedItems"
            | "unevaluatedProperties"
            | "contentSchema" => check_schema_node(child, schema, depth + 1),
            _ => check_schema_node(child, false, depth + 1),
        };
        result.map_err(|issue| issue.under(key))?;
    }
    Ok(())
}

fn check_schema_array(
    items: &[Value],
    schema: bool,
    depth: usize,
) -> Result<(), ToolValidationError> {
    items.iter().enumerate().try_for_each(|(index, item)| {
        check_schema_node(item, schema, depth).map_err(|issue| issue.under(&index.to_string()))
    })
}

pub(crate) fn spend_action_bytes(
    remaining: &mut usize,
    count: usize,
) -> Result<(), ValidationError> {
    *remaining = remaining
        .checked_sub(count)
        .ok_or(ValidationError::ActionLimit)?;
    Ok(())
}
