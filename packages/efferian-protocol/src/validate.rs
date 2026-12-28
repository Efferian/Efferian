//! Pure validators used on both sides of the Hub–Node bridge.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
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

/// Visit every regex in `pattern` and `patternProperties` across all Draft
/// 2020-12 subschema positions (including unused `$defs`, `then`, `else`, and
/// `contentSchema`), yielding `(rfc6901_pointer, regex_pattern)`.
pub fn visit_input_schema_patterns<E>(
    schema: &Value,
    mut visit: impl FnMut(&str, &str) -> Result<(), E>,
) -> Result<(), E> {
    let mut visited = HashSet::new();
    let mut path = String::new();
    visit_patterns_node(schema, schema, true, &mut path, &mut visited, &mut visit)
}

fn visit_patterns_node<'a, E>(
    value: &'a Value,
    resource: &'a Value,
    schema: bool,
    path: &mut String,
    visited: &mut HashSet<*const Value>,
    visit: &mut impl FnMut(&str, &str) -> Result<(), E>,
) -> Result<(), E> {
    let Some(node) = value.as_object() else {
        return Ok(());
    };
    if !visited.insert(value as *const Value) {
        return Ok(());
    }
    let resource = if schema && node.get("$id").and_then(Value::as_str).is_some() {
        value
    } else {
        resource
    };

    if schema {
        if let Some(pattern) = node.get("pattern").and_then(Value::as_str) {
            let saved = path.len();
            push_pointer_segment(path, "pattern");
            let result = visit(path, pattern);
            path.truncate(saved);
            result?;
        }
        if let Some(patterns) = node.get("patternProperties").and_then(Value::as_object) {
            let saved_kw = path.len();
            push_pointer_segment(path, "patternProperties");
            for (regex, subschema) in patterns {
                let saved_key = path.len();
                push_pointer_segment(path, regex);
                let result = visit(path, regex);
                if result.is_ok() {
                    let sub_res =
                        visit_patterns_node(subschema, resource, true, path, visited, visit);
                    path.truncate(saved_key);
                    sub_res?;
                } else {
                    path.truncate(saved_key);
                    path.truncate(saved_kw);
                    return result;
                }
            }
            path.truncate(saved_kw);
        }
    }

    for (key, child) in node {
        match key.as_str() {
            "const" | "default" | "examples" | "enum" | "dependentRequired"
            | "patternProperties"
                if schema => {}
            "$defs" | "properties" | "dependentSchemas" | "definitions" => {
                let schema_map = schema && key != "definitions";
                if let Some(entries) = child.as_object() {
                    let saved_kw = path.len();
                    push_pointer_segment(path, key);
                    for (name, entry) in entries {
                        let saved_name = path.len();
                        push_pointer_segment(path, name);
                        let res =
                            visit_patterns_node(entry, resource, schema_map, path, visited, visit);
                        path.truncate(saved_name);
                        res?;
                    }
                    path.truncate(saved_kw);
                }
            }
            "allOf" | "anyOf" | "oneOf" | "prefixItems" if schema => {
                if let Some(items) = child.as_array() {
                    let saved_kw = path.len();
                    push_pointer_segment(path, key);
                    for (idx, item) in items.iter().enumerate() {
                        let saved_idx = path.len();
                        path.push('/');
                        path.push_str(&idx.to_string());
                        let res = visit_patterns_node(item, resource, true, path, visited, visit);
                        path.truncate(saved_idx);
                        res?;
                    }
                    path.truncate(saved_kw);
                }
            }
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
            | "contentSchema" => {
                let saved_kw = path.len();
                push_pointer_segment(path, key);
                let res = visit_patterns_node(child, resource, schema, path, visited, visit);
                path.truncate(saved_kw);
                res?;
            }
            "$ref" | "$dynamicRef" if schema => {
                if let Some(reference) = child.as_str()
                    && let Ok((target, target_resource)) =
                        resolve_pointer_target(resource, reference)
                {
                    let saved_kw = path.len();
                    push_pointer_segment(path, key);
                    let res =
                        visit_patterns_node(target, target_resource, true, path, visited, visit);
                    path.truncate(saved_kw);
                    res?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

pub(crate) fn check_input_schema(schema: &Value) -> Result<(), ToolValidationError> {
    if schema.get("type").and_then(Value::as_str) != Some("object") {
        return Err(schema_issue("object input schema").under("type"));
    }
    let mut walk = SchemaWalk::default();
    let mut path = String::new();
    check_schema_node(schema, true, 0, schema, &mut path, &mut walk)?;

    let mut cursor = 0;
    while cursor < walk.refs.len() {
        let entry = walk.refs[cursor].clone();
        cursor += 1;
        let Some(fragment) = entry.target.strip_prefix('#') else {
            return Err(ToolValidationError::new(
                entry.path,
                ValidationError::InvalidField("non-local input schema reference"),
            ));
        };
        if fragment.is_empty() || fragment.starts_with('/') {
            let (target, target_resource) = resolve_pointer_target(entry.resource, entry.target)
                .map_err(|_| {
                    ToolValidationError::new(
                        entry.path.clone(),
                        ValidationError::InvalidField("input schema reference"),
                    )
                })?;
            if !(target.is_object() || target.is_boolean()) {
                return Err(ToolValidationError::new(
                    entry.path,
                    ValidationError::InvalidField("input schema reference"),
                ));
            }
            if !walk.checked_schemas.contains(&(target as *const Value)) {
                let mut target_path = String::new();
                check_schema_node(
                    target,
                    true,
                    0,
                    target_resource,
                    &mut target_path,
                    &mut walk,
                )
                .map_err(|issue| ToolValidationError::new(entry.path.clone(), issue.error))?;
            }
        } else {
            let resource_key = entry.resource as *const Value;
            let resolved = if entry.is_dynamic {
                walk.dynamic_anchors.contains(fragment)
                    || walk.anchors.contains(&(resource_key, fragment))
            } else {
                walk.anchors.contains(&(resource_key, fragment))
            };
            if !resolved {
                return Err(ToolValidationError::new(
                    entry.path,
                    ValidationError::InvalidField("input schema reference"),
                ));
            }
        }
    }
    Ok(())
}

#[derive(Clone)]
struct SchemaRef<'a> {
    target: &'a str,
    is_dynamic: bool,
    path: String,
    resource: &'a Value,
}

#[derive(Default)]
struct SchemaWalk<'a> {
    anchors: HashSet<(*const Value, &'a str)>,
    dynamic_anchors: HashSet<&'a str>,
    refs: Vec<SchemaRef<'a>>,
    checked_schemas: HashSet<*const Value>,
}

fn schema_issue(field: &'static str) -> ToolValidationError {
    ToolValidationError::new("", ValidationError::InvalidField(field))
}

fn push_pointer_segment(path: &mut String, segment: &str) {
    path.push('/');
    for ch in segment.chars() {
        match ch {
            '~' => path.push_str("~0"),
            '/' => path.push_str("~1"),
            other => path.push(other),
        }
    }
}

fn check_json_depth(value: &Value, depth: usize) -> Result<(), ToolValidationError> {
    match value {
        Value::Object(map) => {
            if depth >= crate::MAX_JSON_DEPTH {
                return Err(schema_issue("input schema depth"));
            }
            for (key, child) in map {
                check_json_depth(child, depth + 1).map_err(|issue| issue.under(key))?;
            }
            Ok(())
        }
        Value::Array(items) => {
            if depth >= crate::MAX_JSON_DEPTH {
                return Err(schema_issue("input schema depth"));
            }
            for (idx, item) in items.iter().enumerate() {
                check_json_depth(item, depth + 1).map_err(|issue| issue.under(&idx.to_string()))?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

// Unknown keywords and nested definitions may be reached by local pointers.
// Also check them for references, without assigning schema semantics to their
// contents. Literal data and property names are not schema keywords.
fn check_schema_node<'a>(
    value: &'a Value,
    schema: bool,
    depth: usize,
    resource: &'a Value,
    path: &mut String,
    walk: &mut SchemaWalk<'a>,
) -> Result<(), ToolValidationError> {
    if depth >= crate::MAX_JSON_DEPTH && (value.is_array() || value.is_object()) {
        return Err(schema_issue("input schema depth"));
    }
    let Some(node) = value.as_object() else {
        if schema && !value.is_boolean() {
            return Err(schema_issue("input subschema"));
        }
        if let Some(items) = value.as_array() {
            check_schema_array(items, false, depth + 1, resource, path, walk)?;
        }
        return Ok(());
    };

    let resource = if schema && node.get("$id").and_then(Value::as_str).is_some() {
        value
    } else {
        resource
    };
    if schema {
        walk.checked_schemas.insert(value as *const Value);
    }

    for (key, child) in node {
        let saved = path.len();
        push_pointer_segment(path, key);
        let result = match key.as_str() {
            "const" | "default" | "examples" | "enum" if schema => {
                check_json_depth(child, depth + 1)
            }
            "$schema" if child.as_str() != Some(DRAFT_2020_12_SCHEMA_URI) => {
                Err(schema_issue("input schema draft"))
            }
            "$ref" | "$dynamicRef" => match child.as_str() {
                Some(target) if target.starts_with('#') => {
                    walk.refs.push(SchemaRef {
                        target,
                        is_dynamic: key == "$dynamicRef",
                        path: path.clone(),
                        resource,
                    });
                    Ok(())
                }
                _ => Err(schema_issue("non-local input schema reference")),
            },
            "$anchor" if schema => {
                if let Some(anchor) = child.as_str() {
                    walk.anchors.insert((resource as *const Value, anchor));
                }
                Ok(())
            }
            "$dynamicAnchor" if schema => {
                if let Some(anchor) = child.as_str() {
                    walk.anchors.insert((resource as *const Value, anchor));
                    walk.dynamic_anchors.insert(anchor);
                }
                Ok(())
            }
            "dependentRequired" if schema => match child.as_object() {
                Some(entries) => {
                    if depth + 1 >= crate::MAX_JSON_DEPTH {
                        Err(schema_issue("input schema depth"))
                    } else {
                        entries.iter().try_for_each(|(name, entry)| {
                            check_json_depth(entry, depth + 2).map_err(|issue| issue.under(name))
                        })
                    }
                }
                None => Err(schema_issue("input subschema map")),
            },
            "$defs" | "properties" | "patternProperties" | "dependentSchemas" | "definitions" => {
                let schema_map = schema && key != "definitions";
                match child.as_object() {
                    Some(entries) => {
                        if depth + 1 >= crate::MAX_JSON_DEPTH {
                            Err(schema_issue("input schema depth"))
                        } else {
                            entries.iter().try_for_each(|(name, entry)| {
                                let saved_name = path.len();
                                push_pointer_segment(path, name);
                                let res = check_schema_node(
                                    entry,
                                    schema_map,
                                    depth + 2,
                                    resource,
                                    path,
                                    walk,
                                );
                                path.truncate(saved_name);
                                res.map_err(|issue| issue.under(name))
                            })
                        }
                    }
                    None if schema_map => Err(schema_issue("input subschema map")),
                    None => check_schema_node(child, false, depth + 1, resource, path, walk),
                }
            }
            "allOf" | "anyOf" | "oneOf" | "prefixItems" if schema => match child.as_array() {
                Some(items) => {
                    if depth + 1 >= crate::MAX_JSON_DEPTH {
                        Err(schema_issue("input schema depth"))
                    } else {
                        check_schema_array(items, true, depth + 2, resource, path, walk)
                    }
                }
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
            | "contentSchema" => check_schema_node(child, schema, depth + 1, resource, path, walk),
            _ => check_schema_node(child, false, depth + 1, resource, path, walk),
        };
        path.truncate(saved);
        result.map_err(|issue| issue.under(key))?;
    }
    Ok(())
}

fn check_schema_array<'a>(
    items: &'a [Value],
    schema: bool,
    depth: usize,
    resource: &'a Value,
    path: &mut String,
    walk: &mut SchemaWalk<'a>,
) -> Result<(), ToolValidationError> {
    items.iter().enumerate().try_for_each(|(index, item)| {
        let saved = path.len();
        path.push('/');
        let index_str = index.to_string();
        path.push_str(&index_str);
        let res = check_schema_node(item, schema, depth, resource, path, walk);
        path.truncate(saved);
        res.map_err(|issue| issue.under(&index_str))
    })
}

fn resolve_pointer_target<'a>(
    resource: &'a Value,
    reference: &str,
) -> Result<(&'a Value, &'a Value), ()> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Pos {
        Schema,
        SchemaMap,
        SchemaArray,
        NonSchema,
    }

    let fragment = reference.strip_prefix('#').ok_or(())?;
    if fragment.is_empty() {
        return Ok((resource, resource));
    }
    if !fragment.starts_with('/') {
        return Err(());
    }
    let decoded = percent_decode_utf8(&fragment[1..])?;
    let mut current = resource;
    let mut current_resource = resource;
    let mut pos = Pos::Schema;
    for raw in decoded.split('/') {
        let token = unescape_pointer_segment(raw)?;
        if pos == Pos::Schema && matches!(token.as_str(), "const" | "default" | "examples" | "enum")
        {
            return Err(());
        }
        match current {
            Value::Object(map) => {
                let next = map.get(&token).ok_or(())?;
                pos = match pos {
                    Pos::Schema => match token.as_str() {
                        "$defs" | "properties" | "patternProperties" | "dependentSchemas"
                        | "definitions" => Pos::SchemaMap,
                        "allOf" | "anyOf" | "oneOf" | "prefixItems" => Pos::SchemaArray,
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
                        | "contentSchema" => Pos::Schema,
                        _ => Pos::NonSchema,
                    },
                    Pos::SchemaMap => Pos::Schema,
                    Pos::SchemaArray | Pos::NonSchema => Pos::NonSchema,
                };
                current = next;
            }
            Value::Array(items) => {
                if token.is_empty() || (token.len() > 1 && token.starts_with('0')) {
                    return Err(());
                }
                let idx: usize = token.parse().map_err(|_| ())?;
                current = items.get(idx).ok_or(())?;
                pos = if pos == Pos::SchemaArray {
                    Pos::Schema
                } else {
                    Pos::NonSchema
                };
            }
            _ => return Err(()),
        }
        if pos == Pos::Schema
            && current
                .as_object()
                .and_then(|o| o.get("$id"))
                .and_then(Value::as_str)
                .is_some()
        {
            current_resource = current;
        }
    }
    Ok((current, current_resource))
}

fn percent_decode_utf8(input: &str) -> Result<String, ()> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = hex_nibble(*bytes.get(i + 1).ok_or(())?)?;
            let lo = hex_nibble(*bytes.get(i + 2).ok_or(())?)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

fn hex_nibble(byte: u8) -> Result<u8, ()> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(()),
    }
}

fn unescape_pointer_segment(segment: &str) -> Result<String, ()> {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'~' {
            match bytes.get(i + 1) {
                Some(b'0') => out.push(b'~'),
                Some(b'1') => out.push(b'/'),
                _ => return Err(()),
            }
            i += 2;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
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
