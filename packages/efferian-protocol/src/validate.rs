//! Pure validators used on both sides of the Hub–Node bridge.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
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
const MAX_SCHEMA_EXPANSIONS: usize = 1_024;
pub const MAX_INPUT_SCHEMA_PATTERNS: usize = 64;
pub const INPUT_SCHEMA_PATTERN_SIZE_LIMIT_BYTES: usize = 64 * 1024;
pub const MAX_INPUT_SCHEMA_LOCATION_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum SchemaKeyword {
    Literal,
    SchemaMap,
    SchemaArray,
    Subschema,
    Other,
}

fn classify_keyword(key: &str) -> SchemaKeyword {
    match key {
        "const" | "default" | "examples" | "enum" => SchemaKeyword::Literal,
        "$defs" | "properties" | "patternProperties" | "dependentSchemas" => {
            SchemaKeyword::SchemaMap
        }
        "allOf" | "anyOf" | "oneOf" | "prefixItems" => SchemaKeyword::SchemaArray,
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
        | "contentSchema" => SchemaKeyword::Subschema,
        _ => SchemaKeyword::Other,
    }
}

/// Check Draft 2020-12 schema positions, local references, regex count, and
/// same-instance combinator complexity. Consumers compile the schema separately
/// with external resolution disabled.
pub fn validate_input_schema_structure(schema: &Value) -> Result<(), ValidationError> {
    check_input_schema(schema).map_err(|issue| issue.error)
}

/// Iteratively inspect Draft 2020-12 subschemas that `jsonschema::build` may
/// skip or defer:
/// - invokes `on_nonstandard_subschema` for `$ref`/`$dynamicRef` targets living
///   outside standard Draft 2020-12 subschema positions (e.g. `definitions`,
///   `x-*`),
/// - invokes `on_pattern` at most once per unique deferred regex string in
///   `pattern` and `patternProperties` (unused `$defs`, standalone `then`/`else`,
///   `contentSchema`, and `$ref`/`$dynamicRef` targets) while skipping patterns
///   already eagerly compiled by `jsonschema::build`.
///
/// Error paths are formatted lazily via `map_error` only when a callback fails,
/// and paths remain pinned at the originating `$ref`/`$dynamicRef` site once a
/// reference is followed.
pub fn inspect_input_schema<E>(
    schema: &Value,
    mut on_nonstandard_subschema: impl FnMut(&Value) -> Result<(), ()>,
    mut on_pattern: impl FnMut(&str) -> Result<(), ()>,
    mut map_error: impl FnMut(String) -> E,
) -> Result<(), E> {
    fn collect_subschemas<'a>(
        root: &'a Value,
        root_resource: &'a Value,
        standard_schemas: &mut HashSet<*const Value>,
        anchors: &mut HashMap<(*const Value, &'a str), (&'a Value, &'a Value)>,
    ) {
        let mut collect_stack = vec![(root, root_resource)];
        while let Some((value, resource)) = collect_stack.pop() {
            let ptr = value as *const Value;
            if !standard_schemas.insert(ptr) {
                continue;
            }
            let Some(node) = value.as_object() else {
                continue;
            };
            let resource = if node.get("$id").and_then(Value::as_str).is_some() {
                value
            } else {
                resource
            };
            for anchor_key in ["$anchor", "$dynamicAnchor"] {
                if let Some(anchor) = node.get(anchor_key).and_then(Value::as_str) {
                    anchors.insert((resource as *const Value, anchor), (value, resource));
                }
            }
            for (key, child) in node {
                match classify_keyword(key) {
                    SchemaKeyword::SchemaMap => {
                        if let Some(entries) = child.as_object() {
                            for entry in entries.values() {
                                collect_stack.push((entry, resource));
                            }
                        }
                    }
                    SchemaKeyword::SchemaArray => {
                        if let Some(items) = child.as_array() {
                            for item in items {
                                collect_stack.push((item, resource));
                            }
                        }
                    }
                    SchemaKeyword::Subschema => {
                        collect_stack.push((child, resource));
                    }
                    SchemaKeyword::Literal | SchemaKeyword::Other => {}
                }
            }
        }
    }

    let mut standard_schemas = HashSet::new();
    let mut anchors: HashMap<(*const Value, &str), (&Value, &Value)> = HashMap::new();
    collect_subschemas(schema, schema, &mut standard_schemas, &mut anchors);

    #[derive(Clone, Copy)]
    struct Item<'a> {
        value: &'a Value,
        resource: &'a Value,
        path_node: Option<usize>,
        from_ref: bool,
        pinned_path: bool,
        eager: bool,
    }

    let mut arena = PathArena::default();
    let mut visited = HashSet::new();
    let mut seen_patterns = HashSet::new();
    let mut eager_worklist = vec![Item {
        value: schema,
        resource: schema,
        path_node: None,
        from_ref: false,
        pinned_path: false,
        eager: true,
    }];
    let mut deferred_worklist: Vec<Item<'_>> = Vec::new();
    let mut pending_anchor_refs: Vec<(&Value, &str, Option<usize>)> = Vec::new();

    loop {
        let item = if let Some(item) = eager_worklist.pop() {
            item
        } else if let Some(item) = deferred_worklist.pop() {
            item
        } else if !pending_anchor_refs.is_empty() {
            for (res, fragment, ref_node) in std::mem::take(&mut pending_anchor_refs) {
                if let Some(&(target, target_resource)) =
                    anchors.get(&(res as *const Value, fragment))
                {
                    deferred_worklist.push(Item {
                        value: target,
                        resource: target_resource,
                        path_node: ref_node,
                        from_ref: true,
                        pinned_path: true,
                        eager: false,
                    });
                }
            }
            continue;
        } else {
            break;
        };

        let ptr = item.value as *const Value;
        if !visited.insert(ptr) {
            continue;
        }
        if item.from_ref && !standard_schemas.contains(&ptr) {
            if on_nonstandard_subschema(item.value).is_err() {
                return Err(map_error(arena.format(item.path_node)));
            }
            collect_subschemas(
                item.value,
                item.resource,
                &mut standard_schemas,
                &mut anchors,
            );
        }
        let Some(node) = item.value.as_object() else {
            continue;
        };
        let resource = if node.get("$id").and_then(Value::as_str).is_some() {
            item.value
        } else {
            item.resource
        };
        if let Some(pattern) = node.get("pattern").and_then(Value::as_str)
            && seen_patterns.insert(pattern)
            && !item.eager
            && on_pattern(pattern).is_err()
        {
            let err_node = if item.pinned_path {
                item.path_node
            } else {
                Some(arena.child(item.path_node, PathSeg::Key("pattern")))
            };
            return Err(map_error(arena.format(err_node)));
        }
        if let Some(patterns) = node.get("patternProperties").and_then(Value::as_object) {
            let kw_node = if item.pinned_path {
                item.path_node
            } else {
                Some(arena.child(item.path_node, PathSeg::Key("patternProperties")))
            };
            let target_list = if item.eager {
                &mut eager_worklist
            } else {
                &mut deferred_worklist
            };
            for (regex, subschema) in patterns {
                let entry_node = if item.pinned_path {
                    item.path_node
                } else {
                    Some(arena.child(kw_node, PathSeg::Key(regex)))
                };
                if seen_patterns.insert(regex.as_str()) && !item.eager && on_pattern(regex).is_err()
                {
                    return Err(map_error(arena.format(entry_node)));
                }
                target_list.push(Item {
                    value: subschema,
                    resource,
                    path_node: entry_node,
                    from_ref: false,
                    pinned_path: item.pinned_path,
                    eager: item.eager,
                });
            }
        }
        let has_if = node.contains_key("if");
        let has_then_or_else = node.contains_key("then") || node.contains_key("else");
        for (key, child) in node {
            match key.as_str() {
                "patternProperties" => {}
                "$ref" | "$dynamicRef" => {
                    let Some(reference) = child.as_str() else {
                        continue;
                    };
                    let ref_node = if item.pinned_path {
                        item.path_node
                    } else {
                        Some(arena.child(item.path_node, PathSeg::Key(key)))
                    };
                    let Some(fragment) = reference.strip_prefix('#') else {
                        continue;
                    };
                    if fragment.is_empty() || fragment.starts_with('/') {
                        if let Ok((target, target_resource)) =
                            resolve_pointer_target(resource, reference)
                        {
                            deferred_worklist.push(Item {
                                value: target,
                                resource: target_resource,
                                path_node: ref_node,
                                from_ref: true,
                                pinned_path: true,
                                eager: false,
                            });
                        }
                    } else if let Some(&(target, target_resource)) =
                        anchors.get(&(resource as *const Value, fragment))
                    {
                        deferred_worklist.push(Item {
                            value: target,
                            resource: target_resource,
                            path_node: ref_node,
                            from_ref: true,
                            pinned_path: true,
                            eager: false,
                        });
                    } else {
                        pending_anchor_refs.push((resource, fragment, ref_node));
                    }
                }
                _ => {
                    let child_eager = item.eager
                        && match key.as_str() {
                            "$defs" | "contentSchema" => false,
                            "if" => has_then_or_else,
                            "then" | "else" => has_if,
                            _ => true,
                        };
                    let target_list = if child_eager {
                        &mut eager_worklist
                    } else {
                        &mut deferred_worklist
                    };
                    match classify_keyword(key) {
                        SchemaKeyword::SchemaMap => {
                            if let Some(entries) = child.as_object() {
                                let kw_node = if item.pinned_path {
                                    item.path_node
                                } else {
                                    Some(arena.child(item.path_node, PathSeg::Key(key)))
                                };
                                for (name, entry) in entries {
                                    let entry_node = if item.pinned_path {
                                        item.path_node
                                    } else {
                                        Some(arena.child(kw_node, PathSeg::Key(name)))
                                    };
                                    target_list.push(Item {
                                        value: entry,
                                        resource,
                                        path_node: entry_node,
                                        from_ref: false,
                                        pinned_path: item.pinned_path,
                                        eager: child_eager,
                                    });
                                }
                            }
                        }
                        SchemaKeyword::SchemaArray => {
                            if let Some(items) = child.as_array() {
                                let kw_node = if item.pinned_path {
                                    item.path_node
                                } else {
                                    Some(arena.child(item.path_node, PathSeg::Key(key)))
                                };
                                for (idx, entry) in items.iter().enumerate() {
                                    let item_node = if item.pinned_path {
                                        item.path_node
                                    } else {
                                        Some(arena.child(kw_node, PathSeg::Index(idx)))
                                    };
                                    target_list.push(Item {
                                        value: entry,
                                        resource,
                                        path_node: item_node,
                                        from_ref: false,
                                        pinned_path: item.pinned_path,
                                        eager: child_eager,
                                    });
                                }
                            }
                        }
                        SchemaKeyword::Subschema => {
                            let child_node = if item.pinned_path {
                                item.path_node
                            } else {
                                Some(arena.child(item.path_node, PathSeg::Key(key)))
                            };
                            target_list.push(Item {
                                value: child,
                                resource,
                                path_node: child_node,
                                from_ref: false,
                                pinned_path: item.pinned_path,
                                eager: child_eager,
                            });
                        }
                        SchemaKeyword::Literal | SchemaKeyword::Other => {}
                    }
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn check_input_schema(schema: &Value) -> Result<(), ToolValidationError> {
    if schema.get("type").and_then(Value::as_str) != Some("object") {
        return Err(schema_issue("object input schema").under("type"));
    }
    let mut walk = SchemaWalk::default();
    check_schema_node(schema, true, 0, 0, schema, None, &mut walk)?;

    let mut cursor = 0;
    while cursor < walk.refs.len() {
        let entry = walk.refs[cursor];
        cursor += 1;
        let Some(fragment) = entry.target.strip_prefix('#') else {
            return Err(ToolValidationError::new(
                walk.arena.format(entry.path_node),
                ValidationError::InvalidField("non-local input schema reference"),
            ));
        };
        if !is_valid_rfc3986_fragment(fragment) {
            return Err(ToolValidationError::new(
                walk.arena.format(entry.path_node),
                ValidationError::InvalidField("input schema reference"),
            ));
        }
        let (target, target_resource) = if fragment.is_empty() || fragment.starts_with('/') {
            let (target, target_resource) = resolve_pointer_target(entry.resource, entry.target)
                .map_err(|_| {
                    ToolValidationError::new(
                        walk.arena.format(entry.path_node),
                        ValidationError::InvalidField("input schema reference"),
                    )
                })?;
            if !(target.is_object() || target.is_boolean()) {
                return Err(ToolValidationError::new(
                    walk.arena.format(entry.path_node),
                    ValidationError::InvalidField("input schema reference"),
                ));
            }
            (target, target_resource)
        } else {
            let resource_key = entry.resource as *const Value;
            let Some(&(target, target_resource)) = walk.anchors.get(&(resource_key, fragment))
            else {
                return Err(ToolValidationError::new(
                    walk.arena.format(entry.path_node),
                    ValidationError::InvalidField("input schema reference"),
                ));
            };
            (target, target_resource)
        };
        if !walk.checked_schemas.contains(&(target as *const Value)) {
            check_schema_node(
                target,
                true,
                0,
                0,
                target_resource,
                entry.path_node,
                &mut walk,
            )
            .map_err(|issue| {
                ToolValidationError::new(walk.arena.format(entry.path_node), issue.error)
            })?;
        }
    }

    check_schema_complexity(&walk)
}

#[derive(Clone, Copy)]
enum PathSeg<'a> {
    Key(&'a str),
    Index(usize),
}

struct PathNode<'a> {
    parent: Option<usize>,
    seg: PathSeg<'a>,
}

#[derive(Default)]
struct PathArena<'a> {
    stack: Vec<(PathSeg<'a>, Option<usize>)>,
    nodes: Vec<PathNode<'a>>,
}

impl<'a> PathArena<'a> {
    fn push(&mut self, seg: PathSeg<'a>) {
        self.stack.push((seg, None));
    }

    fn pop(&mut self) {
        self.stack.pop();
    }

    fn intern_stack(&mut self) -> Option<usize> {
        let mut parent = None;
        for (seg, cached) in &mut self.stack {
            if let Some(id) = *cached {
                parent = Some(id);
            } else {
                let id = self.nodes.len();
                self.nodes.push(PathNode { parent, seg: *seg });
                *cached = Some(id);
                parent = Some(id);
            }
        }
        parent
    }

    fn child(&mut self, parent: Option<usize>, seg: PathSeg<'a>) -> usize {
        let id = self.nodes.len();
        self.nodes.push(PathNode { parent, seg });
        id
    }

    fn format(&self, mut node: Option<usize>) -> String {
        let mut segments = Vec::new();
        while let Some(id) = node {
            let entry = &self.nodes[id];
            segments.push(entry.seg);
            node = entry.parent;
        }
        segments.reverse();
        let mut path = String::new();
        for seg in segments {
            match seg {
                PathSeg::Key(key) => push_pointer_segment(&mut path, key),
                PathSeg::Index(idx) => {
                    path.push('/');
                    path.push_str(&idx.to_string());
                }
            }
        }
        path
    }
}

#[derive(Clone, Copy)]
struct SchemaRef<'a> {
    target: &'a str,
    path_node: Option<usize>,
    resource: &'a Value,
}

#[derive(Default)]
struct SchemaWalk<'a> {
    arena: PathArena<'a>,
    anchors: HashMap<(*const Value, &'a str), (&'a Value, &'a Value)>,
    dynamic_anchors: HashMap<&'a str, Vec<(&'a Value, &'a Value)>>,
    refs: Vec<SchemaRef<'a>>,
    checked_schemas: HashSet<*const Value>,
    checked_non_schemas: HashSet<*const Value>,
    schema_nodes: Vec<(&'a Value, &'a Value)>,
    patterns: HashSet<&'a str>,
    location_bytes: usize,
}

impl SchemaWalk<'_> {
    fn charge_location_bytes(&mut self, bytes: usize) -> Result<(), ToolValidationError> {
        self.location_bytes = self.location_bytes.saturating_add(bytes);
        if self.location_bytes > MAX_INPUT_SCHEMA_LOCATION_BYTES {
            return Err(schema_issue("input schema size"));
        }
        Ok(())
    }
}

fn pointer_segment_bytes(segment: &str) -> usize {
    1 + segment.len() + segment.bytes().filter(|&b| b == b'~' || b == b'/').count()
}

fn pointer_index_bytes(index: usize) -> usize {
    1 + if index == 0 {
        1
    } else {
        (index.ilog10() as usize) + 1
    }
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
    path_bytes: usize,
    resource: &'a Value,
    override_path: Option<usize>,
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
            check_schema_array(
                items,
                false,
                depth + 1,
                path_bytes,
                resource,
                override_path,
                walk,
            )?;
        }
        return Ok(());
    };

    let ptr = value as *const Value;
    if schema {
        if !walk.checked_schemas.insert(ptr) {
            return Ok(());
        }
    } else if walk.checked_schemas.contains(&ptr) || !walk.checked_non_schemas.insert(ptr) {
        return Ok(());
    }

    let resource = if schema && node.get("$id").and_then(Value::as_str).is_some() {
        value
    } else {
        resource
    };
    if schema {
        walk.schema_nodes.push((value, resource));
        if let Some(pattern) = node.get("pattern").and_then(Value::as_str) {
            walk.patterns.insert(pattern);
            if walk.patterns.len() > MAX_INPUT_SCHEMA_PATTERNS {
                return Err(schema_issue("input schema pattern count").under("pattern"));
            }
        }
    }

    for (key, child) in node {
        let key_path = path_bytes.saturating_add(pointer_segment_bytes(key));
        walk.charge_location_bytes(key_path)?;
        if override_path.is_none() {
            walk.arena.push(PathSeg::Key(key));
        }
        let result = match key.as_str() {
            "$schema" if child.as_str() != Some(DRAFT_2020_12_SCHEMA_URI) => {
                Err(schema_issue("input schema draft"))
            }
            "$ref" | "$dynamicRef" => match child.as_str() {
                Some(target) if target.starts_with('#') => {
                    if schema {
                        let path_node = override_path.or_else(|| walk.arena.intern_stack());
                        walk.refs.push(SchemaRef {
                            target,
                            path_node,
                            resource,
                        });
                    }
                    Ok(())
                }
                _ => Err(schema_issue("non-local input schema reference")),
            },
            "$anchor" | "$dynamicAnchor" if schema => {
                if let Some(anchor) = child.as_str() {
                    if walk
                        .anchors
                        .insert((resource as *const Value, anchor), (value, resource))
                        .is_some()
                    {
                        return Err(schema_issue("duplicate input schema anchor").under(key));
                    }
                    if key == "$dynamicAnchor" {
                        walk.dynamic_anchors
                            .entry(anchor)
                            .or_default()
                            .push((value, resource));
                    }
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
            _ => match classify_keyword(key) {
                SchemaKeyword::Literal if schema => check_json_depth(child, depth + 1),
                SchemaKeyword::SchemaMap if schema => match child.as_object() {
                    Some(entries) => {
                        if depth + 1 >= crate::MAX_JSON_DEPTH {
                            Err(schema_issue("input schema depth"))
                        } else {
                            let is_pattern_props = key == "patternProperties";
                            entries.iter().try_for_each(|(name, entry)| {
                                let entry_path =
                                    key_path.saturating_add(pointer_segment_bytes(name));
                                walk.charge_location_bytes(entry_path)
                                    .map_err(|issue| issue.under(name))?;
                                if is_pattern_props {
                                    walk.patterns.insert(name.as_str());
                                    if walk.patterns.len() > MAX_INPUT_SCHEMA_PATTERNS {
                                        return Err(
                                            schema_issue("input schema pattern count").under(name)
                                        );
                                    }
                                }
                                if override_path.is_none() {
                                    walk.arena.push(PathSeg::Key(name));
                                }
                                let res = check_schema_node(
                                    entry,
                                    true,
                                    depth + 2,
                                    entry_path,
                                    resource,
                                    override_path,
                                    walk,
                                );
                                if override_path.is_none() {
                                    walk.arena.pop();
                                }
                                res.map_err(|issue| issue.under(name))
                            })
                        }
                    }
                    None => Err(schema_issue("input subschema map")),
                },
                SchemaKeyword::SchemaArray if schema => match child.as_array() {
                    Some(items) => {
                        if depth + 1 >= crate::MAX_JSON_DEPTH {
                            Err(schema_issue("input schema depth"))
                        } else {
                            check_schema_array(
                                items,
                                true,
                                depth + 2,
                                key_path,
                                resource,
                                override_path,
                                walk,
                            )
                        }
                    }
                    None => Err(schema_issue("input subschema array")),
                },
                SchemaKeyword::Subschema if schema => check_schema_node(
                    child,
                    true,
                    depth + 1,
                    key_path,
                    resource,
                    override_path,
                    walk,
                ),
                _ => check_schema_node(
                    child,
                    false,
                    depth + 1,
                    key_path,
                    resource,
                    override_path,
                    walk,
                ),
            },
        };
        if override_path.is_none() {
            walk.arena.pop();
        }
        result.map_err(|issue| issue.under(key))?;
    }
    Ok(())
}

fn check_schema_array<'a>(
    items: &'a [Value],
    schema: bool,
    depth: usize,
    path_bytes: usize,
    resource: &'a Value,
    override_path: Option<usize>,
    walk: &mut SchemaWalk<'a>,
) -> Result<(), ToolValidationError> {
    items.iter().enumerate().try_for_each(|(index, item)| {
        let item_path = path_bytes.saturating_add(pointer_index_bytes(index));
        walk.charge_location_bytes(item_path)
            .map_err(|issue| issue.under(&index.to_string()))?;
        if override_path.is_none() {
            walk.arena.push(PathSeg::Index(index));
        }
        let res = check_schema_node(
            item,
            schema,
            depth,
            item_path,
            resource,
            override_path,
            walk,
        );
        if override_path.is_none() {
            walk.arena.pop();
        }
        res.map_err(|issue| issue.under(&index.to_string()))
    })
}

// Bound Draft 2020-12 evaluation complexity across both same-instance edges and
// container-stepping edges (`properties`, `patternProperties`, `additionalProperties`,
// `unevaluatedProperties`, `propertyNames`, `prefixItems`, `items`, `contains`,
// `unevaluatedItems`) up to `MAX_JSON_DEPTH`, tracking Object vs Array runtime
// shapes separately so legitimate recursive JSON/tree schemas remain linear while
// exponential branching and cross-`$id` `$dynamicRef` overrides fail upfront.
fn check_schema_complexity(walk: &SchemaWalk<'_>) -> Result<(), ToolValidationError> {
    #[derive(Default)]
    struct NodeEdges {
        // Same-instance combinators and static `$ref` edges (evaluated on both
        // Object and Array instances). `None` represents a boolean subschema (cost 1).
        same_any: Vec<Option<usize>>,
        // Same-instance `$dynamicRef` target sets (worst-case `max` over active
        // `$dynamicAnchor` overrides across resources).
        same_dynamic: Vec<Vec<Option<usize>>>,
        // `dependentSchemas` entries (same-instance, Object only).
        same_obj: Vec<Option<usize>>,
        // Object child edges (evaluated at depth - 1 on Object instances).
        properties: Vec<Option<usize>>,
        pattern_properties: Vec<Option<usize>>,
        additional_properties: Option<Option<usize>>,
        unevaluated_properties: Option<Option<usize>>,
        property_names: Option<Option<usize>>,
        // Array child edges (evaluated at depth - 1 on Array instances).
        prefix_items: Vec<Option<usize>>,
        items: Option<Option<usize>>,
        unevaluated_items: Option<Option<usize>>,
        contains: Option<Option<usize>>,
    }

    let node_count = walk.schema_nodes.len();
    let mut node_index: HashMap<*const Value, usize> = HashMap::with_capacity(node_count);
    for (idx, &(node, _)) in walk.schema_nodes.iter().enumerate() {
        node_index.insert(node as *const Value, idx);
    }
    let idx_of = |v: &Value| node_index.get(&(v as *const Value)).copied();

    let mut edges: Vec<NodeEdges> = Vec::with_capacity(node_count);
    for &(node, resource) in &walk.schema_nodes {
        let mut e = NodeEdges::default();
        if let Some(map) = node.as_object() {
            let resource = if map.get("$id").and_then(Value::as_str).is_some() {
                node
            } else {
                resource
            };
            for key in ["$ref", "$dynamicRef"] {
                if let Some(reference) = map.get(key).and_then(Value::as_str)
                    && let Some(fragment) = reference.strip_prefix('#')
                {
                    if fragment.is_empty() || fragment.starts_with('/') {
                        if let Ok((target, _)) = resolve_pointer_target(resource, reference) {
                            e.same_any.push(idx_of(target));
                        }
                    } else if let Some(&(target, _)) =
                        walk.anchors.get(&(resource as *const Value, fragment))
                    {
                        let is_bookended_dynamic = key == "$dynamicRef"
                            && target
                                .as_object()
                                .and_then(|o| o.get("$dynamicAnchor"))
                                .and_then(Value::as_str)
                                == Some(fragment);
                        if is_bookended_dynamic
                            && let Some(dyn_targets) = walk.dynamic_anchors.get(fragment)
                            && dyn_targets.len() > 1
                        {
                            e.same_dynamic
                                .push(dyn_targets.iter().map(|&(t, _)| idx_of(t)).collect());
                        } else {
                            e.same_any.push(idx_of(target));
                        }
                    }
                }
            }
            for key in ["allOf", "anyOf", "oneOf"] {
                if let Some(items) = map.get(key).and_then(Value::as_array) {
                    for item in items {
                        e.same_any.push(idx_of(item));
                    }
                }
            }
            for key in ["not", "if", "then", "else"] {
                if let Some(child) = map.get(key) {
                    e.same_any.push(idx_of(child));
                }
            }
            if let Some(entries) = map.get("dependentSchemas").and_then(Value::as_object) {
                for entry in entries.values() {
                    e.same_obj.push(idx_of(entry));
                }
            }
            if let Some(entries) = map.get("properties").and_then(Value::as_object) {
                for entry in entries.values() {
                    e.properties.push(idx_of(entry));
                }
            }
            if let Some(entries) = map.get("patternProperties").and_then(Value::as_object) {
                for entry in entries.values() {
                    e.pattern_properties.push(idx_of(entry));
                }
            }
            if let Some(child) = map.get("additionalProperties") {
                e.additional_properties = Some(idx_of(child));
            }
            if let Some(child) = map.get("unevaluatedProperties") {
                e.unevaluated_properties = Some(idx_of(child));
            }
            if let Some(child) = map.get("propertyNames") {
                e.property_names = Some(idx_of(child));
            }
            if let Some(items) = map.get("prefixItems").and_then(Value::as_array) {
                for item in items {
                    e.prefix_items.push(idx_of(item));
                }
            }
            if let Some(child) = map.get("items") {
                e.items = Some(idx_of(child));
            }
            if let Some(child) = map.get("unevaluatedItems") {
                e.unevaluated_items = Some(idx_of(child));
            }
            if let Some(child) = map.get("contains") {
                e.contains = Some(idx_of(child));
            }
        }
        edges.push(e);
    }

    // Step 1: Topological sort over all same-instance edges (including dynamic
    // anchor override targets and `dependentSchemas`) to reject same-instance
    // cycles upfront and order children strictly before parents.
    let mut state = vec![0u8; node_count];
    let mut topo = Vec::with_capacity(node_count);
    let mut stack: Vec<(usize, bool)> = Vec::new();
    for root in 0..node_count {
        if state[root] != 0 {
            continue;
        }
        stack.push((root, false));
        while let Some((u, exiting)) = stack.pop() {
            if exiting {
                state[u] = 2;
                topo.push(u);
                continue;
            }
            match state[u] {
                2 => continue,
                1 => return Err(schema_issue("input schema complexity")),
                _ => {}
            }
            state[u] = 1;
            stack.push((u, true));
            let e = &edges[u];
            let push_child = |child: Option<usize>,
                              state: &[u8],
                              stack: &mut Vec<(usize, bool)>|
             -> Result<(), ToolValidationError> {
                if let Some(v) = child {
                    match state[v] {
                        1 => return Err(schema_issue("input schema complexity")),
                        0 => stack.push((v, false)),
                        _ => {}
                    }
                }
                Ok(())
            };
            for &child in e.same_any.iter().chain(e.same_obj.iter()) {
                push_child(child, &state, &mut stack)?;
            }
            for group in &e.same_dynamic {
                for &child in group {
                    push_child(child, &state, &mut stack)?;
                }
            }
        }
    }

    // Step 2: Depth-bounded DP over `0..=MAX_JSON_DEPTH`.
    let mut prev_any = vec![1usize; node_count];
    let mut base_scalar = vec![1usize; node_count];
    let mut curr_obj = vec![1usize; node_count];
    let mut curr_arr = vec![1usize; node_count];

    for depth in 0..=crate::MAX_JSON_DEPTH {
        for &u in &topo {
            let e = &edges[u];
            let mut obj: usize = 1;
            let mut arr: usize = 1;

            for &child in &e.same_any {
                let (co, ca) = match child {
                    Some(v) => (curr_obj[v], curr_arr[v]),
                    None => (1, 1),
                };
                obj = obj.saturating_add(co);
                arr = arr.saturating_add(ca);
            }
            for group in &e.same_dynamic {
                let mut max_o = 0usize;
                let mut max_a = 0usize;
                for &child in group {
                    let (co, ca) = match child {
                        Some(v) => (curr_obj[v], curr_arr[v]),
                        None => (1, 1),
                    };
                    max_o = max_o.max(co);
                    max_a = max_a.max(ca);
                }
                obj = obj.saturating_add(max_o);
                arr = arr.saturating_add(max_a);
            }
            for &child in &e.same_obj {
                let co = child.map_or(1, |v| curr_obj[v]);
                obj = obj.saturating_add(co);
            }

            if depth > 0 {
                let prev_cost = |child: Option<usize>| child.map_or(1, |v| prev_any[v]);

                let max_prop = e
                    .properties
                    .iter()
                    .copied()
                    .map(prev_cost)
                    .max()
                    .unwrap_or(0);
                let mut sum_pat: usize = 0;
                for &child in &e.pattern_properties {
                    sum_pat = sum_pat.saturating_add(prev_cost(child));
                }
                let addl_props = e.additional_properties.map_or(0, prev_cost);
                let uneval_props = e.unevaluated_properties.map_or(0, prev_cost);
                let prop_names = e
                    .property_names
                    .map_or(0, |child| child.map_or(1, |v| base_scalar[v]));
                let obj_child = max_prop
                    .saturating_add(sum_pat)
                    .max(addl_props)
                    .max(uneval_props)
                    .saturating_add(prop_names);
                obj = obj.saturating_add(obj_child);

                let max_prefix = e
                    .prefix_items
                    .iter()
                    .copied()
                    .map(prev_cost)
                    .max()
                    .unwrap_or(0);
                let items = e.items.map_or(0, prev_cost);
                let uneval_items = e.unevaluated_items.map_or(0, prev_cost);
                let contains = e.contains.map_or(0, prev_cost);
                let arr_child = max_prefix
                    .max(items)
                    .max(uneval_items)
                    .saturating_add(contains);
                arr = arr.saturating_add(arr_child);
            }

            if obj > MAX_SCHEMA_EXPANSIONS || arr > MAX_SCHEMA_EXPANSIONS {
                return Err(schema_issue("input schema complexity"));
            }
            curr_obj[u] = obj;
            curr_arr[u] = arr;
        }
        if depth == 0 {
            base_scalar.copy_from_slice(&curr_arr);
        }
        for i in 0..node_count {
            prev_any[i] = curr_obj[i].max(curr_arr[i]);
        }
    }
    Ok(())
}

fn is_valid_rfc3986_fragment(fragment: &str) -> bool {
    let bytes = fragment.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'.'
            | b'_'
            | b'~'
            | b'!'
            | b'$'
            | b'&'
            | b'\''
            | b'('
            | b')'
            | b'*'
            | b'+'
            | b','
            | b';'
            | b'='
            | b':'
            | b'@'
            | b'/'
            | b'?' => i += 1,
            b'%' => {
                if bytes.get(i + 1).is_none_or(|b| hex_nibble(*b).is_err())
                    || bytes.get(i + 2).is_none_or(|b| hex_nibble(*b).is_err())
                {
                    return false;
                }
                i += 3;
            }
            _ => return false,
        }
    }
    true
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
    if !is_valid_rfc3986_fragment(fragment) {
        return Err(());
    }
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
        if pos == Pos::Schema && matches!(classify_keyword(&token), SchemaKeyword::Literal) {
            return Err(());
        }
        match current {
            Value::Object(map) => {
                let next = map.get(&token).ok_or(())?;
                pos = match pos {
                    Pos::Schema => match classify_keyword(&token) {
                        SchemaKeyword::SchemaMap => Pos::SchemaMap,
                        SchemaKeyword::SchemaArray => Pos::SchemaArray,
                        SchemaKeyword::Subschema => Pos::Schema,
                        SchemaKeyword::Literal | SchemaKeyword::Other => {
                            if token == "definitions" {
                                Pos::SchemaMap
                            } else {
                                Pos::NonSchema
                            }
                        }
                    },
                    Pos::SchemaMap => Pos::Schema,
                    Pos::SchemaArray | Pos::NonSchema => Pos::NonSchema,
                };
                current = next;
            }
            Value::Array(items) => {
                if token.is_empty()
                    || !token.bytes().all(|b| b.is_ascii_digit())
                    || (token.len() > 1 && token.starts_with('0'))
                {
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
