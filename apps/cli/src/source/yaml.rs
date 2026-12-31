use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use efferian_protocol::{
    ArgBinding, DEFAULT_UPSTREAM_HARD_TIMEOUT_MS, EnvBinding, HttpBodyBinding, HttpMethod, IoMode,
    KindFirstValue, MAX_JSON_DEPTH, NodeId, TargetSelector, ToolAnnotations, ToolSpec,
    UpstreamAccountMode, deserialize_object, deserialize_strict_json_with_depth,
    is_exact_json_number, validate_resource_name, validate_slug, validate_upstream_tool_name,
};
use serde::{Deserialize, Deserializer, de::DeserializeOwned};
use serde_json::Value;

use super::{
    Inputs, Operation, OperationBody, SourceSummary, UpstreamSource, invalid, resolve_relative,
};
use crate::{Result, support::present};

// Account for the 3 fixed wrapper containers (`operation -> http -> body`)
// around `http.body.literal_json.value`, which enforces MAX_JSON_DEPTH (64)
// on its own payload during `yaml::decode`.
const MAX_YAML_DEPTH: usize = MAX_JSON_DEPTH + 3;

struct StrictYaml(Value);

impl<'de> Deserialize<'de> for StrictYaml {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        deserialize_strict_json_with_depth(deserializer, MAX_YAML_DEPTH).map(Self)
    }
}

pub(crate) fn document(bytes: &[u8], path: &str) -> Result<Value> {
    let text = std::str::from_utf8(bytes).map_err(|_| invalid(path, "expected UTF-8 YAML"))?;
    let options = serde_saphyr::options! {
        budget: serde_saphyr::budget! {
            max_documents: 1,
            max_depth: MAX_YAML_DEPTH,
            max_anchors: 0,
            max_aliases: 0,
        },
        merge_keys: serde_saphyr::MergeKeyPolicy::Error,
        // Defer duplicate-key checks to `StrictJsonVisitor`, which resolves each
        // key through `deserialize_any` (rejecting non-string scalars such as
        // booleans/numbers/null while keeping string-decoded spellings like
        // `0X10` and `1_6` distinct).
        duplicate_keys: serde_saphyr::DuplicateKeyPolicy::PassThrough,
        reject_unsupported_tags: true,
        leading_zero_numbers_as_strings: true,
        underscored_numbers_as_strings: true,
        strict_indentation: true,
        strict_booleans: true,
        with_snippet: false,
        emit_comments: false,
    };
    let StrictYaml(value) =
        serde_saphyr::from_str_with_options(text, options).map_err(|error| {
            let location = error.location().map_or_else(String::new, |loc| {
                format!(" at line {}, column {}", loc.line(), loc.column())
            });
            invalid(path, format!("invalid YAML{location}"))
        })?;
    check_yaml_number_precision(text, path)?;
    if !value.is_object() {
        return Err(invalid(path, "expected a YAML object"));
    }
    if let Some(at) = template_path(&value) {
        let at = efferian_protocol::truncate_json_pointer(&at);
        return Err(invalid(
            &format!("{path}{at}"),
            "templates are not supported",
        ));
    }
    Ok(value)
}

fn check_yaml_number_precision(text: &str, path: &str) -> Result<()> {
    use serde_saphyr::granit_parser::{ScalarStyle, Scanner, StrInput, TokenType};

    for item in Scanner::new(StrInput::new(text)) {
        let token = item.map_err(|_| invalid(path, "invalid YAML"))?;
        let (span, kind) = token.into_parts();
        match kind {
            // Portable YAML sources forbid all YAML tags and %TAG directives
            // (including !!float/!!int and verbatim core tags) so scalar
            // types cannot bypass JSON precision checks.
            TokenType::Tag(..) | TokenType::TagDirective(..) => {
                return Err(invalid(
                    path,
                    format!(
                        "invalid YAML at line {}, column {}",
                        span.start.line(),
                        span.start.col() + 1
                    ),
                ));
            }
            TokenType::Scalar(ScalarStyle::Plain, raw) => {
                let trimmed = raw.trim_matches([' ', '\t', '\r', '\n']);
                if is_overflowing_yaml_radix_int(trimmed)
                    || yaml_decimal_number(trimmed)
                        .is_some_and(|normalized| !is_exact_json_number(&normalized))
                {
                    return Err(invalid(
                        path,
                        format!(
                            "invalid YAML at line {}, column {}",
                            span.start.line(),
                            span.start.col() + 1
                        ),
                    ));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Detect unquoted lowercase base-prefixed integers (`0x`/`0o`/`0b`) that
/// `serde_saphyr` parses as 64-bit integers when in range (`i64::MIN..=u64::MAX`)
/// but silently degrades to strings on overflow. Uppercase prefixes (`0X`/`0O`/`0B`)
/// and underscored spellings are always preserved as strings by `serde_saphyr`
/// under `underscored_numbers_as_strings: true`.
fn is_overflowing_yaml_radix_int(raw: &str) -> bool {
    let (negative, rest) = if let Some(rest) = raw.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = raw.strip_prefix('+') {
        (false, rest)
    } else {
        (false, raw)
    };
    let (radix, digits) = if let Some(digits) = rest.strip_prefix("0x") {
        (16u32, digits)
    } else if let Some(digits) = rest.strip_prefix("0o") {
        (8u32, digits)
    } else if let Some(digits) = rest.strip_prefix("0b") {
        (2u32, digits)
    } else {
        return false;
    };
    if digits.is_empty() {
        return false;
    }
    let valid_digits = match radix {
        16 => digits.bytes().all(|b| b.is_ascii_hexdigit()),
        8 => digits.bytes().all(|b| matches!(b, b'0'..=b'7')),
        2 => digits.bytes().all(|b| matches!(b, b'0' | b'1')),
        _ => false,
    };
    if !valid_digits {
        return false;
    }
    match u64::from_str_radix(digits, radix) {
        Ok(mag) if negative => mag > (i64::MAX as u64) + 1,
        Ok(_) => false,
        Err(_) => true,
    }
}

fn yaml_decimal_number(raw: &str) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    let (negative, rest) = if let Some(rest) = raw.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = raw.strip_prefix('+') {
        (false, rest)
    } else {
        (false, raw)
    };
    let (mantissa, exp) = match rest.find(['e', 'E']) {
        Some(pos) => (&rest[..pos], Some(&rest[pos + 1..])),
        None => (rest, None),
    };
    if let Some(exp) = exp {
        let exp_digits = exp
            .strip_prefix('+')
            .or_else(|| exp.strip_prefix('-'))
            .unwrap_or(exp);
        if exp_digits.is_empty() || !exp_digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    let (int_part, frac_part) = match mantissa.split_once('.') {
        Some((int_part, frac_part)) => (int_part, Some(frac_part)),
        None => (mantissa, None),
    };
    if !int_part.bytes().all(|b| b.is_ascii_digit())
        || frac_part.is_some_and(|f| !f.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    if int_part.is_empty() && frac_part.is_none_or(str::is_empty) {
        return None;
    }
    // Plain leading-zero integers like `0123` are preserved as strings because
    // `leading_zero_numbers_as_strings: true` is enabled above.
    if frac_part.is_none() && exp.is_none() && int_part.len() > 1 && int_part.starts_with('0') {
        return None;
    }
    let int_trimmed = int_part.trim_start_matches('0');
    let mut normalized = String::with_capacity(raw.len() + 2);
    if negative {
        normalized.push('-');
    }
    if int_trimmed.is_empty() {
        normalized.push('0');
    } else {
        normalized.push_str(int_trimmed);
    }
    if let Some(frac) = frac_part {
        normalized.push('.');
        if frac.is_empty() {
            normalized.push('0');
        } else {
            normalized.push_str(frac);
        }
    }
    if let Some(exp) = exp {
        normalized.push('e');
        normalized.push_str(exp);
    }
    Some(normalized)
}

fn template_path(value: &Value) -> Option<String> {
    let template = |text: &str| text.contains("${") || text.contains("{{");
    match value {
        Value::Array(values) => values
            .iter()
            .enumerate()
            .find_map(|(i, v)| template_path(v).map(|path| format!("/{i}{path}"))),
        Value::Object(map) => map.iter().find_map(|(key, v)| {
            if template(key) {
                return Some(String::new());
            }
            template_path(v).map(|path| format!("/{}{path}", pointer_key(key)))
        }),
        Value::String(text) if template(text) => Some(String::new()),
        _ => None,
    }
}

pub(crate) fn decode<T: DeserializeOwned>(value: &Value, context: &str) -> Result<T> {
    use serde_path_to_error::Segment;
    serde_path_to_error::deserialize(KindFirstValue(value)).map_err(|error| {
        let mut path = String::new();
        for segment in error.path() {
            let key = match segment {
                Segment::Seq { index } => index.to_string(),
                Segment::Map { key } => pointer_key(key),
                _ => break,
            };
            path.push('/');
            path.push_str(&key);
        }
        // Serde's static missing-field diagnostic only carries a Rust struct
        // field identifier, never user input or secret values.
        let inner = error.inner().to_string();
        if let Some(field) = inner
            .strip_prefix("missing field `")
            .and_then(|rest| rest.strip_suffix('`'))
            && !field.is_empty()
            && field
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            path.push('/');
            path.push_str(field);
        }
        let path = efferian_protocol::truncate_json_pointer(&path);
        invalid(&path, format!("invalid {context} field"))
    })
}

fn pointer_key(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

// Serde accepts positional sequences for derived structs. An action is a named mapping.
fn action<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    deserialize_object(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Deployment {
    pub operations: Vec<PathBuf>,
    #[serde(default, deserialize_with = "present")]
    pub node_ids: Option<Vec<NodeId>>,
    bindings: BTreeMap<String, String>,
}

impl Deployment {
    pub fn validate(&mut self) -> Result<()> {
        if !(1..=super::MAX_DEPLOYMENT_OPERATIONS).contains(&self.operations.len()) {
            return Err(invalid("/operations", "expected 1 to 1024 operations"));
        }
        if let Some(node_ids) = &mut self.node_ids {
            node_ids.sort_unstable();
            TargetSelector::Fixed {
                node_ids: node_ids.clone(),
            }
            .validate()
            .map_err(|error| invalid("/node_ids", error))?;
        }
        for name in self.bindings.keys() {
            validate_resource_name(name).map_err(|error| invalid("/bindings", error))?;
        }
        Ok(())
    }

    fn resolve(&self, name: &str, path: &str) -> Result<String> {
        self.bindings
            .get(name)
            .cloned()
            .ok_or_else(|| invalid(path, "expected a declared deployment binding"))
    }

    pub fn account(&self, name: Option<&str>) -> Result<Option<String>> {
        let Some(name) = name else { return Ok(None) };
        let slug = self.resolve(name, "/account")?;
        validate_slug(&slug).map_err(|error| invalid("/account", error))?;
        Ok(Some(slug))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpstreamFile {
    name: String,
    runtime_ms: u64,
    #[serde(deserialize_with = "deserialize_object")]
    upstream_ref: UpstreamRef,
    #[serde(default, deserialize_with = "present")]
    account: Option<String>,
    #[serde(default, deserialize_with = "present")]
    description: Option<String>,
    #[serde(default, deserialize_with = "present")]
    annotations: Option<ToolAnnotations>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpstreamRef {
    upstream: String,
    tool_name: String,
    account_mode: UpstreamAccountMode,
}

impl UpstreamFile {
    pub fn resolve(self, deployment: &Deployment) -> Result<Operation> {
        let UpstreamRef {
            upstream,
            tool_name,
            account_mode,
        } = self.upstream_ref;
        let upstream = deployment.resolve(&upstream, "/upstream_ref/upstream")?;
        validate_slug(&upstream).map_err(|error| invalid("/upstream_ref/upstream", error))?;
        validate_upstream_tool_name(&tool_name)
            .map_err(|error| invalid("/upstream_ref/tool_name", error))?;
        if !(1..=DEFAULT_UPSTREAM_HARD_TIMEOUT_MS).contains(&self.runtime_ms) {
            return Err(invalid("/runtime_ms", "invalid upstream runtime limit"));
        }
        if self.description.as_ref().is_some_and(|s| {
            s.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
                .is_empty()
        }) {
            return Err(invalid("/description", "expected a nonempty description"));
        }
        let account = deployment.account(self.account.as_deref())?;
        if account.is_some() != (account_mode == UpstreamAccountMode::SharedAccount) {
            return Err(invalid(
                "/account",
                "only shared_account requires an account",
            ));
        }
        let source = UpstreamSource {
            upstream,
            tool_name,
            account_mode,
            runtime_ms: self.runtime_ms,
            description: self.description,
            annotations: self.annotations,
        };
        source.check_plan_size()?;
        Ok(Operation {
            slug: self.name,
            account,
            summary: SourceSummary::Upstream {
                upstream: source.upstream.clone(),
                tool_name: source.tool_name.clone(),
                account_mode,
                runtime_ms: source.runtime_ms,
            },
            body: OperationBody::Upstream(source),
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OperationFile {
    pub name: String,
    pub description: String,
    pub input: PathBuf,
    pub example: PathBuf,
    #[serde(default, deserialize_with = "present")]
    pub annotations: Option<ToolAnnotations>,
    #[serde(default, deserialize_with = "present")]
    pub selector: Option<TargetSelector>,
    #[serde(default, deserialize_with = "present")]
    pub account: Option<String>,
    #[serde(default, deserialize_with = "present")]
    env: Option<BTreeMap<String, EnvBinding>>,
    runtime_ms: u64,
    max_output_bytes: u32,
    #[serde(default, deserialize_with = "action")]
    command: Option<Command>,
    #[serde(default, deserialize_with = "action")]
    script: Option<Script>,
    #[serde(default, deserialize_with = "action")]
    http: Option<Http>,
    #[serde(default, deserialize_with = "action")]
    ssh: Option<Ssh>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    program: String,
    io: IoMode,
    #[serde(default)]
    args: Vec<ArgBinding>,
    cwd: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Script {
    interpreter: String,
    file: PathBuf,
    io: IoMode,
    #[serde(default)]
    args: Vec<ArgBinding>,
    cwd: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Http {
    method: HttpMethod,
    base_url: String,
    path_segments: Vec<ArgBinding>,
    #[serde(default)]
    headers: BTreeMap<String, ArgBinding>,
    #[serde(default)]
    query: BTreeMap<String, ArgBinding>,
    #[serde(default, deserialize_with = "present")]
    body: Option<HttpBodyBinding>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ssh {
    host: String,
    port: u16,
    user: String,
    command: String,
    #[serde(default)]
    args: Vec<ArgBinding>,
    known_hosts_file: String,
    #[serde(default, deserialize_with = "present")]
    identity_file: Option<String>,
}

impl OperationFile {
    pub fn target(
        &mut self,
        deployment: &Deployment,
    ) -> Result<(TargetSelector, Option<Vec<NodeId>>)> {
        let Some(mut selector) = self.selector.take() else {
            let node_ids = deployment.node_ids.clone().ok_or_else(|| {
                invalid("/selector", "a selector or deployment node_ids is required")
            })?;
            return Ok((TargetSelector::Fixed { node_ids }, None));
        };
        if let TargetSelector::Fixed { node_ids } = &mut selector {
            node_ids.sort_unstable();
            if let Some(pins) = &deployment.node_ids
                && pins.iter().any(|id| node_ids.binary_search(id).is_err())
            {
                return Err(invalid(
                    "/node_ids",
                    "a pinned node is outside the selector",
                ));
            }
        }
        Ok((selector, deployment.node_ids.clone()))
    }

    pub fn resolve(
        self,
        deployment: &Deployment,
        target_selector: TargetSelector,
        directory: &Path,
        inputs: &mut Inputs,
    ) -> Result<ToolSpec> {
        let runtime_ms = self.runtime_ms;
        let max_output_bytes = self.max_output_bytes;
        if self.env.is_some() && (self.ssh.is_some() || self.http.is_some()) {
            return Err(invalid("/env", "only command and script accept env"));
        }
        match (self.command, self.script, self.http, self.ssh) {
            (Some(command), None, None, None) => Ok(ToolSpec::Command {
                program: deployment.resolve(&command.program, "/command/program")?,
                io: command.io,
                args: command.args,
                cwd: deployment.resolve(&command.cwd, "/command/cwd")?,
                env: self.env.unwrap_or_default(),
                account_id: None,
                target_selector,
                runtime_ms,
                max_output_bytes,
            }),
            (None, Some(script), None, None) => {
                let script_path = resolve_relative(directory, &script.file, "/script/file")?;
                Ok(ToolSpec::Script {
                    interpreter: deployment.resolve(&script.interpreter, "/script/interpreter")?,
                    code: std::str::from_utf8(&inputs.read(&script_path, "/script/file")?)
                        .map(str::to_owned)
                        .map_err(|_| invalid("/script/file", "expected UTF-8 script"))?,
                    io: script.io,
                    args: script.args,
                    cwd: deployment.resolve(&script.cwd, "/script/cwd")?,
                    env: self.env.unwrap_or_default(),
                    account_id: None,
                    target_selector,
                    runtime_ms,
                    max_output_bytes,
                })
            }
            (None, None, Some(http), None) => Ok(ToolSpec::Http {
                method: http.method,
                base_url: deployment.resolve(&http.base_url, "/http/base_url")?,
                path_segments: http.path_segments,
                headers: http.headers,
                query: http.query,
                body: http.body,
                account_id: None,
                target_selector,
                runtime_ms,
                max_output_bytes,
            }),
            (None, None, None, Some(ssh)) => Ok(ToolSpec::Ssh {
                host: deployment.resolve(&ssh.host, "/ssh/host")?,
                user: deployment.resolve(&ssh.user, "/ssh/user")?,
                port: ssh.port,
                command: ssh.command,
                args: ssh.args,
                known_hosts_file: deployment
                    .resolve(&ssh.known_hosts_file, "/ssh/known_hosts_file")?,
                identity_file: ssh
                    .identity_file
                    .map(|name| deployment.resolve(&name, "/ssh/identity_file"))
                    .transpose()?,
                account_id: None,
                target_selector,
                runtime_ms,
                max_output_bytes,
            }),
            _ => Err(invalid(
                "",
                "select exactly one of command, script, http and ssh",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_json_zero_spellings_canonicalize_identically_while_float_max_output_fails()
    -> Result<()> {
        let mut encoded = Vec::new();
        for zero in ["0", "-0", "0.0", "-0.0"] {
            let doc = document(
                format!(
                    "name: z\ndescription: d\ninput: in.json\nexample: ex.json\nruntime_ms: 1000\nmax_output_bytes: 0\nhttp:\n  method: POST\n  base_url: api\n  path_segments: []\n  body:\n    kind: literal_json\n    value:\n      data: [{zero}]\n"
                )
                .as_bytes(),
                "op.yaml",
            )?;
            let op: OperationFile = decode(&doc, "operation")?;
            let Some(http) = op.http else {
                return Err(invalid("", "missing http"));
            };
            let Some(HttpBodyBinding::LiteralJson { value }) = http.body else {
                return Err(invalid("", "missing literal_json"));
            };
            let bytes = efferian_protocol::canonical_json_bytes(&value)
                .map_err(|error| invalid("", error))?;
            assert_eq!(bytes, br#"{"data":[0]}"#);
            encoded.push(bytes);
        }
        assert!(encoded.windows(2).all(|w| w[0] == w[1]));

        // Negative control: non-zero produces a distinct canonical payload.
        let one_doc = document(
            b"name: z\ndescription: d\ninput: in.json\nexample: ex.json\nruntime_ms: 1000\nmax_output_bytes: 0\nhttp:\n  method: POST\n  base_url: api\n  path_segments: []\n  body:\n    kind: literal_json\n    value:\n      data: [1]\n",
            "op.yaml",
        )?;
        let one_op: OperationFile = decode(&one_doc, "operation")?;
        let Some(HttpBodyBinding::LiteralJson { value }) = one_op.http.and_then(|h| h.body) else {
            return Err(invalid("", "missing literal_json"));
        };
        let one_bytes =
            efferian_protocol::canonical_json_bytes(&value).map_err(|error| invalid("", error))?;
        assert_ne!(one_bytes, encoded[0]);

        // Float zeros are rejected on integer fields like `max_output_bytes`.
        for float_zero in ["0.0", "-0.0"] {
            let doc = document(
                format!(
                    "name: z\ndescription: d\ninput: in.json\nexample: ex.json\nruntime_ms: 1000\nmax_output_bytes: {float_zero}\nhttp:\n  method: POST\n  base_url: api\n  path_segments: []\n"
                )
                .as_bytes(),
                "op.yaml",
            )?;
            assert!(decode::<OperationFile>(&doc, "operation").is_err());
        }

        // In-range lowercase radix ints decode as JSON integers while leading-zero,
        // underscored, uppercase-radix, and quoted literals decode as JSON strings.
        let radix_doc = document(
            b"name: r\ndescription: d\ninput: in.json\nexample: ex.json\nruntime_ms: 1000\nmax_output_bytes: 0\nhttp:\n  method: POST\n  base_url: api\n  path_segments: []\n  body:\n    kind: literal_json\n    value:\n      lead: 09007199254740993\n      under: 9007_199254740993.0\n      under_hex: 0x1_0000_0000_0000_0000\n      upper_hex: 0X10000000000000000\n      quoted_hex: \"0x10000000000000000\"\n      u64_hex: 0xffffffffffffffff\n      i64_hex: -0x8000000000000000\n      u64_oct: 0o1777777777777777777777\n      u8_bin: 0b11111111\n",
            "op.yaml",
        )?;
        let radix_op: OperationFile = decode(&radix_doc, "operation")?;
        let Some(HttpBodyBinding::LiteralJson { value }) = radix_op.http.and_then(|h| h.body)
        else {
            return Err(invalid("", "missing literal_json"));
        };
        assert_eq!(value["lead"], serde_json::json!("09007199254740993"));
        assert_eq!(value["under"], serde_json::json!("9007_199254740993.0"));
        assert_eq!(
            value["under_hex"],
            serde_json::json!("0x1_0000_0000_0000_0000")
        );
        assert_eq!(value["upper_hex"], serde_json::json!("0X10000000000000000"));
        assert_eq!(
            value["quoted_hex"],
            serde_json::json!("0x10000000000000000")
        );
        assert_eq!(value["u64_hex"].as_u64(), Some(u64::MAX));
        assert_eq!(value["i64_hex"].as_i64(), Some(i64::MIN));
        assert_eq!(value["u64_oct"].as_u64(), Some(u64::MAX));
        assert_eq!(value["u8_bin"].as_u64(), Some(255));

        // Unquoted non-string YAML mapping keys (booleans, floats, integers,
        // null) must be rejected instead of coerced to strings, while distinct
        // string-decoded spellings (`0X10`, `1_6`) stay accepted as strings and
        // exact duplicate string keys are still rejected.
        for bad_keys in [
            "{true: a, True: b}",
            "{1.0: x, 1.00: y}",
            "{0x10: a}",
            "{null: a}",
            "{\"dup\": 1, \"dup\": 2}",
            "{dup: 1, dup: 2}",
        ] {
            let err = document(
                format!(
                    "name: k\ndescription: d\ninput: in.json\nexample: ex.json\nruntime_ms: 1000\nmax_output_bytes: 0\nhttp:\n  method: POST\n  base_url: api\n  path_segments: []\n  body:\n    kind: literal_json\n    value: {bad_keys}\n"
                )
                .as_bytes(),
                "op.yaml",
            );
            assert!(
                err.is_err(),
                "expected non-string/duplicate YAML key rejection for {bad_keys}"
            );
        }
        let distinct_str_keys = document(
            b"name: k\ndescription: d\ninput: in.json\nexample: ex.json\nruntime_ms: 1000\nmax_output_bytes: 0\nhttp:\n  method: POST\n  base_url: api\n  path_segments: []\n  body:\n    kind: literal_json\n    value: {0X10: a, 1_6: b, \"true\": c, \"1.0\": d}\n",
            "op.yaml",
        )?;
        let distinct_op: OperationFile = decode(&distinct_str_keys, "operation")?;
        let Some(HttpBodyBinding::LiteralJson { value }) = distinct_op.http.and_then(|h| h.body)
        else {
            return Err(invalid("", "missing literal_json"));
        };
        assert_eq!(value["0X10"], serde_json::json!("a"));
        assert_eq!(value["1_6"], serde_json::json!("b"));
        assert_eq!(value["true"], serde_json::json!("c"));
        assert_eq!(value["1.0"], serde_json::json!("d"));
        Ok(())
    }
}
