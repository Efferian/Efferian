use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use efferian_protocol::{
    ArgBinding, EnvBinding, HttpBodyBinding, HttpMethod, IoMode, KindFirstValue, MAX_JSON_DEPTH,
    NodeId, TargetSelector, ToolAnnotations, ToolSpec, deserialize_object,
    deserialize_strict_json_with_depth, is_exact_json_number, validate_resource_name,
    validate_slug,
};
use serde::{Deserialize, Deserializer, de::DeserializeOwned};
use serde_json::Value;

use super::{Inputs, invalid, resolve_relative};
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

pub(super) fn document(bytes: &[u8], path: &str) -> Result<Value> {
    let text = std::str::from_utf8(bytes).map_err(|_| invalid(path, "expected UTF-8 YAML"))?;
    let options = serde_saphyr::options! {
        budget: serde_saphyr::budget! {
            max_documents: 1,
            max_depth: MAX_YAML_DEPTH,
            max_anchors: 0,
            max_aliases: 0,
        },
        merge_keys: serde_saphyr::MergeKeyPolicy::Error,
        duplicate_keys: serde_saphyr::DuplicateKeyPolicy::Error,
        reject_unsupported_tags: true,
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
        return Err(invalid(
            &format!("{path}{at}"),
            "templates are not supported",
        ));
    }
    Ok(value)
}

fn check_yaml_number_precision(text: &str, path: &str) -> Result<()> {
    use serde_saphyr::granit_parser::{ScalarStyle, Scanner, StrInput, TokenType};

    let mut pending_tag: Option<(String, String)> = None;
    for item in Scanner::new(StrInput::new(text)) {
        let Ok(token) = item else {
            return Ok(());
        };
        let (span, kind) = token.into_parts();
        match kind {
            TokenType::Tag(handle, suffix) => {
                pending_tag = Some((handle.into_owned(), suffix.into_owned()));
            }
            TokenType::Scalar(style, raw) => {
                let tag = pending_tag.take();
                let forced_str = tag
                    .as_ref()
                    .is_some_and(|(h, s)| (h == "!" && s.is_empty()) || (h == "!!" && s == "str"));
                let explicit_num = tag
                    .as_ref()
                    .is_some_and(|(h, s)| h == "!!" && matches!(s.as_str(), "int" | "float"));
                if !forced_str && (style == ScalarStyle::Plain || explicit_num) {
                    let trimmed = raw.trim_matches([' ', '\t']);
                    if let Some(normalized) = yaml_decimal_number(trimmed)
                        && !is_exact_json_number(&normalized)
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
            }
            _ => {
                pending_tag = None;
            }
        }
    }
    Ok(())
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
    // Plain leading-zero integers like `0123` are preserved as strings by serde-saphyr
    // when `leading_zero_numbers_as_strings` is enabled; avoid flagging octal/ID-like strings
    // unless they contain a decimal point or exponent.
    if frac_part.is_none() && exp.is_none() && int_part.len() > 1 && int_part.starts_with('0') {
        return None;
    }
    let mut normalized = String::with_capacity(raw.len() + 2);
    if negative {
        normalized.push('-');
    }
    if int_part.is_empty() {
        normalized.push('0');
    } else {
        normalized.push_str(int_part);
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

pub(super) fn decode<T: DeserializeOwned>(value: &Value, context: &str) -> Result<T> {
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
        if !(1..=efferian_protocol::MAX_PROFILE_BINDINGS).contains(&self.operations.len()) {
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
                    code: String::from_utf8(inputs.read(&script_path, "/script/file")?)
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
