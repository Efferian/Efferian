//! Read, bind and check one deployment before any Hub request.
//! All later steps use this same snapshot, including the example sent to a test.

mod report;
mod yaml;

use std::{
    collections::BTreeSet,
    fmt, fs, io,
    path::{Component, Path, PathBuf},
};

use efferian_protocol::{
    CanonicalHasher, MAX_API_BODY_BYTES, MAX_ERROR_PATH_SEGMENT_BYTES, NodeId, ToolCandidate,
    ToolDefinition, ToolPlanRequest, ToolSpec, ToolValidationError, ValidationError,
    canonical_json_sha256, deserialize_strict_json, find_lossy_json_number_path,
    json_fits_byte_limit, truncate_json_pointer, validate_slug,
};
use regex_automata::{
    MatchKind,
    dfa::{StartKind, dense},
    nfa::thompson::{self, WhichCaptures},
    util::{look::Look, primitives::StateID},
};
use serde::Deserializer;
use serde_json::{Map, Value};

pub(crate) use report::{SourceSummary, check};
use yaml::{Deployment, OperationFile};

use crate::{CliError, Result, support::read_regular_file};

const MAX_FILE_BYTES: u64 = 256 * 1024;
pub(crate) const MAX_DEPLOYMENT_BYTES: usize = 16 * 1024 * 1024;

pub(crate) struct Source {
    pub fingerprint: String,
    pub operations: Vec<Operation>,
}

pub(crate) struct Operation {
    pub slug: String,
    pub definition: ToolDefinition,
    pub pinned_node_ids: Option<Vec<NodeId>>,
    pub account: Option<String>,
    pub example: Map<String, Value>,
    pub example_digest: String,
    pub summary: SourceSummary,
}

pub(crate) fn load(path: &Path) -> Result<Source> {
    let mut operations = Vec::new();
    let fingerprint = visit_operations(path, |operation| {
        operations.push(operation);
        Ok(())
    })?;
    Ok(Source {
        fingerprint,
        operations,
    })
}

pub(crate) fn visit_operations(
    path: &Path,
    mut on_operation: impl FnMut(Operation) -> Result<()>,
) -> Result<String> {
    let mut inputs = Inputs {
        remaining: MAX_DEPLOYMENT_BYTES as u64,
    };
    let mut summary_budget = MAX_DEPLOYMENT_BYTES;
    let document = yaml::document(&inputs.read(path, "")?, "")?;
    let mut deployment: Deployment = yaml::decode(&document, "deployment")?;
    deployment.validate()?;
    let mut names = BTreeSet::new();
    let mut hasher = CanonicalHasher::new();
    hasher.update_raw(br#"{"deployment":"#);
    hasher
        .update_value(&document)
        .map_err(|_| CliError::message("could not hash deployment inputs"))?;
    drop(document);
    hasher.update_raw(br#","operations":["#);
    for (index, relative) in deployment.operations.iter().enumerate() {
        let pointer = format!("/operations/{index}");
        let path = resolve_relative(directory(path), relative, &pointer)?;
        let bytes = inputs.read(&path, &pointer)?;
        let raw = yaml::document(&bytes, &pointer)?;
        let name = raw
            .get("name")
            .and_then(Value::as_str)
            .filter(|name| validate_slug(name).is_ok())
            .ok_or_else(|| invalid(&format!("{pointer}/name"), "invalid operation name"))?;
        if !names.insert(name.to_owned()) {
            return Err(invalid(
                &format!("{pointer}/name"),
                format!("duplicate operation {name}"),
            ));
        }
        let operation = inputs
            .operation(&raw, &deployment, directory(&path))
            .map_err(|error| CliError::message(format!("{name}: {error}")))?;
        // A single long deployment binding can expand into many definitions.
        // Each summary must fit in the eventual plan and prepared file, even
        // before adding the Hub's pins and the rest of the document.
        summary_budget = summary_budget
            .checked_sub(serde_json::to_vec(&operation.summary)?.len())
            .ok_or_else(|| {
                invalid(
                    &pointer,
                    format!("{name}: deployment summaries exceed 16 MiB"),
                )
            })?;
        // Bind the normalized authoring input as well as file contents. A change
        // of a binding name or a file reference must invalidate a reviewed plan.
        if index > 0 {
            hasher.update_raw(b",");
        }
        hasher.update_raw(br#"{"code":"#);
        match &operation.definition.spec {
            ToolSpec::Script { code, .. } => hasher
                .update_str(code)
                .map_err(|_| CliError::message("could not hash deployment inputs"))?,
            _ => hasher.update_raw(b"null"),
        }
        hasher.update_raw(br#","example":"#);
        hasher
            .update_object(&operation.example)
            .map_err(|_| CliError::message("could not hash deployment inputs"))?;
        hasher.update_raw(br#","schema":"#);
        match &operation.definition.input_schema {
            Some(schema) => hasher
                .update_value(schema)
                .map_err(|_| CliError::message("could not hash deployment inputs"))?,
            None => hasher.update_raw(b"null"),
        }
        hasher.update_raw(br#","source":"#);
        hasher
            .update_value(&raw)
            .map_err(|_| CliError::message("could not hash deployment inputs"))?;
        hasher.update_raw(b"}");
        on_operation(operation)?;
    }
    hasher.update_raw(b"]}");
    Ok(hasher.finish())
}

pub(crate) fn is_file_path_syntax(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    !(bytes.is_empty()
        || bytes.ends_with(b"/")
        || bytes == b"."
        || bytes == b".."
        || bytes.ends_with(b"/.")
        || bytes.ends_with(b"/.."))
}

pub(crate) fn resolve_relative(base: &Path, relative: &Path, pointer: &str) -> Result<PathBuf> {
    if !is_file_path_syntax(relative) || !relative.is_relative() {
        return Err(invalid(pointer, "expected a relative file path"));
    }
    let mut current = base.to_path_buf();
    for component in relative.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => current.push(".."),
            Component::Normal(part) => {
                current.push(part);
                match fs::symlink_metadata(&current) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        return Err(invalid(pointer, "expected a regular file"));
                    }
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(_) => return Err(invalid(pointer, "expected a regular file")),
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(invalid(pointer, "expected a relative file path"));
            }
        }
    }
    Ok(current)
}

fn directory(path: &Path) -> &Path {
    path.parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

struct Inputs {
    remaining: u64,
}

impl Inputs {
    // Charge every reference, even if a different operation already read the file.
    fn read(&mut self, file: &Path, pointer: &str) -> Result<Vec<u8>> {
        let bytes = read_regular_file(file, self.remaining.min(MAX_FILE_BYTES))
            .map_err(|error| invalid(pointer, error))?;
        self.remaining -= bytes.len() as u64;
        Ok(bytes)
    }

    fn json(&mut self, file: &Path, pointer: &str) -> Result<Value> {
        let bytes = self.read(file, pointer)?;
        parse_strict_json_at(&bytes, pointer)
    }

    fn operation(
        &mut self,
        raw: &Value,
        deployment: &Deployment,
        directory: &Path,
    ) -> Result<Operation> {
        let mut file: OperationFile = yaml::decode(raw, "operation")?;
        let (target, pinned_node_ids) = file.target(deployment)?;
        let account = deployment.account(file.account.as_deref())?;
        let schema_path =
            resolve_relative(directory, &file.input, "/candidate/definition/input_schema")?;
        let schema = self.json(&schema_path, "/candidate/definition/input_schema")?;
        let example_path = resolve_relative(directory, &file.example, "/candidate/example")?;
        let example = self.json(&example_path, "/candidate/example")?;
        let slug = std::mem::take(&mut file.name);
        let definition = ToolDefinition {
            description: Some(std::mem::take(&mut file.description)),
            input_schema: Some(schema),
            annotations: file.annotations.take(),
            spec: file.resolve(deployment, target, directory, self)?,
        };
        check_example(&definition, &example, account.is_some())?;
        let example_digest = digest(&example)?;
        let Value::Object(example) = example else {
            return Err(invalid("/candidate/example", "expected an example object"));
        };
        // Account IDs are resolved only by plan. Check the known portion here
        // and measure the complete request again after the account lookup.
        let request = ToolPlanRequest {
            candidate: ToolCandidate {
                definition,
                example,
                pinned_node_ids,
                account: None,
            },
        };
        if !json_fits_byte_limit(&request, MAX_API_BODY_BYTES) {
            return Err(invalid("/candidate", "plan request exceeds 256 KiB"));
        }
        let candidate = request.candidate;
        Ok(Operation {
            slug,
            account,
            example_digest,
            summary: SourceSummary::new(&candidate.definition.spec)?,
            definition: candidate.definition,
            example: candidate.example,
            pinned_node_ids: candidate.pinned_node_ids,
        })
    }
}

struct StrictJsonValue(Value);

impl<'de> serde::Deserialize<'de> for StrictJsonValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        deserialize_strict_json(deserializer).map(Self)
    }
}

fn format_serde_path(path: &serde_path_to_error::Path) -> String {
    use serde_path_to_error::Segment;
    let mut out = String::new();
    for part in path {
        let key = match part {
            Segment::Seq { index } => index.to_string(),
            Segment::Map { key } => {
                let escaped = key.replace('~', "~0").replace('/', "~1");
                if escaped.len() > MAX_ERROR_PATH_SEGMENT_BYTES {
                    break;
                }
                escaped
            }
            _ => break,
        };
        out.push('/');
        out.push_str(&key);
    }
    out
}

fn parse_strict_json_at(bytes: &[u8], root_pointer: &str) -> Result<Value> {
    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    let StrictJsonValue(value) =
        serde_path_to_error::deserialize(&mut decoder).map_err(|error| {
            let full = truncate_json_pointer(&format!(
                "{root_pointer}{}",
                format_serde_path(error.path())
            ));
            invalid(&full, ValidationError::InvalidJson)
        })?;
    decoder
        .end()
        .map_err(|_| invalid(root_pointer, ValidationError::InvalidJson))?;
    if let Some(inner) = find_lossy_json_number_path(bytes, MAX_ERROR_PATH_SEGMENT_BYTES, None) {
        let full = truncate_json_pointer(&format!("{root_pointer}{inner}"));
        return Err(invalid(&full, ValidationError::InvalidJson));
    }
    Ok(value)
}

// Keep `has_internal_look_around` and `verify_deterministic_pattern` in
// lockstep with `apps/hub/src/catalog/schema.rs`.
fn has_internal_look_around(nfa: &thompson::NFA) -> bool {
    if nfa.look_set_any().is_empty() {
        return false;
    }
    let states = nfa.states();
    let mut has_look_start = false;
    let mut look_ends = Vec::new();
    for state in states {
        if let thompson::State::Look { look, next } = state {
            match *look {
                Look::Start => has_look_start = true,
                Look::End => look_ends.push(*next),
                _ => return true,
            }
        }
    }
    if has_look_start {
        let mut visited = vec![0u8; states.len()];
        let start = nfa.start_anchored().as_usize();
        visited[start] = 1;
        let mut work = vec![(start, false)];
        while let Some((id, consumed)) = work.pop() {
            let mut push = |next: StateID, next_consumed: bool| {
                let idx = next.as_usize();
                let bit = if next_consumed { 2 } else { 1 };
                if visited[idx] & bit == 0 {
                    visited[idx] |= bit;
                    work.push((idx, next_consumed));
                }
            };
            match &states[id] {
                thompson::State::ByteRange { trans } => push(trans.next, true),
                thompson::State::Sparse(sparse) => {
                    for trans in sparse.transitions.iter() {
                        push(trans.next, true);
                    }
                }
                thompson::State::Dense(dense) => {
                    for &next in dense.transitions.iter() {
                        if next != StateID::ZERO {
                            push(next, true);
                        }
                    }
                }
                thompson::State::Look { look, next } => {
                    if consumed && *look == Look::Start {
                        return true;
                    }
                    push(*next, consumed);
                }
                thompson::State::Union { alternates } => {
                    for &alt in alternates.iter() {
                        push(alt, consumed);
                    }
                }
                thompson::State::BinaryUnion { alt1, alt2 } => {
                    push(*alt1, consumed);
                    push(*alt2, consumed);
                }
                thompson::State::Capture { next, .. } => push(*next, consumed),
                thompson::State::Fail | thompson::State::Match { .. } => {}
            }
        }
    }
    if !look_ends.is_empty() {
        let mut seen = vec![false; states.len()];
        let mut stack = Vec::with_capacity(look_ends.len());
        for next in look_ends {
            let idx = next.as_usize();
            if !seen[idx] {
                seen[idx] = true;
                stack.push(idx);
            }
        }
        while let Some(id) = stack.pop() {
            match &states[id] {
                thompson::State::ByteRange { .. }
                | thompson::State::Sparse(_)
                | thompson::State::Dense(_) => return true,
                thompson::State::Look { next, .. } | thompson::State::Capture { next, .. } => {
                    let idx = next.as_usize();
                    if !seen[idx] {
                        seen[idx] = true;
                        stack.push(idx);
                    }
                }
                thompson::State::Union { alternates } => {
                    for &alt in alternates.iter() {
                        let idx = alt.as_usize();
                        if !seen[idx] {
                            seen[idx] = true;
                            stack.push(idx);
                        }
                    }
                }
                thompson::State::BinaryUnion { alt1, alt2 } => {
                    for alt in [alt1.as_usize(), alt2.as_usize()] {
                        if !seen[alt] {
                            seen[alt] = true;
                            stack.push(alt);
                        }
                    }
                }
                thompson::State::Fail | thompson::State::Match { .. } => {}
            }
        }
    }
    false
}

fn verify_deterministic_pattern(pattern: &str) -> std::result::Result<(), ()> {
    let translated = jsonschema_regex::to_rust_regex(pattern)?;
    if translated.len() > efferian_protocol::INPUT_SCHEMA_PATTERN_SIZE_LIMIT_BYTES {
        return Err(());
    }
    let check_dfa = |nfa: &thompson::NFA,
                     match_kind: MatchKind,
                     start_kind: StartKind|
     -> std::result::Result<(), ()> {
        let dfa = dense::Builder::new()
            .configure(
                dense::Config::new()
                    .match_kind(match_kind)
                    .start_kind(start_kind)
                    .starts_for_each_pattern(false)
                    .dfa_size_limit(Some(
                        efferian_protocol::INPUT_SCHEMA_PATTERN_DENSE_DFA_SIZE_LIMIT_BYTES,
                    ))
                    .determinize_size_limit(Some(
                        efferian_protocol::INPUT_SCHEMA_PATTERN_DETERMINIZE_SIZE_LIMIT_BYTES,
                    )),
            )
            .build_from_nfa(nfa)
            .map_err(|_| ())?;
        let state_bound = dfa.memory_usage() / (dfa.stride() * size_of::<u32>());
        if state_bound > efferian_protocol::INPUT_SCHEMA_PATTERN_MAX_DFA_STATES {
            return Err(());
        }
        let hybrid_cache_bound = dfa
            .memory_usage()
            .saturating_add(efferian_protocol::INPUT_SCHEMA_PATTERN_DETERMINIZE_SIZE_LIMIT_BYTES)
            .saturating_add(nfa.states().len().saturating_mul(16))
            .saturating_add(dfa.stride().saturating_mul(size_of::<u32>()))
            .saturating_add(8 * 1024);
        if hybrid_cache_bound > efferian_protocol::INPUT_SCHEMA_PATTERN_DFA_SIZE_LIMIT_BYTES {
            return Err(());
        }
        Ok(())
    };
    let fwd_nfa = thompson::Compiler::new()
        .configure(thompson::Config::new().nfa_size_limit(Some(
            efferian_protocol::INPUT_SCHEMA_PATTERN_SIZE_LIMIT_BYTES,
        )))
        .build(&translated)
        .map_err(|_| ())?;
    if fwd_nfa
        .states()
        .iter()
        .any(|state| matches!(state, thompson::State::Fail))
    {
        return Err(());
    }
    if has_internal_look_around(&fwd_nfa) {
        return Err(());
    }
    if fwd_nfa.is_always_start_anchored() {
        return check_dfa(&fwd_nfa, MatchKind::LeftmostFirst, StartKind::Anchored);
    }
    let rev_nfa = thompson::Compiler::new()
        .configure(
            thompson::Config::new()
                .reverse(true)
                .which_captures(WhichCaptures::None)
                .nfa_size_limit(Some(
                    efferian_protocol::INPUT_SCHEMA_PATTERN_SIZE_LIMIT_BYTES,
                )),
        )
        .build(&translated)
        .map_err(|_| ())?;
    check_dfa(&fwd_nfa, MatchKind::LeftmostFirst, StartKind::Both)?;
    check_dfa(&rev_nfa, MatchKind::All, StartKind::Anchored)
}

fn check_example(definition: &ToolDefinition, example: &Value, has_account: bool) -> Result<()> {
    let source_error = |issue: ToolValidationError| {
        invalid(&format!("/candidate/definition{}", issue.path), issue.error)
    };
    let summary = definition
        .validate_source_with_summary(has_account)
        .map_err(source_error)?;
    let schema = definition
        .input_schema
        .as_ref()
        .ok_or_else(|| invalid("/candidate/definition/input_schema", "missing schema"))?;
    let schema_options = || {
        jsonschema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .offline()
            .should_validate_formats(false)
            .with_pattern_options(
                jsonschema::PatternOptions::regex()
                    .size_limit(efferian_protocol::INPUT_SCHEMA_PATTERN_SIZE_LIMIT_BYTES)
                    .dfa_size_limit(efferian_protocol::INPUT_SCHEMA_PATTERN_DFA_SIZE_LIMIT_BYTES),
            )
    };
    efferian_protocol::inspect_input_schema(
        schema,
        |target| jsonschema::meta::validate(target).map_err(|_| ()),
        |pattern, is_eager| {
            verify_deterministic_pattern(pattern)?;
            if is_eager {
                return Ok(());
            }
            let probe = serde_json::json!({ "pattern": pattern });
            schema_options().build(&probe).map(drop).map_err(|_| ())
        },
        |path| {
            invalid(
                &truncate_json_pointer(&format!("/candidate/definition/input_schema{path}")),
                "invalid JSON schema",
            )
        },
    )?;
    let validator = schema_options().build(schema).map_err(|error| {
        invalid(
            &truncate_json_pointer(&format!(
                "/candidate/definition/input_schema{}",
                error.instance_path()
            )),
            "invalid JSON schema",
        )
    })?;
    // Union schemas (`anyOf`/`oneOf`) must never enter `Validator::validate`,
    // because `jsonschema` calls unbounded `collect_errors` on branch failure.
    if summary.has_union {
        if !validator.is_valid(example) {
            return Err(invalid(
                "/candidate/example",
                "example violates the input schema",
            ));
        }
    } else {
        validator.validate(example).map_err(|error| {
            invalid(
                &truncate_json_pointer(&format!("/candidate/example{}", error.instance_path())),
                "example violates the input schema",
            )
        })?;
    }
    let arguments = example
        .as_object()
        .ok_or_else(|| invalid("/candidate/example", "expected an example object"))?;
    definition.validate_example(arguments).map_err(source_error)
}

fn digest(value: &Value) -> Result<String> {
    canonical_json_sha256(value).map_err(|_| CliError::message("could not hash deployment inputs"))
}

fn invalid(path: &str, error: impl fmt::Display) -> CliError {
    let pointer = if path.is_empty() { "/" } else { path };
    CliError::message(format!(
        "{}: {error}",
        crate::support::sanitize_problem_text(pointer)
    ))
}
