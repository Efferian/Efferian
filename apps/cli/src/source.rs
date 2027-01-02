//! Read, bind and check one deployment before any Hub request.
//! All later steps use this same snapshot, including the example sent to a test.

mod report;
pub(crate) mod yaml;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, fs, io,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
};

use efferian_protocol::{
    AccountId, AccountKind, AccountPin, CanonicalHasher, MAX_API_BODY_BYTES,
    MAX_ERROR_PATH_SEGMENT_BYTES, NodeId, ToolCandidate, ToolDefinition, ToolKind, ToolPlanRequest,
    ToolSpec, ToolValidationError, UpstreamId, ValidationError, ZeroizingBytes,
    canonical_json_sha256, deserialize_strict_json, find_lossy_json_number_path,
    json_fits_byte_limit, sha256_hex, truncate_json_pointer, validate_slug,
    verify_deterministic_pattern,
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

pub(crate) use report::{SourceSummary, check};
use yaml::{Deployment, OperationFile};

use crate::{CliError, Result, support::read_regular_file_with_id};

pub(crate) const MAX_FILE_BYTES: u64 = 256 * 1024;
pub(crate) const MAX_DEPLOYMENT_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_DEPLOYMENT_OPERATIONS: usize = 1_024;

#[derive(Serialize, Deserialize)]
pub(crate) struct Operation {
    pub slug: String,
    pub account: Option<String>,
    pub body: OperationBody,
    pub summary: SourceSummary,
}

#[derive(Serialize, Deserialize)]
pub(crate) enum OperationBody {
    Managed(Box<ManagedSource>),
    Upstream(UpstreamSource),
}

impl OperationBody {
    pub fn account_kind(&self) -> Option<AccountKind> {
        match self {
            Self::Managed(source) => source.definition.spec.expected_account_kind(),
            Self::Upstream(source) => (source.account_mode
                == efferian_protocol::UpstreamAccountMode::SharedAccount)
                .then_some(ToolKind::UpstreamRef.expected_account_kind()),
        }
    }

    fn upstream(&self) -> Option<&str> {
        match self {
            Self::Managed(_) => None,
            Self::Upstream(source) => Some(&source.upstream),
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct ManagedSource {
    pub definition: ToolDefinition,
    pub pinned_node_ids: Option<Vec<NodeId>>,
    pub example: Map<String, Value>,
    pub example_digest: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct UpstreamSource {
    upstream: String,
    pub tool_name: String,
    account_mode: efferian_protocol::UpstreamAccountMode,
    runtime_ms: u64,
    description: Option<String>,
    annotations: Option<efferian_protocol::ToolAnnotations>,
}

impl UpstreamSource {
    pub fn candidate(
        self,
        upstream_id: UpstreamId,
        contract_digest: String,
        account: Option<AccountPin>,
    ) -> ToolCandidate {
        ToolCandidate::Upstream {
            definition: ToolDefinition {
                input_schema: None,
                description: self.description,
                annotations: self.annotations,
                spec: ToolSpec::UpstreamRef {
                    upstream_id,
                    upstream_tool_name: self.tool_name,
                    account_mode: self.account_mode,
                    shared_account_id: account.map(|pin| pin.account_id),
                    runtime_ms: self.runtime_ms,
                },
            },
            contract_digest,
            account,
        }
    }

    fn check_plan_size(&self) -> Result<()> {
        // IDs and contract digests have fixed widths. Use the shortest possible
        // credential version offline. The SDK measures the actual pins at plan.
        let pin = (self.account_mode == efferian_protocol::UpstreamAccountMode::SharedAccount)
            .then(|| AccountPin {
                account_id: AccountId::new(),
                kind: AccountKind::HttpAuth,
                secret_version: std::num::NonZeroU64::MIN,
            });
        let preview = self
            .clone()
            .candidate(UpstreamId::new(), "0".repeat(64), pin);
        sized_plan(preview).map(drop)
    }
}

fn sized_plan(candidate: ToolCandidate) -> Result<ToolCandidate> {
    let request = ToolPlanRequest { candidate };
    if !json_fits_byte_limit(&request, MAX_API_BODY_BYTES) {
        return Err(invalid("/candidate", "plan request exceeds 256 KiB"));
    }
    Ok(request.candidate)
}

/// Compact serialized snapshot of one validated operation so `plan` and `stage`
/// freeze the deployment on disk before any Hub request without retaining all
/// operations' expanded `serde_json::Value` ASTs in memory simultaneously.
pub(crate) struct FrozenOperation {
    pub upstream: Option<String>,
    bytes: Vec<u8>,
}

impl FrozenOperation {
    pub(crate) fn decode(self) -> Result<Operation> {
        Ok(serde_json::from_slice(&self.bytes)?)
    }
}

pub(crate) struct Snapshot {
    pub fingerprint: String,
    pub operations: Vec<FrozenOperation>,
}

pub(crate) type ReadInput<'a> = dyn Fn(&Path, u64) -> Result<(ZeroizingBytes, (u64, u64))> + 'a;

pub(crate) fn load_snapshot(path: &Path) -> Result<Snapshot> {
    load_snapshot_with(path, &read_regular_file_with_id, |_| Ok(()))
}

pub(crate) fn load_snapshot_with(
    path: &Path,
    reader: &ReadInput<'_>,
    mut check_operation: impl FnMut(&Operation) -> Result<()>,
) -> Result<Snapshot> {
    let mut operations = Vec::new();
    let fingerprint = visit_operations_with(path, reader, |operation| {
        check_operation(&operation)?;
        operations.push(FrozenOperation {
            upstream: operation.body.upstream().map(str::to_owned),
            bytes: serde_json::to_vec(&operation)?,
        });
        Ok(())
    })?;
    Ok(Snapshot {
        fingerprint,
        operations,
    })
}

pub(crate) fn visit_operations(
    path: &Path,
    on_operation: impl FnMut(Operation) -> Result<()>,
) -> Result<String> {
    visit_operations_inner(path, &read_regular_file_with_id, true, on_operation)
}

pub(crate) fn visit_operations_with(
    path: &Path,
    reader: &ReadInput<'_>,
    on_operation: impl FnMut(Operation) -> Result<()>,
) -> Result<String> {
    visit_operations_inner(path, reader, true, on_operation)
}

/// Re-read and fingerprint a deployment for a previously prepared artifact
/// without recompiling Draft 2020-12 JSON schemas and regex DFAs. Full schema
/// compilation already ran in `check` and `plan`, and the caller still checks
/// the deployment fingerprint, example digest, review digest and fixed digest.
pub(crate) fn verify_operations(
    path: &Path,
    on_operation: impl FnMut(Operation) -> Result<()>,
) -> Result<String> {
    visit_operations_inner(path, &read_regular_file_with_id, false, on_operation)
}

pub(crate) fn verify_operations_with(
    path: &Path,
    reader: &ReadInput<'_>,
    on_operation: impl FnMut(Operation) -> Result<()>,
) -> Result<String> {
    visit_operations_inner(path, reader, false, on_operation)
}

fn visit_operations_inner(
    path: &Path,
    reader: &ReadInput<'_>,
    compile_schemas: bool,
    mut on_operation: impl FnMut(Operation) -> Result<()>,
) -> Result<String> {
    let mut inputs = Inputs {
        remaining: MAX_DEPLOYMENT_BYTES as u64,
        seen_paths: BTreeMap::new(),
        seen_inodes: BTreeMap::new(),
        reader,
    };
    let mut summary_budget = MAX_DEPLOYMENT_BYTES;
    let document = yaml::document(&inputs.read(path, "")?, "")?;
    let mut deployment: Deployment = yaml::decode(&document, "deployment")?;
    deployment.validate()?;
    let mut names = BTreeSet::new();
    let mut account_uses = BTreeMap::new();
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
            .operation(&raw, &deployment, directory(&path), compile_schemas)
            .map_err(|error| CliError::message(format!("{name}: {error}")))?;
        // A shared account has one immutable kind and target, including when
        // two different deployment bindings resolve to the same account slug.
        if let Some(account) = &operation.account {
            let usage = (
                operation.body.account_kind(),
                operation.body.upstream().map(str::to_owned),
            );
            let previous = account_uses
                .entry(account.clone())
                .or_insert_with(|| usage.clone());
            if *previous != usage {
                return Err(invalid(
                    "/account",
                    format!("{name}: incompatible uses of a shared account"),
                ));
            }
        }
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
        let managed = match &operation.body {
            OperationBody::Managed(source) => Some(source),
            OperationBody::Upstream(_) => None,
        };
        match managed.map(|source| &source.definition.spec) {
            Some(ToolSpec::Script { code, .. }) => hasher
                .update_str(code)
                .map_err(|_| CliError::message("could not hash deployment inputs"))?,
            _ => hasher.update_raw(b"null"),
        }
        hasher.update_raw(br#","example":"#);
        if let Some(source) = managed {
            hasher
                .update_object(&source.example)
                .map_err(|_| CliError::message("could not hash deployment inputs"))?;
        } else {
            hasher.update_raw(b"null");
        }
        hasher.update_raw(br#","schema":"#);
        match managed.and_then(|source| source.definition.input_schema.as_ref()) {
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
    // A prepared file can be deep in a different directory tree from the
    // deployment. Resolve leading parent steps before appending the suffix
    // so two valid absolute names don't combine into an overlong OS path.
    let mut relative = relative;
    let mut current = if relative.starts_with("..") {
        let mut dir = fs::canonicalize(base).map_err(|error| invalid(pointer, error))?;
        while let Ok(rest) = relative.strip_prefix("..") {
            dir.pop();
            relative = rest;
        }
        dir
    } else {
        base.to_path_buf()
    };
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

struct Inputs<'a> {
    remaining: u64,
    seen_paths: BTreeMap<PathBuf, String>,
    seen_inodes: BTreeMap<(u64, u64), String>,
    reader: &'a ReadInput<'a>,
}

impl Inputs<'_> {
    // Charge every reference, even if a different operation already read the file,
    // and reject torn reads if a shared source file or hard-linked inode changes mid-snapshot.
    fn read(&mut self, file: &Path, pointer: &str) -> Result<ZeroizingBytes> {
        let (bytes, file_id) = (self.reader)(file, self.remaining.min(MAX_FILE_BYTES))
            .map_err(|error| invalid(pointer, error))?;
        self.remaining -= bytes.len() as u64;
        let changed = || CliError::message("deployment changed while reading source files");
        let meta = fs::symlink_metadata(file).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                changed()
            } else {
                invalid(pointer, error)
            }
        })?;
        if !meta.file_type().is_file() || (meta.dev(), meta.ino()) != file_id {
            return Err(changed());
        }
        let name = file
            .file_name()
            .ok_or_else(|| invalid(pointer, "expected a regular file"))?;
        let canonical = fs::canonicalize(directory(file))
            .map_err(|error| {
                if error.kind() == io::ErrorKind::NotFound {
                    changed()
                } else {
                    invalid(pointer, error)
                }
            })?
            .join(name);
        let digest = sha256_hex(&bytes);
        match self.seen_paths.entry(canonical) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert(digest.clone());
            }
            std::collections::btree_map::Entry::Occupied(slot) if *slot.get() != digest => {
                return Err(changed());
            }
            std::collections::btree_map::Entry::Occupied(_) => {}
        }
        match self.seen_inodes.entry(file_id) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert(digest);
            }
            std::collections::btree_map::Entry::Occupied(slot) if *slot.get() != digest => {
                return Err(changed());
            }
            std::collections::btree_map::Entry::Occupied(_) => {}
        }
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
        compile_schemas: bool,
    ) -> Result<Operation> {
        if raw.get("upstream_ref").is_some() {
            let file: yaml::UpstreamFile = yaml::decode(raw, "upstream operation")?;
            return file.resolve(deployment);
        }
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
        check_example(&definition, &example, account.is_some(), compile_schemas)?;
        let example_digest = digest(&example)?;
        let Value::Object(example) = example else {
            return Err(invalid("/candidate/example", "expected an example object"));
        };
        // Account IDs are resolved only by plan. Check the known portion here
        // and measure the complete request again after the account lookup.
        let candidate = sized_plan(ToolCandidate::Managed {
            definition,
            example,
            pinned_node_ids,
            account: None,
        })?;
        let ToolCandidate::Managed {
            definition,
            example,
            pinned_node_ids,
            ..
        } = candidate
        else {
            return Err(invalid("/candidate", "expected a managed operation"));
        };
        Ok(Operation {
            slug,
            account,
            summary: SourceSummary::managed(&definition.spec)?,
            body: OperationBody::Managed(Box::new(ManagedSource {
                definition,
                example,
                pinned_node_ids,
                example_digest,
            })),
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

struct ExactMultipleOf {
    divisor: efferian_protocol::ExactMultipleOfDivisor,
}

impl<'i> jsonschema::Keyword<'i> for ExactMultipleOf {
    fn validate(
        &self,
        instance: &'i Value,
    ) -> std::result::Result<(), jsonschema::ValidationError<'i>> {
        if self.is_valid(instance) {
            Ok(())
        } else {
            Err(jsonschema::ValidationError::custom(
                "value is not a multiple of divisor",
            ))
        }
    }

    fn is_valid(&self, instance: &'i Value) -> bool {
        instance
            .as_number()
            .is_none_or(|number| self.divisor.divides(number))
    }
}

fn compile_exact_multiple_of<'a>(
    _parent: &'a serde_json::Map<String, Value>,
    schema: &'a Value,
    _location: jsonschema::paths::Location,
) -> std::result::Result<Box<dyn for<'i> jsonschema::Keyword<'i>>, jsonschema::ValidationError<'a>>
{
    let Some(number) = schema.as_number() else {
        return Err(jsonschema::ValidationError::custom(
            "multipleOf must be a number",
        ));
    };
    let Some(divisor) = efferian_protocol::ExactMultipleOfDivisor::from_number(number) else {
        return Err(jsonschema::ValidationError::custom(
            "multipleOf must be greater than 0",
        ));
    };
    Ok(Box::new(ExactMultipleOf { divisor }))
}

fn check_example(
    definition: &ToolDefinition,
    example: &Value,
    has_account: bool,
    compile_schemas: bool,
) -> Result<()> {
    let source_error = |issue: ToolValidationError| {
        invalid(&format!("/candidate/definition{}", issue.path), issue.error)
    };
    let summary = definition
        .validate_source_with_summary(has_account)
        .map_err(source_error)?;
    if compile_schemas {
        let schema = definition
            .input_schema
            .as_ref()
            .ok_or_else(|| invalid("/candidate/definition/input_schema", "missing schema"))?;
        let schema_options = || {
            jsonschema::options()
                .with_draft(jsonschema::Draft::Draft202012)
                .offline()
                .should_validate_formats(false)
                .with_keyword("multipleOf", compile_exact_multiple_of)
                .with_pattern_options(
                    jsonschema::PatternOptions::regex()
                        .size_limit(efferian_protocol::INPUT_SCHEMA_PATTERN_SIZE_LIMIT_BYTES)
                        .dfa_size_limit(
                            efferian_protocol::INPUT_SCHEMA_PATTERN_DFA_SIZE_LIMIT_BYTES,
                        ),
                )
        };
        efferian_protocol::inspect_input_schema(
            schema,
            |target| jsonschema::meta::validate(target).map_err(|_| ()),
            |pattern, is_eager| {
                verify_deterministic_pattern(pattern).map_err(|_| ())?;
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

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_fixture(root: &Path) -> Result<PathBuf> {
        fs::create_dir_all(root.join("sub"))?;
        let node = NodeId::new();
        fs::write(
            root.join("deploy.yaml"),
            format!(
                "operations:\n  - op1.yaml\n  - op2.yaml\nnode_ids:\n  - {node}\nbindings:\n  python: /bin/python3\n  work: /tmp\n"
            ),
        )?;
        fs::write(root.join("schema.json"), r#"{"type":"object"}"#)?;
        fs::write(root.join("example.json"), "{}")?;
        fs::write(root.join("shared.py"), "print('v1')\n")?;
        fs::write(
            root.join("op1.yaml"),
            "name: op-one\ndescription: first\ninput: schema.json\nexample: example.json\nruntime_ms: 1000\nmax_output_bytes: 4096\nscript:\n  interpreter: python\n  file: shared.py\n  io: text\n  cwd: work\n",
        )?;
        fs::write(
            root.join("op2.yaml"),
            "name: op-two\ndescription: second\ninput: schema.json\nexample: example.json\nruntime_ms: 1000\nmax_output_bytes: 4096\nscript:\n  interpreter: python\n  file: sub/../shared.py\n  io: text\n  cwd: work\n",
        )?;
        Ok(root.join("deploy.yaml"))
    }

    #[test]
    fn shared_source_file_rejects_mid_load_atomic_replacement() -> Result<()> {
        let dir = TempDir(
            std::env::temp_dir().join(format!("efferian-cli-torn-{}", uuid::Uuid::now_v7())),
        );
        let deploy = write_fixture(&dir.0)?;

        // Unchanged shared file read via distinct relative paths succeeds.
        let mut slugs = Vec::new();
        let _ = visit_operations(&deploy, |op| {
            slugs.push(op.slug);
            Ok(())
        })?;
        assert_eq!(slugs, vec!["op-one", "op-two"]);

        // Atomic replacement of `shared.py` between reading op1 and op2 fails.
        let shared = dir.0.join("shared.py");
        let tmp = dir.0.join("shared.py.tmp");
        let err = visit_operations(&deploy, |op| {
            if op.slug == "op-one" {
                fs::write(&tmp, "print('v2')\n")?;
                fs::rename(&tmp, &shared)?;
            }
            Ok(())
        })
        .err()
        .ok_or_else(|| CliError::message("expected torn-read failure"))?;
        assert!(
            err.to_string()
                .contains("deployment changed while reading source files"),
            "unexpected error: {err}"
        );

        // In-place overwrite through a hard-linked alias is also detected via (dev, ino).
        let alias = dir.0.join("alias.py");
        fs::hard_link(&shared, &alias)?;
        fs::write(
            dir.0.join("op2.yaml"),
            "name: op-two\ndescription: second\ninput: schema.json\nexample: example.json\nruntime_ms: 1000\nmax_output_bytes: 4096\nscript:\n  interpreter: python\n  file: alias.py\n  io: text\n  cwd: work\n",
        )?;
        let err = visit_operations(&deploy, |op| {
            if op.slug == "op-one" {
                fs::write(&shared, "print('v3')\n")?;
            }
            Ok(())
        })
        .err()
        .ok_or_else(|| CliError::message("expected hardlink torn-read failure"))?;
        assert!(
            err.to_string()
                .contains("deployment changed while reading source files"),
            "unexpected error: {err}"
        );
        Ok(())
    }
}
