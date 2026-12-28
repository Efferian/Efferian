//! Draft 2020-12 validation. Only immutable revisions enter the cache.

#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{
    num::NonZeroU64,
    sync::{Arc, Mutex, PoisonError, mpsc},
};

use efferian_protocol::{
    AccountId, EgressPolicy, NodeId, TargetSelector, ToolCandidate, ToolDefinition, ToolId,
    ToolKind, compute_input_schema_sha256, error_codes,
};
use hashlink::LruCache;
use http::StatusCode;
use jsonschema::{Draft, PatternOptions, Validator};
use regex_automata::{
    dfa::{StartKind, dense},
    nfa::thompson::{self, WhichCaptures},
};
use serde_json::Value;
use tokio::sync::oneshot;

use super::{conflict, invalid_input};
use crate::http::{ApiError, ApiResult};

const MAX_SCHEMAS: usize = 256;
const MAX_CACHE_BYTES: usize = 64 * 1024 * 1024;
const MAX_PENDING_COMPILES: usize = 64;

type CacheKey = (ToolId, NonZeroU64, String, String);

pub(crate) struct CompiledSchema {
    validator: Validator,
    has_union: bool,
}

struct CacheEntry {
    schema: Arc<CompiledSchema>,
    weight_bytes: usize,
}

struct CacheState {
    entries: LruCache<CacheKey, CacheEntry>,
    total_bytes: usize,
    max_entries: usize,
    max_bytes: usize,
}

impl CacheState {
    fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            entries: LruCache::new(max_entries),
            total_bytes: 0,
            max_entries,
            max_bytes,
        }
    }

    fn get(&mut self, key: &CacheKey) -> Option<Arc<CompiledSchema>> {
        self.entries.get(key).map(|entry| entry.schema.clone())
    }

    /// Inserts a compiled schema and returns any replaced/evicted schemas
    /// so the caller drops them outside the `state` lock on the compiler thread.
    fn insert(
        &mut self,
        key: CacheKey,
        schema: Arc<CompiledSchema>,
        weight_bytes: usize,
    ) -> Vec<Arc<CompiledSchema>> {
        let mut evicted = Vec::new();
        if let Some(previous) = self.entries.remove(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(previous.weight_bytes);
            evicted.push(previous.schema);
        }
        if weight_bytes > self.max_bytes {
            return evicted;
        }
        while !self.entries.is_empty()
            && (self.entries.len() >= self.max_entries
                || self.total_bytes.saturating_add(weight_bytes) > self.max_bytes)
        {
            if let Some((_, entry)) = self.entries.remove_lru() {
                self.total_bytes = self.total_bytes.saturating_sub(entry.weight_bytes);
                evicted.push(entry.schema);
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(weight_bytes);
        self.entries.insert(
            key,
            CacheEntry {
                schema,
                weight_bytes,
            },
        );
        evicted
    }
}

pub(crate) struct RevisionCompileRequest {
    pub(crate) tool_id: ToolId,
    pub(crate) version: NonZeroU64,
    pub(crate) definition_digest: String,
    pub(crate) schema_digest: String,
    pub(crate) raw: String,
    pub(crate) expected_kind: ToolKind,
    pub(crate) expected_account: Option<AccountId>,
    pub(crate) expected_node: NodeId,
    pub(crate) max_runtime_ms: u64,
    pub(crate) policy: EgressPolicy,
}

enum CompileJob {
    CheckCandidate {
        candidate: Box<ToolCandidate>,
        reply: oneshot::Sender<ApiResult<(Box<ToolCandidate>, CompiledSchema)>>,
    },
    CompileRevision {
        request: Box<RevisionCompileRequest>,
        reply: oneshot::Sender<ApiResult<(Arc<CompiledSchema>, String)>>,
    },
}

struct CompilerHandle {
    tx: mpsc::SyncSender<CompileJob>,
    thread: std::thread::JoinHandle<()>,
}

#[cfg(test)]
type CompileHook = Arc<dyn Fn() + Send + Sync>;

/// LRU cache for compiled Draft 2020-12 tool input schemas backed by one
/// dedicated compiler thread (`efferian-schema`). Warm hits and candidate
/// example validation run concurrently without touching the compiler queue;
/// cold compilations and LRU evictions serialize on a single OS thread so they
/// never park Tokio `spawn_blocking` threads used by Control/Auth lanes.
/// Compiled `regex::Regex` validators keep lazy per-thread `Pool<Cache>`
/// buffers across concurrent `AppState::run_cpu` workers, accounted for in
/// `summarize_input_schema`.
pub(crate) struct SchemaCache {
    state: Arc<Mutex<CacheState>>,
    compiler: Mutex<Option<CompilerHandle>>,
    #[cfg(test)]
    compiles: Arc<AtomicUsize>,
    #[cfg(test)]
    before_compile: Option<CompileHook>,
    #[cfg(test)]
    after_enqueue: Option<CompileHook>,
}

impl Default for SchemaCache {
    fn default() -> Self {
        Self::with_limits(MAX_SCHEMAS, MAX_CACHE_BYTES)
    }
}

impl Drop for SchemaCache {
    fn drop(&mut self) {
        if let Some(CompilerHandle { tx, thread }) = self
            .compiler
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            drop(tx);
            let _ = thread.join();
        }
    }
}

impl SchemaCache {
    fn with_limits(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            state: Arc::new(Mutex::new(CacheState::new(max_entries, max_bytes))),
            compiler: Mutex::new(None),
            #[cfg(test)]
            compiles: Arc::new(AtomicUsize::new(0)),
            #[cfg(test)]
            before_compile: None,
            #[cfg(test)]
            after_enqueue: None,
        }
    }

    fn sender(&self) -> ApiResult<mpsc::SyncSender<CompileJob>> {
        let mut guard = self.compiler.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(handle) = guard.as_ref() {
            return Ok(handle.tx.clone());
        }
        let (tx, rx) = mpsc::sync_channel::<CompileJob>(MAX_PENDING_COMPILES);
        let state = Arc::clone(&self.state);
        #[cfg(test)]
        let compiles = Arc::clone(&self.compiles);
        #[cfg(test)]
        let before_compile = self.before_compile.clone();
        let thread = std::thread::Builder::new()
            .name("efferian-schema".into())
            .spawn(move || {
                run_compiler(
                    rx,
                    state,
                    #[cfg(test)]
                    compiles,
                    #[cfg(test)]
                    before_compile,
                );
            })
            .map_err(|_| ApiError::internal())?;
        *guard = Some(CompilerHandle {
            tx: tx.clone(),
            thread,
        });
        Ok(tx)
    }

    fn enqueue(&self, job: CompileJob) -> ApiResult<()> {
        self.sender()?.try_send(job).map_err(|error| match error {
            mpsc::TrySendError::Full(_) => ApiError::overloaded(),
            mpsc::TrySendError::Disconnected(_) => ApiError::internal(),
        })?;
        #[cfg(test)]
        if let Some(hook) = &self.after_enqueue {
            hook();
        }
        Ok(())
    }

    pub(crate) fn get(
        &self,
        id: ToolId,
        version: NonZeroU64,
        definition_digest: &str,
        schema_digest: &str,
    ) -> Option<Arc<CompiledSchema>> {
        let key = (
            id,
            version,
            definition_digest.to_owned(),
            schema_digest.to_owned(),
        );
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
    }

    pub(crate) fn validate_with(schema: &CompiledSchema, arguments: &Value) -> ApiResult<()> {
        validate(
            schema,
            arguments,
            "/arguments",
            "arguments violate the input schema",
        )
    }

    pub(super) fn validate_example(schema: &CompiledSchema, example: &Value) -> ApiResult<()> {
        validate(
            schema,
            example,
            "/candidate/example",
            "example violates the input schema",
        )
    }

    /// Validates a candidate's source invariants and compiles its Draft 2020-12
    /// schema on the dedicated compiler thread without running example
    /// validation on the single compiler thread (avoiding HOL-blocking other
    /// `/plan`, `/put`, and cold `/test` compilations).
    pub(super) async fn check_candidate(
        &self,
        candidate: ToolCandidate,
    ) -> ApiResult<(ToolCandidate, CompiledSchema)> {
        let (reply, rx) = oneshot::channel();
        self.enqueue(CompileJob::CheckCandidate {
            candidate: Box::new(candidate),
            reply,
        })?;
        let (candidate, compiled) = rx.await.map_err(|_| ApiError::internal())??;
        Ok((*candidate, compiled))
    }

    /// Compiles and caches an immutable revision on the dedicated compiler
    /// thread after re-checking the LRU cache (avoiding duplicate JSON parses
    /// and compilations under concurrent cold misses). Returns `(schema, raw)`
    /// without cloning `raw`.
    pub(crate) async fn compile_revision(
        &self,
        request: RevisionCompileRequest,
    ) -> ApiResult<(Arc<CompiledSchema>, String)> {
        let (reply, rx) = oneshot::channel();
        self.enqueue(CompileJob::CompileRevision {
            request: Box::new(request),
            reply,
        })?;
        rx.await.map_err(|_| ApiError::internal())?
    }

    #[cfg(test)]
    fn compile_count(&self) -> usize {
        self.compiles.load(Ordering::Acquire)
    }
}

fn run_compiler(
    rx: mpsc::Receiver<CompileJob>,
    state: Arc<Mutex<CacheState>>,
    #[cfg(test)] compiles: Arc<AtomicUsize>,
    #[cfg(test)] before_compile: Option<CompileHook>,
) {
    while let Ok(job) = rx.recv() {
        match job {
            CompileJob::CheckCandidate { candidate, reply } => {
                if reply.is_closed() {
                    continue;
                }
                let result = run_check_candidate(candidate);
                let _ = reply.send(result);
            }
            CompileJob::CompileRevision { request, reply } => {
                if reply.is_closed() {
                    continue;
                }
                let RevisionCompileRequest {
                    tool_id,
                    version,
                    definition_digest,
                    schema_digest,
                    raw,
                    expected_kind,
                    expected_account,
                    expected_node,
                    max_runtime_ms,
                    policy,
                } = *request;
                let key = (tool_id, version, definition_digest, schema_digest);
                if let Some(validator) = state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&key)
                {
                    let _ = reply.send(Ok((validator, raw)));
                    continue;
                }
                let result = run_compile_revision(
                    &state,
                    key,
                    raw,
                    RevisionCompileTarget {
                        expected_kind,
                        expected_account,
                        expected_node,
                        max_runtime_ms,
                        policy,
                    },
                    #[cfg(test)]
                    &compiles,
                    #[cfg(test)]
                    before_compile.as_ref(),
                );
                let _ = reply.send(result);
            }
        }
    }
}

fn run_check_candidate(
    candidate: Box<ToolCandidate>,
) -> ApiResult<(Box<ToolCandidate>, CompiledSchema)> {
    let has_account = candidate.definition.spec.account_id().is_some();
    let summary = candidate
        .definition
        .validate_source_with_summary(has_account)
        .map_err(|issue| {
            invalid_input(format!("/candidate/definition{}", issue.path))
                .with_validation_error(issue.error)
        })?;
    let schema = candidate
        .definition
        .input_schema
        .as_ref()
        .ok_or_else(ApiError::internal)?;
    let validator = compile(schema)?;
    Ok((
        candidate,
        CompiledSchema {
            validator,
            has_union: summary.has_union,
        },
    ))
}

struct RevisionCompileTarget {
    expected_kind: ToolKind,
    expected_account: Option<AccountId>,
    expected_node: NodeId,
    max_runtime_ms: u64,
    policy: EgressPolicy,
}

fn run_compile_revision(
    state: &Mutex<CacheState>,
    key: CacheKey,
    raw: String,
    target: RevisionCompileTarget,
    #[cfg(test)] compiles: &AtomicUsize,
    #[cfg(test)] before_compile: Option<&CompileHook>,
) -> ApiResult<(Arc<CompiledSchema>, String)> {
    let definition: ToolDefinition =
        serde_json::from_str(&raw).map_err(|_| ApiError::internal())?;
    let schema = definition.input_schema.as_ref().ok_or_else(conflict)?;
    if definition.kind() != target.expected_kind
        || definition.spec.account_id() != target.expected_account
        || !matches!(
            definition.spec.target_selector(),
            Some(TargetSelector::Fixed { node_ids }) if node_ids.contains(&target.expected_node)
        )
        || compute_input_schema_sha256(schema).map_err(|_| ApiError::internal())? != key.3
    {
        return Err(conflict());
    }
    let summary = definition
        .validate_with_summary(target.max_runtime_ms, target.max_runtime_ms, &target.policy)
        .map_err(|_| conflict())?
        .ok_or_else(conflict)?;
    #[cfg(test)]
    if let Some(hook) = before_compile {
        hook();
    }
    #[cfg(test)]
    compiles.fetch_add(1, Ordering::AcqRel);
    let validator = compile(schema).map_err(|_| conflict())?;
    let compiled = Arc::new(CompiledSchema {
        validator,
        has_union: summary.has_union,
    });
    let evicted = state.lock().unwrap_or_else(PoisonError::into_inner).insert(
        key,
        compiled.clone(),
        summary.cache_bytes,
    );
    drop(evicted);
    drop(definition);
    Ok((compiled, raw))
}

fn verify_deterministic_pattern(pattern: &str) -> Result<(), ()> {
    let translated = jsonschema_regex::to_rust_regex(pattern)?;
    dense::Builder::new()
        .thompson(
            thompson::Config::new()
                .which_captures(WhichCaptures::None)
                .nfa_size_limit(Some(
                    efferian_protocol::INPUT_SCHEMA_PATTERN_SIZE_LIMIT_BYTES,
                )),
        )
        .configure(
            dense::Config::new()
                .start_kind(StartKind::Unanchored)
                .dfa_size_limit(Some(
                    efferian_protocol::INPUT_SCHEMA_PATTERN_DENSE_DFA_SIZE_LIMIT_BYTES,
                ))
                .determinize_size_limit(Some(
                    efferian_protocol::INPUT_SCHEMA_PATTERN_DETERMINIZE_SIZE_LIMIT_BYTES,
                )),
        )
        .build(&translated)
        .map(drop)
        .map_err(|_| ())
}

fn compile(schema: &Value) -> ApiResult<Validator> {
    let options = || {
        jsonschema::options()
            .with_draft(Draft::Draft202012)
            .offline()
            .should_validate_formats(false)
            .with_pattern_options(
                PatternOptions::regex()
                    .size_limit(efferian_protocol::INPUT_SCHEMA_PATTERN_SIZE_LIMIT_BYTES)
                    .dfa_size_limit(efferian_protocol::INPUT_SCHEMA_PATTERN_DFA_SIZE_LIMIT_BYTES),
            )
    };
    let validator = options().build(schema).map_err(|error| {
        invalid_input(efferian_protocol::truncate_json_pointer(&format!(
            "/candidate/definition/input_schema{}",
            error.instance_path()
        )))
        .with_detail("invalid JSON schema")
    })?;
    // Eagerly meta-validate referenced non-standard subschemas (e.g. `x-*`,
    // `definitions`), verify every unique pattern builds a bounded
    // deterministic DFA (preventing PikeVM CPU fallback), and compile deferred
    // regexes (`$defs`, standalone `if`/`then`/`else`, `contentSchema`,
    // `$ref` targets) with linear-time regex.
    efferian_protocol::inspect_input_schema(
        schema,
        |target| jsonschema::meta::validate(target).map_err(|_| ()),
        |pattern, is_eager| {
            verify_deterministic_pattern(pattern)?;
            if is_eager {
                return Ok(());
            }
            let probe = serde_json::json!({ "pattern": pattern });
            options().build(&probe).map(drop).map_err(|_| ())
        },
        |path| {
            invalid_input(efferian_protocol::truncate_json_pointer(&format!(
                "/candidate/definition/input_schema{path}"
            )))
            .with_detail("invalid JSON schema")
        },
    )?;
    Ok(validator)
}

fn validate(
    compiled: &CompiledSchema,
    value: &Value,
    path: &str,
    detail: &'static str,
) -> ApiResult<()> {
    // Union schemas (`anyOf`/`oneOf`) must never enter `Validator::validate`,
    // because `jsonschema` calls unbounded `collect_errors` on branch failure.
    if compiled.has_union {
        if compiled.validator.is_valid(value) {
            return Ok(());
        }
        return Err(
            ApiError::new(StatusCode::BAD_REQUEST, error_codes::INVALID_ARGUMENTS)
                .with_detail(detail)
                .with_extension(
                    "path",
                    efferian_protocol::truncate_json_pointer(path).into(),
                ),
        );
    }
    compiled.validator.validate(value).map_err(|error| {
        let full =
            efferian_protocol::truncate_json_pointer(&format!("{path}{}", error.instance_path()));
        ApiError::new(StatusCode::BAD_REQUEST, error_codes::INVALID_ARGUMENTS)
            .with_detail(detail)
            .with_extension("path", full.into())
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use super::*;
    use crate::test_support::TestResult;
    use efferian_protocol::{IoMode, ToolSpec};
    use serde_json::json;

    fn make_compile_request(
        tool_id: ToolId,
        version: NonZeroU64,
        definition_digest: &str,
        node_id: NodeId,
        schema: Value,
    ) -> Result<(RevisionCompileRequest, String), Box<dyn std::error::Error + Send + Sync>> {
        let schema_digest = compute_input_schema_sha256(&schema)?;
        let definition = ToolDefinition {
            description: Some("schema cache test tool".into()),
            input_schema: Some(schema),
            annotations: None,
            spec: ToolSpec::Command {
                program: "echo".into(),
                io: IoMode::Json,
                args: Vec::new(),
                cwd: "/tmp".into(),
                env: std::collections::BTreeMap::new(),
                account_id: None,
                target_selector: TargetSelector::Fixed {
                    node_ids: vec![node_id],
                },
                runtime_ms: 5_000,
                max_output_bytes: 1_024,
            },
        };
        let raw = serde_json::to_string(&definition)?;
        let request = RevisionCompileRequest {
            tool_id,
            version,
            definition_digest: definition_digest.to_owned(),
            schema_digest: schema_digest.clone(),
            raw,
            expected_kind: ToolKind::Command,
            expected_account: None,
            expected_node: node_id,
            max_runtime_ms: 60_000,
            policy: EgressPolicy::default(),
        };
        Ok((request, schema_digest))
    }

    async fn compile_and_validate(
        cache: &SchemaCache,
        request: RevisionCompileRequest,
        arguments: &Value,
    ) -> ApiResult<()> {
        let validator = match cache.get(
            request.tool_id,
            request.version,
            &request.definition_digest,
            &request.schema_digest,
        ) {
            Some(validator) => validator,
            None => cache.compile_revision(request).await?.0,
        };
        SchemaCache::validate_with(&validator, arguments)
    }

    #[tokio::test]
    async fn only_valid_schemas_are_cached_by_exact_revision_and_digest() -> TestResult {
        let cache = SchemaCache::with_limits(2, MAX_CACHE_BYTES);
        let id = ToolId::new();
        let other_id = ToolId::new();
        let node = NodeId::new();
        let first = NonZeroU64::MIN;
        let second = first.checked_add(1).ok_or("invalid version")?;
        let schema = json!({"type":"object","required":["sku"]});
        let arguments = json!({"sku":"A1"});
        // Structurally valid schema that fails specifically in `compile(schema)`
        // so the test exercises `compile(schema).map_err(|_| conflict())?`.
        let invalid = json!({
            "type": "object",
            "properties": {"sku": {"type": "string", "pattern": "["}}
        });

        let def_digest = "a".repeat(64);
        let other_def = "b".repeat(64);
        let (req_first, digest) =
            make_compile_request(id, first, &def_digest, node, schema.clone())?;
        let (req_second, _) = make_compile_request(id, second, &def_digest, node, schema.clone())?;
        let (req_invalid, invalid_digest) =
            make_compile_request(id, first, &other_def, node, invalid)?;
        let (req_empty_args, _) =
            make_compile_request(id, first, &def_digest, node, schema.clone())?;
        let (req_other, _) = make_compile_request(other_id, first, &def_digest, node, schema)?;

        compile_and_validate(&cache, req_first, &arguments).await?;
        compile_and_validate(&cache, req_second, &arguments).await?;
        let compiles_before_invalid = cache.compile_count();
        let invalid_err = compile_and_validate(&cache, req_invalid, &arguments)
            .await
            .err()
            .ok_or("expected invalid schema to fail")?;
        assert_eq!(cache.compile_count(), compiles_before_invalid + 1);
        assert_eq!(
            axum::response::IntoResponse::into_response(invalid_err).status(),
            StatusCode::CONFLICT
        );
        assert!(cache.get(id, first, &other_def, &invalid_digest).is_none());
        assert!(
            compile_and_validate(&cache, req_empty_args, &json!({}))
                .await
                .is_err()
        );
        compile_and_validate(&cache, req_other, &arguments).await?;

        assert!(cache.get(id, first, &def_digest, &digest).is_some());
        assert!(cache.get(id, first, &other_def, &digest).is_none());
        let cached = cache.state.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(
            cached
                .entries
                .contains_key(&(id, first, def_digest.clone(), digest.clone()))
        );
        assert!(cached.entries.contains_key(&(
            other_id,
            first,
            def_digest.clone(),
            digest.clone()
        )));
        assert!(
            !cached
                .entries
                .contains_key(&(id, second, def_digest, digest))
        );
        Ok(())
    }

    #[tokio::test]
    async fn schema_cache_evicts_lru_entries_when_byte_budget_is_reached() -> TestResult {
        let schema =
            json!({"type":"object","properties":{"sku":{"type":"string","pattern":"^[A-Z0-9]+$"}}});
        let weight = efferian_protocol::summarize_input_schema(&schema)?.cache_bytes;
        // Budget fits two entries comfortably, but inserting a third must evict the LRU entry.
        let cache = SchemaCache::with_limits(16, weight * 2 + 1);
        let node = NodeId::new();
        let def_digest = "c".repeat(64);
        let args = json!({"sku":"A1"});
        let ids = [ToolId::new(), ToolId::new(), ToolId::new()];
        let mut digest = String::new();
        for id in ids {
            let (req, schema_digest) =
                make_compile_request(id, NonZeroU64::MIN, &def_digest, node, schema.clone())?;
            digest = schema_digest;
            compile_and_validate(&cache, req, &args).await?;
        }
        assert!(
            cache
                .get(ids[0], NonZeroU64::MIN, &def_digest, &digest)
                .is_none()
        );
        assert!(
            cache
                .get(ids[1], NonZeroU64::MIN, &def_digest, &digest)
                .is_some()
        );
        assert!(
            cache
                .get(ids[2], NonZeroU64::MIN, &def_digest, &digest)
                .is_some()
        );
        let state = cache.state.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(state.entries.len(), 2);
        assert_eq!(state.total_bytes, weight * 2);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn schema_cache_singleflight_populates_once_under_concurrent_misses() -> TestResult {
        let first_started = Arc::new(tokio::sync::Notify::new());
        let all_enqueued = Arc::new(tokio::sync::Notify::new());
        let enqueued = Arc::new(AtomicUsize::new(0));
        let release_first = Arc::new(std::sync::Barrier::new(2));
        let hooked = Arc::new(AtomicBool::new(false));

        let hook_started = Arc::clone(&first_started);
        let hook_release = Arc::clone(&release_first);
        let hook_once = Arc::clone(&hooked);
        let hook_enqueued = Arc::clone(&enqueued);
        let hook_all_enqueued = Arc::clone(&all_enqueued);

        let mut cache = SchemaCache::default();
        cache.before_compile = Some(Arc::new(move || {
            if !hook_once.swap(true, Ordering::AcqRel) {
                hook_started.notify_one();
                hook_release.wait();
            }
        }));
        cache.after_enqueue = Some(Arc::new(move || {
            if hook_enqueued.fetch_add(1, Ordering::AcqRel) + 1 == 8 {
                hook_all_enqueued.notify_one();
            }
        }));
        let cache = Arc::new(cache);

        let id = ToolId::new();
        let node = NodeId::new();
        let schema = json!({
            "type": "object",
            "properties": {"sku": {"type": "string", "pattern": "^[A-Z0-9]+$"}}
        });
        let def_digest = "d".repeat(64);
        let args = Arc::new(json!({"sku": "A1"}));

        struct BarrierGuard(Option<Arc<std::sync::Barrier>>);
        impl BarrierGuard {
            fn release(&mut self) {
                if let Some(barrier) = self.0.take() {
                    barrier.wait();
                }
            }
        }
        impl Drop for BarrierGuard {
            fn drop(&mut self) {
                self.release();
            }
        }

        // Start one cold miss through production `compile_revision` and pause
        // the compiler thread before compilation so seven concurrent misses
        // deterministically enqueue behind the in-flight compile.
        let (first_req, schema_digest) =
            make_compile_request(id, NonZeroU64::MIN, &def_digest, node, schema.clone())?;
        let first_cache = Arc::clone(&cache);
        let first_args = Arc::clone(&args);
        let first_task = tokio::spawn(async move {
            let (validator, _) = first_cache.compile_revision(first_req).await?;
            SchemaCache::validate_with(&validator, &first_args)
        });
        first_started.notified().await;
        let mut release_guard = BarrierGuard(Some(Arc::clone(&release_first)));
        assert!(
            cache
                .get(id, NonZeroU64::MIN, &def_digest, &schema_digest)
                .is_none()
        );

        let mut tasks = vec![first_task];
        for _ in 0..7 {
            let (req, _) =
                make_compile_request(id, NonZeroU64::MIN, &def_digest, node, schema.clone())?;
            let cache = Arc::clone(&cache);
            let args = Arc::clone(&args);
            tasks.push(tokio::spawn(async move {
                let (validator, _) = cache.compile_revision(req).await?;
                SchemaCache::validate_with(&validator, &args)
            }));
        }
        if enqueued.load(Ordering::Acquire) < 8 {
            all_enqueued.notified().await;
        }
        assert_eq!(enqueued.load(Ordering::Acquire), 8);
        release_guard.release();

        for task in tasks {
            let result = task.await.map_err(|_| "worker panicked")?;
            result?;
        }
        assert_eq!(cache.compile_count(), 1);
        let state = cache.state.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(state.entries.len(), 1);
        Ok(())
    }
}
