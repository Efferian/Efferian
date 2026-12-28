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
use serde_json::Value;
use tokio::sync::oneshot;

use super::{conflict, invalid_input};
use crate::http::{ApiError, ApiResult};

const MAX_SCHEMAS: usize = 256;
const MAX_CACHE_BYTES: usize = 64 * 1024 * 1024;
const MAX_PENDING_COMPILES: usize = 64;

type CacheKey = (ToolId, NonZeroU64, String, String);

struct CacheEntry {
    validator: Arc<Validator>,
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

    fn get(&mut self, key: &CacheKey) -> Option<Arc<Validator>> {
        self.entries.get(key).map(|entry| entry.validator.clone())
    }

    /// Inserts a compiled validator and returns any replaced/evicted validators
    /// so the caller drops them outside the `state` lock on the compiler thread.
    fn insert(
        &mut self,
        key: CacheKey,
        validator: Arc<Validator>,
        weight_bytes: usize,
    ) -> Vec<Arc<Validator>> {
        let mut evicted = Vec::new();
        if let Some(previous) = self.entries.remove(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(previous.weight_bytes);
            evicted.push(previous.validator);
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
                evicted.push(entry.validator);
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(weight_bytes);
        self.entries.insert(
            key,
            CacheEntry {
                validator,
                weight_bytes,
            },
        );
        evicted
    }
}

enum CompileJob {
    CheckCandidate {
        candidate: Box<ToolCandidate>,
        reply: oneshot::Sender<ApiResult<Box<ToolCandidate>>>,
    },
    CompileRevision {
        key: CacheKey,
        raw: String,
        expected_kind: ToolKind,
        expected_account: Option<AccountId>,
        expected_node: NodeId,
        max_runtime_ms: u64,
        policy: EgressPolicy,
        reply: oneshot::Sender<ApiResult<(Arc<Validator>, String)>>,
    },
    #[cfg(test)]
    PopulateSchema {
        key: CacheKey,
        schema: Value,
        reply: oneshot::Sender<ApiResult<Arc<Validator>>>,
    },
}

struct CompilerHandle {
    tx: Option<mpsc::SyncSender<CompileJob>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(test)]
type CompileHook = Arc<dyn Fn() + Send + Sync>;

#[cfg(test)]
enum PendingPopulate {
    Ready(Arc<Validator>),
    Queued(oneshot::Receiver<ApiResult<Arc<Validator>>>),
}

/// LRU cache for compiled Draft 2020-12 tool input schemas backed by one
/// dedicated compiler thread (`efferian-schema`). Warm hits stay fully parallel
/// without touching the compiler queue; cold compilations and candidate example
/// checks serialize on a single OS thread so `jsonschema` allocations and LRU
/// evictions stay in one allocator arena and never park Tokio `spawn_blocking`
/// threads used by Control/Auth lanes.
pub(crate) struct SchemaCache {
    state: Arc<Mutex<CacheState>>,
    compiler: Mutex<Option<CompilerHandle>>,
    #[cfg(test)]
    compiles: Arc<AtomicUsize>,
    #[cfg(test)]
    before_compile: Option<CompileHook>,
}

impl Default for SchemaCache {
    fn default() -> Self {
        Self::with_limits(MAX_SCHEMAS, MAX_CACHE_BYTES)
    }
}

impl Drop for SchemaCache {
    fn drop(&mut self) {
        if let Some(mut handle) = self
            .compiler
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            handle.tx.take();
            if let Some(thread) = handle.thread.take() {
                let _ = thread.join();
            }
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
        }
    }

    fn sender(&self) -> ApiResult<mpsc::SyncSender<CompileJob>> {
        let mut guard = self.compiler.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(handle) = guard.as_ref()
            && let Some(tx) = handle.tx.as_ref()
        {
            return Ok(tx.clone());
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
            tx: Some(tx.clone()),
            thread: Some(thread),
        });
        Ok(tx)
    }

    fn enqueue(&self, job: CompileJob) -> ApiResult<()> {
        self.sender()?.try_send(job).map_err(|error| match error {
            mpsc::TrySendError::Full(_) => ApiError::overloaded(),
            mpsc::TrySendError::Disconnected(_) => ApiError::internal(),
        })
    }

    pub(crate) fn get(
        &self,
        id: ToolId,
        version: NonZeroU64,
        definition_digest: &str,
        schema_digest: &str,
    ) -> Option<Arc<Validator>> {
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

    pub(crate) fn validate_with(validator: &Validator, arguments: &Value) -> ApiResult<()> {
        validate(validator, arguments, "/arguments")
    }

    /// Validates a candidate's source invariants and checks its example against
    /// the compiled Draft 2020-12 schema on the dedicated compiler thread
    /// without cloning the schema/example payloads or parking `spawn_blocking`.
    pub(super) async fn check_candidate(
        &self,
        candidate: ToolCandidate,
    ) -> ApiResult<ToolCandidate> {
        let (reply, rx) = oneshot::channel();
        self.enqueue(CompileJob::CheckCandidate {
            candidate: Box::new(candidate),
            reply,
        })?;
        let candidate = rx.await.map_err(|_| ApiError::internal())??;
        Ok(*candidate)
    }

    /// Compiles and caches an immutable revision on the dedicated compiler
    /// thread after re-checking the LRU cache (avoiding duplicate JSON parses
    /// and compilations under concurrent cold misses). Returns `(validator, raw)`
    /// without cloning `raw`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn compile_revision(
        &self,
        id: ToolId,
        version: NonZeroU64,
        definition_digest: String,
        schema_digest: String,
        raw: String,
        expected_kind: ToolKind,
        expected_account: Option<AccountId>,
        expected_node: NodeId,
        max_runtime_ms: u64,
        policy: EgressPolicy,
    ) -> ApiResult<(Arc<Validator>, String)> {
        let key = (id, version, definition_digest, schema_digest);
        let (reply, rx) = oneshot::channel();
        self.enqueue(CompileJob::CompileRevision {
            key,
            raw,
            expected_kind,
            expected_account,
            expected_node,
            max_runtime_ms,
            policy,
            reply,
        })?;
        rx.await.map_err(|_| ApiError::internal())?
    }

    #[cfg(test)]
    fn compile_count(&self) -> usize {
        self.compiles.load(Ordering::Acquire)
    }

    #[cfg(test)]
    fn start_populate(
        &self,
        id: ToolId,
        version: NonZeroU64,
        definition_digest: &str,
        schema_digest: &str,
        schema: &Value,
    ) -> ApiResult<PendingPopulate> {
        let key = (
            id,
            version,
            definition_digest.to_owned(),
            schema_digest.to_owned(),
        );
        if let Some(validator) = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
        {
            return Ok(PendingPopulate::Ready(validator));
        }
        let (reply, rx) = oneshot::channel();
        self.enqueue(CompileJob::PopulateSchema {
            key,
            schema: schema.clone(),
            reply,
        })?;
        Ok(PendingPopulate::Queued(rx))
    }

    #[cfg(test)]
    fn validate(
        &self,
        id: ToolId,
        version: NonZeroU64,
        definition_digest: &str,
        schema_digest: &str,
        schema: &Value,
        arguments: &Value,
    ) -> ApiResult<()> {
        let validator =
            match self.start_populate(id, version, definition_digest, schema_digest, schema)? {
                PendingPopulate::Ready(validator) => validator,
                PendingPopulate::Queued(rx) => {
                    rx.blocking_recv().map_err(|_| ApiError::internal())??
                }
            };
        validate(&validator, arguments, "/arguments")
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
            CompileJob::CompileRevision {
                key,
                raw,
                expected_kind,
                expected_account,
                expected_node,
                max_runtime_ms,
                policy,
                reply,
            } => {
                if reply.is_closed() {
                    continue;
                }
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
                    expected_kind,
                    expected_account,
                    expected_node,
                    max_runtime_ms,
                    &policy,
                    #[cfg(test)]
                    &compiles,
                );
                let _ = reply.send(result);
            }
            #[cfg(test)]
            CompileJob::PopulateSchema { key, schema, reply } => {
                if reply.is_closed() {
                    continue;
                }
                if let Some(validator) = state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&key)
                {
                    let _ = reply.send(Ok(validator));
                    continue;
                }
                if let Some(hook) = &before_compile {
                    hook();
                }
                compiles.fetch_add(1, Ordering::AcqRel);
                let result = compile(&schema).map(|compiled| {
                    let validator = Arc::new(compiled);
                    let weight_bytes =
                        efferian_protocol::estimate_input_schema_cache_bytes(&schema);
                    let evicted = state.lock().unwrap_or_else(PoisonError::into_inner).insert(
                        key,
                        validator.clone(),
                        weight_bytes,
                    );
                    drop(evicted);
                    validator
                });
                let _ = reply.send(result);
            }
        }
    }
}

fn run_check_candidate(mut candidate: Box<ToolCandidate>) -> ApiResult<Box<ToolCandidate>> {
    let has_account = candidate.definition.spec.account_id().is_some();
    candidate
        .definition
        .validate_source(has_account)
        .map_err(|issue| invalid_input(format!("/candidate/definition{}", issue.path)))?;
    let schema = candidate
        .definition
        .input_schema
        .as_ref()
        .ok_or_else(ApiError::internal)?;
    let validator = compile(schema)?;
    let example = Value::Object(std::mem::take(&mut candidate.example));
    let validation = validate(&validator, &example, "/candidate/example");
    drop(validator);
    validation?;
    let Value::Object(example_map) = example else {
        return Err(ApiError::internal());
    };
    candidate.example = example_map;
    Ok(candidate)
}

#[allow(clippy::too_many_arguments)]
fn run_compile_revision(
    state: &Mutex<CacheState>,
    key: CacheKey,
    raw: String,
    expected_kind: ToolKind,
    expected_account: Option<AccountId>,
    expected_node: NodeId,
    max_runtime_ms: u64,
    policy: &EgressPolicy,
    #[cfg(test)] compiles: &AtomicUsize,
) -> ApiResult<(Arc<Validator>, String)> {
    let definition: ToolDefinition =
        serde_json::from_str(&raw).map_err(|_| ApiError::internal())?;
    let schema = definition.input_schema.as_ref().ok_or_else(conflict)?;
    if definition.kind() != expected_kind
        || definition.spec.account_id() != expected_account
        || !matches!(
            definition.spec.target_selector(),
            Some(TargetSelector::Fixed { node_ids }) if node_ids.contains(&expected_node)
        )
        || compute_input_schema_sha256(schema).map_err(|_| ApiError::internal())? != key.3
    {
        return Err(conflict());
    }
    definition
        .validate(max_runtime_ms, max_runtime_ms, policy)
        .map_err(|_| conflict())?;
    #[cfg(test)]
    compiles.fetch_add(1, Ordering::AcqRel);
    let validator = Arc::new(compile(schema)?);
    let weight_bytes = efferian_protocol::estimate_input_schema_cache_bytes(schema);
    let evicted = state.lock().unwrap_or_else(PoisonError::into_inner).insert(
        key,
        validator.clone(),
        weight_bytes,
    );
    drop(evicted);
    drop(definition);
    Ok((validator, raw))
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
    })?;
    // Eagerly meta-validate referenced non-standard subschemas (e.g. `x-*`,
    // `definitions`) and compile unique deferred regexes (`$defs`, standalone
    // `if`/`then`/`else`, `contentSchema`, `$ref` targets) with linear-time regex.
    efferian_protocol::inspect_input_schema(
        schema,
        |target| jsonschema::meta::validate(target).map_err(|_| ()),
        |pattern| {
            let probe = serde_json::json!({ "pattern": pattern });
            options().build(&probe).map(drop).map_err(|_| ())
        },
        |path| {
            invalid_input(efferian_protocol::truncate_json_pointer(&format!(
                "/candidate/definition/input_schema{path}"
            )))
        },
    )?;
    Ok(validator)
}

fn validate(validator: &Validator, value: &Value, path: &str) -> ApiResult<()> {
    validator.validate(value).map_err(|error| {
        let full =
            efferian_protocol::truncate_json_pointer(&format!("{path}{}", error.instance_path()));
        ApiError::new(StatusCode::BAD_REQUEST, error_codes::INVALID_ARGUMENTS)
            .with_extension("path", full.into())
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use super::*;
    use crate::test_support::TestResult;
    use serde_json::json;

    #[test]
    fn only_valid_schemas_are_cached_by_exact_revision_and_digest() -> TestResult {
        let cache = SchemaCache::with_limits(2, MAX_CACHE_BYTES);
        let id = ToolId::new();
        let other_id = ToolId::new();
        let first = NonZeroU64::MIN;
        let second = first.checked_add(1).ok_or("invalid version")?;
        let schema = json!({"type":"object","required":["sku"]});
        let digest = efferian_protocol::compute_input_schema_sha256(&schema)?;
        let arguments = json!({"sku":"A1"});
        let invalid = json!({"type":"object","required":42});
        let bad_digest = efferian_protocol::compute_input_schema_sha256(&invalid)?;

        let def_digest = "a".repeat(64);
        let other_def = "b".repeat(64);
        cache.validate(id, first, &def_digest, &digest, &schema, &arguments)?;
        cache.validate(id, second, &def_digest, &digest, &schema, &arguments)?;
        assert!(
            cache
                .validate(id, first, &other_def, &bad_digest, &invalid, &arguments)
                .is_err()
        );
        assert!(
            cache
                .validate(id, first, &def_digest, &digest, &schema, &json!({}))
                .is_err()
        );
        cache.validate(other_id, first, &def_digest, &digest, &schema, &arguments)?;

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

    #[test]
    fn schema_cache_evicts_lru_entries_when_byte_budget_is_reached() -> TestResult {
        let schema =
            json!({"type":"object","properties":{"sku":{"type":"string","pattern":"^[A-Z0-9]+$"}}});
        let weight = efferian_protocol::estimate_input_schema_cache_bytes(&schema);
        // Budget fits two entries comfortably, but inserting a third must evict the LRU entry.
        let cache = SchemaCache::with_limits(16, weight * 2 + 1);
        let digest = efferian_protocol::compute_input_schema_sha256(&schema)?;
        let def_digest = "c".repeat(64);
        let args = json!({"sku":"A1"});
        let ids = [ToolId::new(), ToolId::new(), ToolId::new()];
        for id in ids {
            cache.validate(id, NonZeroU64::MIN, &def_digest, &digest, &schema, &args)?;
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

    #[test]
    fn schema_cache_singleflight_populates_once_under_concurrent_misses() -> TestResult {
        let first_started = Arc::new(std::sync::Barrier::new(2));
        let release_first = Arc::new(std::sync::Barrier::new(2));
        let hooked = Arc::new(AtomicBool::new(false));
        let hook_started = Arc::clone(&first_started);
        let hook_release = Arc::clone(&release_first);
        let hook_once = Arc::clone(&hooked);
        let mut cache = SchemaCache::default();
        cache.before_compile = Some(Arc::new(move || {
            if !hook_once.swap(true, Ordering::AcqRel) {
                hook_started.wait();
                hook_release.wait();
            }
        }));
        let cache = Arc::new(cache);

        let id = ToolId::new();
        let schema = Arc::new(json!({
            "type": "object",
            "properties": {"sku": {"type": "string", "pattern": "^[A-Z0-9]+$"}}
        }));
        let digest = Arc::new(efferian_protocol::compute_input_schema_sha256(&schema)?);
        let def_digest = Arc::new("d".repeat(64));
        let args = Arc::new(json!({"sku": "A1"}));

        // Start one cold miss and pause the compiler thread before compilation so
        // seven concurrent misses deterministically observe an empty cache and
        // queue behind the in-flight compile.
        let first_cache = Arc::clone(&cache);
        let first_schema = Arc::clone(&schema);
        let first_digest = Arc::clone(&digest);
        let first_def = Arc::clone(&def_digest);
        let first_args = Arc::clone(&args);
        let first_handle = std::thread::spawn(move || {
            first_cache.validate(
                id,
                NonZeroU64::MIN,
                &first_def,
                &first_digest,
                &first_schema,
                &first_args,
            )
        });
        first_started.wait();

        let all_queued = Arc::new(std::sync::Barrier::new(8));
        let mut handles = vec![first_handle];
        for _ in 0..7 {
            let cache = Arc::clone(&cache);
            let schema = Arc::clone(&schema);
            let digest = Arc::clone(&digest);
            let def_digest = Arc::clone(&def_digest);
            let args = Arc::clone(&args);
            let all_queued = Arc::clone(&all_queued);
            handles.push(std::thread::spawn(move || {
                let pending =
                    cache.start_populate(id, NonZeroU64::MIN, &def_digest, &digest, &schema)?;
                all_queued.wait();
                let validator = match pending {
                    PendingPopulate::Ready(validator) => validator,
                    PendingPopulate::Queued(rx) => {
                        rx.blocking_recv().map_err(|_| ApiError::internal())??
                    }
                };
                SchemaCache::validate_with(&validator, &args)
            }));
        }
        all_queued.wait();
        release_first.wait();

        for handle in handles {
            let result = handle.join().map_err(|_| "worker panicked")?;
            result?;
        }
        assert_eq!(cache.compile_count(), 1);
        let state = cache.state.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(state.entries.len(), 1);
        Ok(())
    }
}
