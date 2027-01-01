//! Draft 2020-12 validation. Only immutable revisions enter the cache.

#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{
    collections::HashMap,
    num::NonZeroU64,
    sync::{Arc, Mutex, PoisonError, mpsc},
};

use efferian_protocol::{
    AccountId, DiscoveredUpstreamTool, EgressPolicy, NodeId, TargetSelector, ToolDefinition,
    ToolId, ToolKind, compute_input_schema_sha256, error_codes, verify_deterministic_pattern,
};
use hashlink::LruCache;
use http::StatusCode;
use jsonschema::{Draft, PatternOptions, Validator};
use serde_json::Value;
use tokio::sync::oneshot;

use super::{conflict, invalid_input};
use crate::http::{ApiError, ApiResult};

const MAX_SCHEMAS: usize = 256;
// Sized so every practical regex-heavy schema (up to
// `MAX_INPUT_SCHEMA_PATTERNS = 32` at `cache_bytes(SCHEMA_REGEX_CACHE_THREADS)`
// ≈ 41 MiB of regex engines + caches, plus typical structural weight) can
// occupy a cache slot instead of recompiling on every `/test` request.
const MAX_CACHE_BYTES: usize = 48 * 1024 * 1024;
const MAX_PENDING_COMPILES: usize = 64;
pub(crate) const SCHEMA_REGEX_VALIDATORS: usize = 4;
const MAX_CANDIDATE_COMPILES: usize = SCHEMA_REGEX_VALIDATORS;
const MAX_PENDING_TEST_PREPARES: usize = 64;
const MAX_TEST_PREPARES: usize = SCHEMA_REGEX_VALIDATORS;
/// Distinct threads that can retain per-thread `regex-automata` `Pool<Cache>`
/// slots on a cached `Validator`: the dedicated compiler thread (which can
/// claim the owner slot via `precompute_property_pattern_indices`) plus the
/// `SCHEMA_REGEX_VALIDATORS` validation workers.
const SCHEMA_REGEX_CACHE_THREADS: usize = SCHEMA_REGEX_VALIDATORS + 1;
const MAX_PENDING_VALIDATIONS: usize = 64;

type CacheKey = (ToolId, NonZeroU64, String, String);
type InFlightKey = (
    CacheKey,
    ToolKind,
    Option<AccountId>,
    NodeId,
    u64,
    EgressPolicy,
);

pub(crate) struct CompiledSchema {
    validator: Validator,
    has_union: bool,
    has_patterns: bool,
}

impl CompiledSchema {
    pub(crate) fn has_patterns(&self) -> bool {
        self.has_patterns
    }
}

struct CacheEntry {
    schema: Arc<CompiledSchema>,
    weight_bytes: usize,
}

type InFlightWaiter = oneshot::Sender<ApiResult<Arc<CompiledSchema>>>;

struct CacheState {
    entries: LruCache<CacheKey, CacheEntry>,
    in_flight: HashMap<InFlightKey, Vec<InFlightWaiter>>,
    in_flight_waiters: usize,
    total_bytes: usize,
    max_entries: usize,
    max_bytes: usize,
}

impl CacheState {
    fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            entries: LruCache::new(max_entries),
            in_flight: HashMap::new(),
            in_flight_waiters: 0,
            total_bytes: 0,
            max_entries,
            max_bytes,
        }
    }

    fn take_in_flight(&mut self, flight_key: &InFlightKey) -> Vec<InFlightWaiter> {
        let waiters = self.in_flight.remove(flight_key).unwrap_or_default();
        self.in_flight_waiters = self.in_flight_waiters.saturating_sub(waiters.len());
        waiters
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

struct CompileJob {
    flight_key: Box<InFlightKey>,
    request: Box<RevisionCompileRequest>,
    reply: oneshot::Sender<ApiResult<(Arc<CompiledSchema>, String)>>,
}

struct CompilerHandle {
    tx: mpsc::SyncSender<CompileJob>,
    thread: std::thread::JoinHandle<()>,
}

type ValidationJob = Box<dyn FnOnce() + Send + 'static>;

struct ValidatorPoolHandle {
    tx: mpsc::SyncSender<ValidationJob>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

#[cfg(test)]
type CompileHook = Arc<dyn Fn() + Send + Sync>;

/// LRU cache for compiled Draft 2020-12 tool input schemas backed by one
/// dedicated compiler thread (`efferian-schema`) and a lazy fixed pool of
/// `SCHEMA_REGEX_VALIDATORS` threads (`efferian-schema-val-*`) for cached
/// schemas containing regex patterns. Because cached regex validators run
/// exclusively on the compiler thread (`precompute_property_pattern_indices`)
/// and those fixed OS threads, `regex-automata::util::pool::Pool` can never
/// retain more than `SCHEMA_REGEX_CACHE_THREADS` (`SCHEMA_REGEX_VALIDATORS + 1`)
/// lazy DFA caches across its owner slot and all 8 thread-id shards combined,
/// accounted for via `InputSchemaSummary::cache_bytes(SCHEMA_REGEX_CACHE_THREADS)`.
pub(crate) struct SchemaCache {
    state: Arc<Mutex<CacheState>>,
    compiler: Mutex<Option<CompilerHandle>>,
    validators: Mutex<Option<ValidatorPoolHandle>>,
    candidate_pending: Arc<tokio::sync::Semaphore>,
    candidate_compiles: Arc<tokio::sync::Semaphore>,
    test_prepare_pending: Arc<tokio::sync::Semaphore>,
    test_prepares: Arc<tokio::sync::Semaphore>,
    #[cfg(test)]
    compiles: Arc<AtomicUsize>,
    #[cfg(test)]
    before_compile: Option<CompileHook>,
    #[cfg(test)]
    after_enqueue: Option<CompileHook>,
}

pub(super) struct CandidateCompilePermit {
    _compile: tokio::sync::OwnedSemaphorePermit,
    _pending: tokio::sync::OwnedSemaphorePermit,
}

impl CandidateCompilePermit {
    pub(super) fn new(
        compile: tokio::sync::OwnedSemaphorePermit,
        pending: tokio::sync::OwnedSemaphorePermit,
    ) -> Self {
        Self {
            _compile: compile,
            _pending: pending,
        }
    }
}

pub(crate) struct TestPreparePermit {
    _active: tokio::sync::OwnedSemaphorePermit,
    _pending: tokio::sync::OwnedSemaphorePermit,
}

impl TestPreparePermit {
    pub(crate) fn new(
        active: tokio::sync::OwnedSemaphorePermit,
        pending: tokio::sync::OwnedSemaphorePermit,
    ) -> Self {
        Self {
            _active: active,
            _pending: pending,
        }
    }
}

impl Default for SchemaCache {
    fn default() -> Self {
        Self::with_limits(MAX_SCHEMAS, MAX_CACHE_BYTES)
    }
}

fn join_threads(threads: impl IntoIterator<Item = std::thread::JoinHandle<()>>) {
    let current = std::thread::current().id();
    for thread in threads {
        if thread.thread().id() != current {
            let _ = thread.join();
        }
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
            join_threads([thread]);
        }
        if let Some(ValidatorPoolHandle { tx, threads }) = self
            .validators
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            drop(tx);
            join_threads(threads);
        }
    }
}

impl SchemaCache {
    fn with_limits(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            state: Arc::new(Mutex::new(CacheState::new(max_entries, max_bytes))),
            compiler: Mutex::new(None),
            validators: Mutex::new(None),
            candidate_pending: Arc::new(tokio::sync::Semaphore::new(MAX_PENDING_COMPILES)),
            candidate_compiles: Arc::new(tokio::sync::Semaphore::new(MAX_CANDIDATE_COMPILES)),
            test_prepare_pending: Arc::new(tokio::sync::Semaphore::new(MAX_PENDING_TEST_PREPARES)),
            test_prepares: Arc::new(tokio::sync::Semaphore::new(MAX_TEST_PREPARES)),
            #[cfg(test)]
            compiles: Arc::new(AtomicUsize::new(0)),
            #[cfg(test)]
            before_compile: None,
            #[cfg(test)]
            after_enqueue: None,
        }
    }

    fn validator_sender(&self) -> ApiResult<mpsc::SyncSender<ValidationJob>> {
        let mut guard = self
            .validators
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(handle) = guard.as_ref() {
            if handle.threads.iter().all(|thread| !thread.is_finished()) {
                return Ok(handle.tx.clone());
            }
            if let Some(dead) = guard.take() {
                drop(dead.tx);
                join_threads(dead.threads);
            }
        }
        let (tx, rx) = mpsc::sync_channel::<ValidationJob>(MAX_PENDING_VALIDATIONS);
        let shared_rx = Arc::new(Mutex::new(rx));
        let mut threads = Vec::with_capacity(SCHEMA_REGEX_VALIDATORS);
        for index in 0..SCHEMA_REGEX_VALIDATORS {
            let rx = Arc::clone(&shared_rx);
            let spawned = std::thread::Builder::new()
                .name(format!("efferian-schema-val-{index}"))
                .spawn(move || {
                    loop {
                        let job = {
                            let receiver = rx.lock().unwrap_or_else(PoisonError::into_inner);
                            receiver.recv()
                        };
                        let Ok(job) = job else {
                            break;
                        };
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
                    }
                });
            match spawned {
                Ok(thread) => threads.push(thread),
                Err(_) => {
                    drop(tx);
                    drop(shared_rx);
                    join_threads(threads);
                    return Err(ApiError::internal());
                }
            }
        }
        *guard = Some(ValidatorPoolHandle {
            tx: tx.clone(),
            threads,
        });
        Ok(tx)
    }

    /// Runs CPU-bound preparation for a cached regex-bearing schema on the
    /// dedicated `SCHEMA_REGEX_VALIDATORS` thread pool with bounded queue
    /// backpressure (`503 overloaded` when `MAX_PENDING_VALIDATIONS` is full),
    /// keeping `regex-automata`'s per-thread cache pool bounded forever without
    /// consuming `AppState::cpu_offload` permits needed by non-regex traffic.
    /// Returns any rejected job so the caller can offload dropping captured
    /// large JSON ASTs (`arguments`) and `Arc<CompiledSchema>` off Tokio workers.
    pub(crate) async fn run_regex_work<T, F>(
        &self,
        work: F,
    ) -> Result<T, (ApiError, Option<ValidationJob>)>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        let tx = match self.validator_sender() {
            Ok(tx) => tx,
            Err(error) => return Err((error, Some(Box::new(move || drop(work))))),
        };
        let (reply, rx) = oneshot::channel();
        let job: ValidationJob = Box::new(move || {
            if reply.is_closed() {
                return;
            }
            let _ = reply.send(work());
        });
        if let Err(error) = tx.try_send(job) {
            return Err(match error {
                mpsc::TrySendError::Full(job) => (ApiError::overloaded(), Some(job)),
                mpsc::TrySendError::Disconnected(job) => (ApiError::internal(), Some(job)),
            });
        }
        drop(tx);
        rx.await.map_err(|_| (ApiError::internal(), None))
    }

    fn sender(&self) -> ApiResult<mpsc::SyncSender<CompileJob>> {
        let mut guard = self.compiler.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(handle) = guard.as_ref() {
            if !handle.thread.is_finished() {
                return Ok(handle.tx.clone());
            }
            if let Some(dead) = guard.take() {
                drop(dead.tx);
                let _ = dead.thread.join();
            }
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

    /// Reserve a pending queue slot for candidate schema compilation (`/plan`
    /// and `PUT`) before reading the HTTP request body so slow-trickle bursts
    /// fail fast with `503 overloaded` and zero bytes buffered.
    pub(crate) fn try_reserve_candidate_pending(
        &self,
    ) -> ApiResult<tokio::sync::OwnedSemaphorePermit> {
        Arc::clone(&self.candidate_pending)
            .try_acquire_owned()
            .map_err(|_| ApiError::overloaded())
    }

    /// Wait for an active candidate-compile slot while the caller holds its
    /// pre-body pending permit alongside the compact raw bytes (`<= 256 KiB`).
    pub(super) async fn acquire_candidate_compile_slot(
        &self,
    ) -> ApiResult<tokio::sync::OwnedSemaphorePermit> {
        Arc::clone(&self.candidate_compiles)
            .acquire_owned()
            .await
            .map_err(|_| ApiError::internal())
    }

    /// Reserve a pending queue slot for `/test` JSON decoding, argument
    /// digesting, and schema validation before reading the HTTP request body.
    /// Kept strictly separate from `candidate_pending` so `/plan`/`PUT` bursts
    /// never head-of-line block `/test`.
    pub(crate) fn try_reserve_test_prepare_pending(
        &self,
    ) -> ApiResult<tokio::sync::OwnedSemaphorePermit> {
        Arc::clone(&self.test_prepare_pending)
            .try_acquire_owned()
            .map_err(|_| ApiError::overloaded())
    }

    /// Wait for an active `/test` preparation slot while the caller holds its
    /// pre-body pending permit alongside the compact raw bytes (`<= 256 KiB`).
    pub(crate) async fn acquire_test_prepare_slot(
        &self,
    ) -> ApiResult<tokio::sync::OwnedSemaphorePermit> {
        Arc::clone(&self.test_prepares)
            .acquire_owned()
            .await
            .map_err(|_| ApiError::internal())
    }

    /// Synchronously validates a candidate's source invariants and compiles
    /// its Draft 2020-12 schema for immediate example validation.
    pub(super) fn check_candidate_sync(definition: &ToolDefinition) -> ApiResult<CompiledSchema> {
        let has_account = definition.spec.account_id().is_some();
        let summary = definition
            .validate_source_with_summary(has_account)
            .map_err(|issue| {
                invalid_input(format!("/candidate/definition{}", issue.path))
                    .with_validation_error(issue.error)
            })?;
        let schema = definition
            .input_schema
            .as_ref()
            .ok_or_else(ApiError::internal)?;
        Ok(CompiledSchema {
            validator: compile(schema)?,
            has_union: summary.has_union,
            has_patterns: summary.pattern_count > 0,
        })
    }

    /// The frozen contract has already passed the structural budgets. Compile
    /// and discard each validator in turn under the same permit as managed
    /// examples. Do not copy provider-controlled paths into diagnostics.
    pub(super) fn check_upstream_schemas(tool: &DiscoveredUpstreamTool) -> ApiResult<()> {
        for (schema, field) in [
            (Some(&tool.input_schema), "input_schema"),
            (tool.output_schema.as_ref(), "output_schema"),
        ] {
            if let Some(schema) = schema {
                compile(schema).map_err(|_| {
                    invalid_input(format!("/candidate/definition/{field}"))
                        .with_detail("invalid JSON schema")
                })?;
            }
        }
        Ok(())
    }

    /// Compiles and caches an immutable revision on the dedicated compiler
    /// thread while coalescing concurrent cold misses for the exact same
    /// revision and validation target even across LRU eviction or schemas
    /// exceeding the LRU byte budget. Returns `(schema, raw)` without cloning
    /// `raw`.
    pub(crate) async fn compile_revision(
        &self,
        request: RevisionCompileRequest,
    ) -> ApiResult<(Arc<CompiledSchema>, String)> {
        let key = (
            request.tool_id,
            request.version,
            request.definition_digest.clone(),
            request.schema_digest.clone(),
        );
        let flight_key = (
            key,
            request.expected_kind,
            request.expected_account,
            request.expected_node,
            request.max_runtime_ms,
            request.policy.clone(),
        );
        enum RevisionWait {
            Leader(oneshot::Receiver<ApiResult<(Arc<CompiledSchema>, String)>>),
            Follower(String, oneshot::Receiver<ApiResult<Arc<CompiledSchema>>>),
        }

        let tx = self.sender()?;
        let wait = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let mut pending = state
                .in_flight
                .len()
                .saturating_add(state.in_flight_waiters);
            if pending >= MAX_PENDING_COMPILES {
                // Reclaim follower slots whose callers already disconnected
                // before rejecting unrelated cold compiles as overloaded.
                let mut live_waiters = 0usize;
                for waiters in state.in_flight.values_mut() {
                    waiters.retain(|waiter| !waiter.is_closed());
                    live_waiters = live_waiters.saturating_add(waiters.len());
                }
                state.in_flight_waiters = live_waiters;
                pending = state
                    .in_flight
                    .len()
                    .saturating_add(state.in_flight_waiters);
            }
            if pending >= MAX_PENDING_COMPILES {
                return Err(ApiError::overloaded());
            }
            if let Some(waiters) = state.in_flight.get_mut(&flight_key) {
                let (reply, rx) = oneshot::channel();
                waiters.push(reply);
                state.in_flight_waiters += 1;
                RevisionWait::Follower(request.raw, rx)
            } else {
                let (reply, rx) = oneshot::channel();
                tx.try_send(CompileJob {
                    flight_key: Box::new(flight_key.clone()),
                    request: Box::new(request),
                    reply,
                })
                .map_err(|error| match error {
                    mpsc::TrySendError::Full(_) => ApiError::overloaded(),
                    mpsc::TrySendError::Disconnected(_) => ApiError::internal(),
                })?;
                state.in_flight.insert(flight_key, Vec::new());
                RevisionWait::Leader(rx)
            }
        };
        drop(tx);
        #[cfg(test)]
        if let Some(hook) = &self.after_enqueue {
            hook();
        }
        match wait {
            RevisionWait::Follower(raw, rx) => {
                let compiled = rx.await.map_err(|_| ApiError::internal())??;
                Ok((compiled, raw))
            }
            RevisionWait::Leader(rx) => rx.await.map_err(|_| ApiError::internal())?,
        }
    }

    #[cfg(test)]
    fn compile_count(&self) -> usize {
        self.compiles.load(Ordering::Acquire)
    }
}

struct CompilerExitGuard<'a> {
    state: &'a Mutex<CacheState>,
}

impl Drop for CompilerExitGuard<'_> {
    fn drop(&mut self) {
        let drained: Vec<_> = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.in_flight_waiters = 0;
            guard.in_flight.drain().collect()
        };
        drop(drained);
    }
}

fn run_compiler(
    rx: mpsc::Receiver<CompileJob>,
    state: Arc<Mutex<CacheState>>,
    #[cfg(test)] compiles: Arc<AtomicUsize>,
    #[cfg(test)] before_compile: Option<CompileHook>,
) {
    // Declared before `rx` so exit or unwind drops `rx` first (disconnecting
    // callers) and then drains any remaining in-flight waiters outside the
    // state lock.
    let _exit_guard = CompilerExitGuard { state: &state };
    let rx = rx;
    while let Ok(job) = rx.recv() {
        let CompileJob {
            flight_key,
            request,
            reply,
        } = job;
        let cancelled = {
            let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
            let waiters_closed = guard
                .in_flight
                .get(&flight_key)
                .is_none_or(|waiters| waiters.iter().all(oneshot::Sender::is_closed));
            if reply.is_closed() && waiters_closed {
                Some(guard.take_in_flight(&flight_key))
            } else {
                None
            }
        };
        if let Some(cancelled) = cancelled {
            drop(cancelled);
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
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_compile_revision(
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
            )
        }))
        .unwrap_or_else(|_| Err(ApiError::internal()));
        let waiters = state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take_in_flight(&flight_key);
        match result {
            Ok((compiled, raw)) => {
                for waiter in waiters {
                    let _ = waiter.send(Ok(Arc::clone(&compiled)));
                }
                let _ = reply.send(Ok((compiled, raw)));
            }
            Err(err) => {
                for waiter in waiters {
                    let _ = waiter.send(Err(err.clone()));
                }
                let _ = reply.send(Err(err));
            }
        }
    }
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
    if efferian_protocol::first_lossy_json_number_offset(raw.as_bytes()).is_some() {
        return Err(conflict());
    }
    let definition: ToolDefinition = serde_json::from_str(&raw).map_err(|_| conflict())?;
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
    let cached = state
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&key);
    if let Some(cached) = cached {
        drop(definition);
        return Ok((cached, raw));
    }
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
        has_patterns: summary.pattern_count > 0,
    });
    let evicted = state.lock().unwrap_or_else(PoisonError::into_inner).insert(
        key,
        compiled.clone(),
        summary.cache_bytes(SCHEMA_REGEX_CACHE_THREADS),
    );
    drop(evicted);
    drop(definition);
    Ok((compiled, raw))
}

struct ExactMultipleOf {
    divisor: efferian_protocol::ExactMultipleOfDivisor,
}

impl<'i> jsonschema::Keyword<'i> for ExactMultipleOf {
    fn validate(&self, instance: &'i Value) -> Result<(), jsonschema::ValidationError<'i>> {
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
) -> Result<Box<dyn for<'i> jsonschema::Keyword<'i>>, jsonschema::ValidationError<'a>> {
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

fn compile(schema: &Value) -> ApiResult<Validator> {
    let options = || {
        jsonschema::options()
            .with_draft(Draft::Draft202012)
            .offline()
            .should_validate_formats(false)
            .with_keyword("multipleOf", compile_exact_multiple_of)
            .with_pattern_options(
                PatternOptions::regex()
                    .size_limit(efferian_protocol::INPUT_SCHEMA_PATTERN_SIZE_LIMIT_BYTES)
                    .dfa_size_limit(efferian_protocol::INPUT_SCHEMA_PATTERN_DFA_SIZE_LIMIT_BYTES),
            )
    };
    // Fail fast before `jsonschema::options().build`: meta-validate referenced
    // non-standard subschemas (`x-*`, `definitions`), check every unique
    // pattern builds a bounded deterministic DFA that fits inside the runtime
    // lazy DFA cache without PikeVM fallback, and compile deferred regexes.
    efferian_protocol::inspect_input_schema(
        schema,
        |target| jsonschema::meta::validate(target).map_err(|_| ()),
        |pattern, is_eager| {
            verify_deterministic_pattern(pattern).map_err(|_| ())?;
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
    options().build(schema).map_err(|error| {
        invalid_input(efferian_protocol::truncate_json_pointer(&format!(
            "/candidate/definition/input_schema{}",
            error.instance_path()
        )))
        .with_detail("invalid JSON schema")
    })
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

    #[derive(Clone, Default)]
    struct ReleaseSignal(Arc<(Mutex<bool>, std::sync::Condvar)>);

    impl ReleaseSignal {
        fn wait(&self) {
            let (lock, cvar) = &*self.0;
            let mut released = lock.lock().unwrap_or_else(PoisonError::into_inner);
            while !*released {
                released = cvar.wait(released).unwrap_or_else(PoisonError::into_inner);
            }
        }

        fn release(&self) {
            let (lock, cvar) = &*self.0;
            *lock.lock().unwrap_or_else(PoisonError::into_inner) = true;
            cvar.notify_all();
        }
    }

    struct ReleaseGuard(ReleaseSignal);

    impl ReleaseGuard {
        fn release(&self) {
            self.0.release();
        }
    }

    impl Drop for ReleaseGuard {
        fn drop(&mut self) {
            self.0.release();
        }
    }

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
        let weight = efferian_protocol::summarize_input_schema(&schema)?
            .cache_bytes(SCHEMA_REGEX_CACHE_THREADS);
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
        let release_first = ReleaseSignal::default();
        let hooked = Arc::new(AtomicBool::new(false));

        let hook_started = Arc::clone(&first_started);
        let hook_release = release_first.clone();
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
        let release_guard = ReleaseGuard(release_first);

        let id = ToolId::new();
        let node = NodeId::new();
        let schema = json!({
            "type": "object",
            "properties": {"sku": {"type": "string", "pattern": "^[A-Z0-9]+$"}}
        });
        let def_digest = "d".repeat(64);
        let args = Arc::new(json!({"sku": "A1"}));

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
        tokio::time::timeout(std::time::Duration::from_secs(5), first_started.notified())
            .await
            .map_err(|_| "timed out waiting for first_started")?;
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
            tokio::time::timeout(std::time::Duration::from_secs(5), all_enqueued.notified())
                .await
                .map_err(|_| "timed out waiting for all_enqueued")?;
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
        assert!(state.in_flight.is_empty());
        assert_eq!(state.in_flight_waiters, 0);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn schema_cache_singleflight_coalesces_oversized_evicted_and_isolates_targets()
    -> TestResult {
        // 1. Concurrent cold misses on a valid schema exceeding `max_bytes`
        //    (never retained in LRU) coalesce into a single compile while a
        //    concurrent request with a mismatched `expected_node` remains
        //    isolated and fails with `409 Conflict`.
        let first_started = Arc::new(tokio::sync::Notify::new());
        let all_enqueued = Arc::new(tokio::sync::Notify::new());
        let enqueued = Arc::new(AtomicUsize::new(0));
        let release_first = ReleaseSignal::default();
        let hooked = Arc::new(AtomicBool::new(false));

        let hook_started = Arc::clone(&first_started);
        let hook_release = release_first.clone();
        let hook_once = Arc::clone(&hooked);
        let hook_enqueued = Arc::clone(&enqueued);
        let hook_all_enqueued = Arc::clone(&all_enqueued);

        let mut cache = SchemaCache::with_limits(16, 1);
        cache.before_compile = Some(Arc::new(move || {
            if !hook_once.swap(true, Ordering::AcqRel) {
                hook_started.notify_one();
                hook_release.wait();
            }
        }));
        cache.after_enqueue = Some(Arc::new(move || {
            if hook_enqueued.fetch_add(1, Ordering::AcqRel) + 1 == 5 {
                hook_all_enqueued.notify_one();
            }
        }));
        let cache = Arc::new(cache);
        let release_first_guard = ReleaseGuard(release_first);

        let id = ToolId::new();
        let node = NodeId::new();
        let other_node = NodeId::new();
        let schema = json!({"type": "object", "required": ["sku"]});
        let def_digest = "e".repeat(64);

        let (first_req, _) =
            make_compile_request(id, NonZeroU64::MIN, &def_digest, node, schema.clone())?;
        let first_cache = Arc::clone(&cache);
        let first_task = tokio::spawn(async move { first_cache.compile_revision(first_req).await });
        tokio::time::timeout(std::time::Duration::from_secs(5), first_started.notified())
            .await
            .map_err(|_| "timed out waiting for oversized first_started")?;

        let mut ok_tasks = vec![first_task];
        for _ in 0..3 {
            let (req, _) =
                make_compile_request(id, NonZeroU64::MIN, &def_digest, node, schema.clone())?;
            let cache = Arc::clone(&cache);
            ok_tasks.push(tokio::spawn(
                async move { cache.compile_revision(req).await },
            ));
        }
        let (mut bad_req, _) =
            make_compile_request(id, NonZeroU64::MIN, &def_digest, node, schema.clone())?;
        bad_req.expected_node = other_node;
        let bad_cache = Arc::clone(&cache);
        let bad_task = tokio::spawn(async move { bad_cache.compile_revision(bad_req).await });

        if enqueued.load(Ordering::Acquire) < 5 {
            tokio::time::timeout(std::time::Duration::from_secs(5), all_enqueued.notified())
                .await
                .map_err(|_| "timed out waiting for oversized all_enqueued")?;
        }
        release_first_guard.release();
        for task in ok_tasks {
            let (compiled, _) = task.await.map_err(|_| "worker panicked")??;
            SchemaCache::validate_with(&compiled, &json!({"sku": "A1"}))?;
        }
        let err = bad_task
            .await
            .map_err(|_| "worker panicked")?
            .err()
            .ok_or("expected concurrent mismatched target node to fail")?;
        assert_eq!(
            axum::response::IntoResponse::into_response(err).status(),
            StatusCode::CONFLICT
        );
        assert_eq!(cache.compile_count(), 1);
        {
            let state = cache.state.lock().unwrap_or_else(PoisonError::into_inner);
            assert!(state.entries.is_empty());
            assert!(state.in_flight.is_empty());
            assert_eq!(state.in_flight_waiters, 0);
        }

        // 2. Interleaved `A1 - B - A2` under 1-entry LRU deterministically
        //    enqueues `B` before `A2` and still coalesces `A1` and `A2` into
        //    one compile for `A` even when `B` subsequently evicts `A`.
        let a_started = Arc::new(tokio::sync::Notify::new());
        let b_enqueued = Arc::new(tokio::sync::Notify::new());
        let all_three = Arc::new(tokio::sync::Notify::new());
        let queued = Arc::new(AtomicUsize::new(0));
        let release_a = ReleaseSignal::default();
        let a_hooked = Arc::new(AtomicBool::new(false));

        let ha_started = Arc::clone(&a_started);
        let ha_release = release_a.clone();
        let ha_once = Arc::clone(&a_hooked);
        let ha_queued = Arc::clone(&queued);
        let ha_b = Arc::clone(&b_enqueued);
        let ha_all = Arc::clone(&all_three);

        let mut lru1 = SchemaCache::with_limits(1, MAX_CACHE_BYTES);
        lru1.before_compile = Some(Arc::new(move || {
            if !ha_once.swap(true, Ordering::AcqRel) {
                ha_started.notify_one();
                ha_release.wait();
            }
        }));
        lru1.after_enqueue = Some(Arc::new(move || {
            let count = ha_queued.fetch_add(1, Ordering::AcqRel) + 1;
            if count == 2 {
                ha_b.notify_one();
            } else if count == 3 {
                ha_all.notify_one();
            }
        }));
        let lru1 = Arc::new(lru1);
        let release_a_guard = ReleaseGuard(release_a);

        let id_a = ToolId::new();
        let id_b = ToolId::new();
        let (req_a1, _) =
            make_compile_request(id_a, NonZeroU64::MIN, &def_digest, node, schema.clone())?;
        let (req_b, _) =
            make_compile_request(id_b, NonZeroU64::MIN, &def_digest, node, schema.clone())?;
        let (req_a2, _) = make_compile_request(id_a, NonZeroU64::MIN, &def_digest, node, schema)?;

        let c1 = Arc::clone(&lru1);
        let t_a1 = tokio::spawn(async move { c1.compile_revision(req_a1).await });
        tokio::time::timeout(std::time::Duration::from_secs(5), a_started.notified())
            .await
            .map_err(|_| "timed out waiting for a_started")?;
        let c2 = Arc::clone(&lru1);
        let t_b = tokio::spawn(async move { c2.compile_revision(req_b).await });
        if queued.load(Ordering::Acquire) < 2 {
            tokio::time::timeout(std::time::Duration::from_secs(5), b_enqueued.notified())
                .await
                .map_err(|_| "timed out waiting for b_enqueued")?;
        }
        let c3 = Arc::clone(&lru1);
        let t_a2 = tokio::spawn(async move { c3.compile_revision(req_a2).await });
        if queued.load(Ordering::Acquire) < 3 {
            tokio::time::timeout(std::time::Duration::from_secs(5), all_three.notified())
                .await
                .map_err(|_| "timed out waiting for all_three")?;
        }
        release_a_guard.release();
        t_a1.await.map_err(|_| "worker panicked")??;
        t_b.await.map_err(|_| "worker panicked")??;
        t_a2.await.map_err(|_| "worker panicked")??;
        assert_eq!(lru1.compile_count(), 2);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn schema_cache_recovers_after_compile_panic() -> TestResult {
        let panic_once = Arc::new(AtomicBool::new(false));
        let hook_once = Arc::clone(&panic_once);
        let started = Arc::new(tokio::sync::Notify::new());
        let follower_joined = Arc::new(tokio::sync::Notify::new());
        let queued = Arc::new(AtomicUsize::new(0));
        let release = ReleaseSignal::default();

        let h_started = Arc::clone(&started);
        let h_release = release.clone();
        let h_queued = Arc::clone(&queued);
        let h_joined = Arc::clone(&follower_joined);

        let mut cache = SchemaCache::default();
        cache.before_compile = Some(Arc::new(move || {
            if !hook_once.swap(true, Ordering::AcqRel) {
                h_started.notify_one();
                h_release.wait();
                std::panic::resume_unwind(Box::new("simulated compiler panic"));
            }
        }));
        cache.after_enqueue = Some(Arc::new(move || {
            if h_queued.fetch_add(1, Ordering::AcqRel) + 1 == 2 {
                h_joined.notify_one();
            }
        }));
        let cache = Arc::new(cache);
        let release_guard = ReleaseGuard(release);
        let id = ToolId::new();
        let node = NodeId::new();
        let schema = json!({"type": "object", "required": ["sku"]});
        let def_digest = "f".repeat(64);

        // 1. Both leader and concurrent follower fail with 500 on panic,
        //    observe exact singleflight counts before release, keep the same
        //    compiler thread alive via `catch_unwind`, and leave zero leaked
        //    in-flight entries or waiters.
        let (req1, _) =
            make_compile_request(id, NonZeroU64::MIN, &def_digest, node, schema.clone())?;
        let (req_follower, _) =
            make_compile_request(id, NonZeroU64::MIN, &def_digest, node, schema.clone())?;
        let c1 = Arc::clone(&cache);
        let leader = tokio::spawn(async move { c1.compile_revision(req1).await });
        tokio::time::timeout(std::time::Duration::from_secs(5), started.notified())
            .await
            .map_err(|_| "timed out waiting for panic leader started")?;
        let c2 = Arc::clone(&cache);
        let follower = tokio::spawn(async move { c2.compile_revision(req_follower).await });
        if queued.load(Ordering::Acquire) < 2 {
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                follower_joined.notified(),
            )
            .await
            .map_err(|_| "timed out waiting for panic follower_joined")?;
        }
        {
            let state = cache.state.lock().unwrap_or_else(PoisonError::into_inner);
            assert_eq!(state.in_flight.len(), 1);
            assert_eq!(state.in_flight_waiters, 1);
        }
        let thread_before_panic = cache
            .compiler
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .ok_or("missing compiler thread")?
            .thread
            .thread()
            .id();
        release_guard.release();
        for res in [
            leader.await.map_err(|_| "leader task panicked")?,
            follower.await.map_err(|_| "follower task panicked")?,
        ] {
            let err = res
                .err()
                .ok_or("expected simulated compile panic to return error")?;
            assert_eq!(
                axum::response::IntoResponse::into_response(err).status(),
                StatusCode::INTERNAL_SERVER_ERROR
            );
        }
        {
            let state = cache.state.lock().unwrap_or_else(PoisonError::into_inner);
            assert!(state.in_flight.is_empty());
            assert_eq!(state.in_flight_waiters, 0);
        }

        // 2. Subsequent compilation on the same compiler thread succeeds cleanly.
        let (req2, _) =
            make_compile_request(id, NonZeroU64::MIN, &def_digest, node, schema.clone())?;
        let (compiled, _) = cache.compile_revision(req2).await?;
        SchemaCache::validate_with(&compiled, &json!({"sku": "A1"}))?;
        let thread_after_panic = cache
            .compiler
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .ok_or("missing compiler thread after recovery")?
            .thread
            .thread()
            .id();
        assert_eq!(thread_before_panic, thread_after_panic);

        // 3. Leader + follower on a failing schema compile both receive 409
        //    (verifying explicit error fan-out rather than dropped oneshot 500).
        let err_started = Arc::new(tokio::sync::Notify::new());
        let err_joined = Arc::new(tokio::sync::Notify::new());
        let err_queued = Arc::new(AtomicUsize::new(0));
        let err_release = ReleaseSignal::default();
        let err_once = Arc::new(AtomicBool::new(false));
        let mut err_cache = SchemaCache::default();
        let es = Arc::clone(&err_started);
        let er = err_release.clone();
        let eo = Arc::clone(&err_once);
        err_cache.before_compile = Some(Arc::new(move || {
            if !eo.swap(true, Ordering::AcqRel) {
                es.notify_one();
                er.wait();
            }
        }));
        let eq = Arc::clone(&err_queued);
        let ej = Arc::clone(&err_joined);
        err_cache.after_enqueue = Some(Arc::new(move || {
            if eq.fetch_add(1, Ordering::AcqRel) + 1 == 2 {
                ej.notify_one();
            }
        }));
        let err_cache = Arc::new(err_cache);
        let err_guard = ReleaseGuard(err_release);
        let bad_schema = json!({"type": "object", "properties": {"s": {"type": "string", "pattern": "[k-y][a-h]{16}[a-d][a-h]*ZZZZ[^\\s\\S]"}}});
        let bad_id = ToolId::new();
        let (bad_req1, _) = make_compile_request(
            bad_id,
            NonZeroU64::MIN,
            &def_digest,
            node,
            bad_schema.clone(),
        )?;
        let (bad_req2, _) =
            make_compile_request(bad_id, NonZeroU64::MIN, &def_digest, node, bad_schema)?;
        let ec1 = Arc::clone(&err_cache);
        let bad_leader = tokio::spawn(async move { ec1.compile_revision(bad_req1).await });
        tokio::time::timeout(std::time::Duration::from_secs(5), err_started.notified())
            .await
            .map_err(|_| "timed out waiting for err_started")?;
        let ec2 = Arc::clone(&err_cache);
        let bad_follower = tokio::spawn(async move { ec2.compile_revision(bad_req2).await });
        if err_queued.load(Ordering::Acquire) < 2 {
            tokio::time::timeout(std::time::Duration::from_secs(5), err_joined.notified())
                .await
                .map_err(|_| "timed out waiting for err_joined")?;
        }
        err_guard.release();
        for res in [
            bad_leader.await.map_err(|_| "bad leader panicked")?,
            bad_follower.await.map_err(|_| "bad follower panicked")?,
        ] {
            let err = res
                .err()
                .ok_or("expected bad schema compile to return 409")?;
            assert_eq!(
                axum::response::IntoResponse::into_response(err).status(),
                StatusCode::CONFLICT
            );
        }

        // 4. Closing the real worker's sender causes the real `efferian-schema`
        //    thread to exit (running `CompilerExitGuard`), draining any pending
        //    `in_flight` waiters and closing their oneshot receivers; the next
        //    miss joins the finished handle in `sender()` and respawns a fresh
        //    worker before registering `in_flight`.
        let id2 = ToolId::new();
        let (req3, _) = make_compile_request(id2, NonZeroU64::MIN, &def_digest, node, schema)?;
        let pending_key = (
            (
                req3.tool_id,
                req3.version,
                req3.definition_digest.clone(),
                req3.schema_digest.clone(),
            ),
            req3.expected_kind,
            req3.expected_account,
            req3.expected_node,
            req3.max_runtime_ms,
            req3.policy.clone(),
        );
        let (waiter_tx, waiter_rx) = oneshot::channel();
        {
            let mut state = cache.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.in_flight.insert(pending_key, vec![waiter_tx]);
            state.in_flight_waiters += 1;
        }
        {
            let mut guard = cache
                .compiler
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let handle = guard.as_mut().ok_or("missing active compiler handle")?;
            let (dummy_tx, _dummy_rx) = mpsc::sync_channel(1);
            let real_tx = std::mem::replace(&mut handle.tx, dummy_tx);
            drop(real_tx);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !handle.thread.is_finished() {
                if std::time::Instant::now() >= deadline {
                    return Err("real compiler thread did not exit after channel close".into());
                }
                std::thread::yield_now();
            }
        }
        assert!(
            waiter_rx.await.is_err(),
            "CompilerExitGuard must drop pending waiter senders on worker exit"
        );
        {
            let state = cache.state.lock().unwrap_or_else(PoisonError::into_inner);
            assert!(state.in_flight.is_empty());
            assert_eq!(state.in_flight_waiters, 0);
        }
        let (compiled2, _) = cache.compile_revision(req3).await?;
        SchemaCache::validate_with(&compiled2, &json!({"sku": "B2"}))?;
        let thread_after_respawn = cache
            .compiler
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .ok_or("missing respawned compiler thread")?
            .thread
            .thread()
            .id();
        assert_ne!(thread_after_panic, thread_after_respawn);
        Ok(())
    }

    #[test]
    fn deterministic_pattern_guard_blocks_hybrid_pikevm_fallback() -> TestResult {
        // Capture-bloated forward NFAs, ReverseSuffix/ReverseAnchored blowups,
        // and unanchored ReverseInner dead-tail patterns (both internal
        // look-arounds and empty character classes) must be rejected upfront.
        let nested_caps = format!("{}a{}", "(".repeat(255), ")".repeat(255));
        let capture_empty_class = format!(
            "{}[k-y][a-h]{{16}}[a-d][a-h]*{}ZZZZ[^\\s\\S]",
            "(".repeat(60),
            ")".repeat(60)
        );
        let reverse_inner_flood = format!(
            "{}[k-s]{}[a-h]{{18}}(?:[a-d][a-h]*t|[a-h]*)(?:ttt+ZZ[01]+|ttZZ[01]+|tZZ(?:[01]?){{8}}[01]+)",
            "(".repeat(140),
            ")".repeat(140)
        );
        for bad_pattern in [
            nested_caps.as_str(),
            "[c-y][ab]{16}a[ab]*ZZZZ",
            "c[ab]{14}a[ab]*$",
            "[e-y][a-d]{16}[ab][a-d]*ZZZZ[e-y]^",
            "[k-y][a-h]{16}[a-d][a-h]*ZZZZ$[k-y]",
            "[k-y][a-h]{16}[a-d][a-h]*ZZZZ$y",
            "(?:^|[k-y][a-h]{16}[a-d][a-h]*ZZZZ)*",
            "^a$b$",
            "^a$z|^ok$",
            "a^b$",
            "a^b$|ok$",
            "(?:^a)+",
            "(?:a$)+",
            "[k-y][a-h]{16}[a-d][a-h]*ZZZZ[^\\s\\S]",
            "[k-y][a-h]{16}[a-d][a-h]*ZZZZ[^\\d\\D]",
            "[k-y][a-h]{16}[a-d][a-h]*ZZZZ[^\\w\\W]",
            "[k-y][a-h]{16}[a-d][a-h]*ZZZZ[^\\x00-\\u{10ffff}]",
            "[k-y][a-h]{16}[a-d][a-h]*ZZZZ\\P{Any}",
            "[k-y][a-h]{16}[a-d][a-h]*ZZZZ[]&&a]",
            "(?:[k-y][a-h]{16}[a-d][a-h]*ZZZZ[^\\s\\S]|ZZZZQQQQ)",
            capture_empty_class.as_str(),
            reverse_inner_flood.as_str(),
            "[k-s][a-h]{18}(?:[a-d][a-h]*t|[a-h]*)(?:ttt+ZZ[01]+|ttZZ[01]+|tZZ(?:[01]?){8}[01]+)",
        ] {
            let schema = json!({
                "type": "object",
                "properties": {"s": {"type": "string", "pattern": bad_pattern}}
            });
            let err = compile(&schema)
                .err()
                .ok_or_else(|| format!("expected deterministic guard to reject {bad_pattern}"))?;
            assert_eq!(
                axum::response::IntoResponse::into_response(err).status(),
                StatusCode::BAD_REQUEST
            );
        }
        // Practical patterns (including start-anchored slug patterns, Unicode
        // shorthand classes, fixed-length dot patterns, and boundary-only
        // mixed-anchor alternations) still pass within the 64 KiB cache bound.
        for good_pattern in [
            "^((?:[a-z]{2})-([0-9]{4}))$",
            "^[a-z0-9][a-z0-9_-]{0,63}$",
            "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
            "^[0-9]{4}-[0-9]{2}-[0-9]{2}$",
            "^v?[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z.-]+)?$",
            "^a$|^b$",
            "^x-|_id$",
            "A(?:\\^B)?1$",
            "\\S+",
            "^\\S\\S$",
            "^\\S+@\\S+$",
            "^.{8}$",
            "^[\\s\\S]{14}$",
            "^$",
            "",
        ] {
            let schema = json!({
                "type": "object",
                "properties": {"s": {"type": "string", "pattern": good_pattern}}
            });
            compile(&schema)?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn compile_revision_returns_overloaded_when_queue_is_full_while_candidate_permits_stay_independent()
    -> TestResult {
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = ReleaseSignal::default();
        let armed = Arc::new(AtomicBool::new(true));
        let enqueued = Arc::new(AtomicUsize::new(0));
        let mut cache = SchemaCache::default();
        let entered_hook = Arc::clone(&entered);
        let release_hook = release.clone();
        let armed_hook = Arc::clone(&armed);
        cache.before_compile = Some(Arc::new(move || {
            if armed_hook.swap(false, Ordering::SeqCst) {
                entered_hook.notify_one();
                release_hook.wait();
            }
        }));
        let enqueued_hook = Arc::clone(&enqueued);
        cache.after_enqueue = Some(Arc::new(move || {
            enqueued_hook.fetch_add(1, Ordering::SeqCst);
        }));
        let cache = Arc::new(cache);
        let release_guard = ReleaseGuard(release);

        let (blocking_req, _) = make_compile_request(
            ToolId::new(),
            NonZeroU64::MIN,
            "sha256:blocking",
            NodeId::new(),
            json!({"type": "object", "properties": {}}),
        )?;
        let entered_wait = entered.notified();
        let blocking = {
            let cache = Arc::clone(&cache);
            tokio::spawn(async move { cache.compile_revision(blocking_req).await })
        };
        tokio::time::timeout(std::time::Duration::from_secs(3), entered_wait).await?;

        // Candidate compilation permits remain immediately available even while
        // the dedicated `efferian-schema` revision compiler thread is blocked,
        // and the candidate pending queue fails fast beyond `MAX_PENDING_COMPILES`.
        let mut permits = Vec::with_capacity(MAX_CANDIDATE_COMPILES);
        for _ in 0..MAX_CANDIDATE_COMPILES {
            let pending = cache.try_reserve_candidate_pending()?;
            let compile = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                cache.acquire_candidate_compile_slot(),
            )
            .await??;
            permits.push(CandidateCompilePermit::new(compile, pending));
        }
        let mut waiting_pending = Vec::with_capacity(MAX_PENDING_COMPILES - MAX_CANDIDATE_COMPILES);
        let mut waiting_active = Vec::with_capacity(MAX_PENDING_COMPILES - MAX_CANDIDATE_COMPILES);
        for _ in 0..(MAX_PENDING_COMPILES - MAX_CANDIDATE_COMPILES) {
            waiting_pending.push(cache.try_reserve_candidate_pending()?);
            let mut fut = Box::pin(cache.acquire_candidate_compile_slot());
            assert!(
                futures_util::poll!(fut.as_mut()).is_pending(),
                "candidate compile semaphore must bound concurrent candidate compiles"
            );
            waiting_active.push(fut);
        }
        match cache.try_reserve_candidate_pending() {
            Err(err) => assert_eq!(
                axum::response::IntoResponse::into_response(err).status(),
                StatusCode::SERVICE_UNAVAILABLE
            ),
            Ok(_) => {
                return Err("expected immediate 503 when candidate compile queue is full".into());
            }
        }
        drop(waiting_active);
        drop(waiting_pending);
        drop(permits);

        // Fill all remaining `MAX_PENDING_COMPILES - 1` pending revision slots
        // so the next distinct revision fails with 503 overloaded.
        let mut queued = Vec::with_capacity(MAX_PENDING_COMPILES - 1);
        for idx in 0..(MAX_PENDING_COMPILES - 1) {
            let cache = Arc::clone(&cache);
            let (req, _) = make_compile_request(
                ToolId::new(),
                NonZeroU64::MIN,
                &format!("sha256:queued-{idx}"),
                NodeId::new(),
                json!({"type": "object", "properties": {}}),
            )?;
            queued.push(tokio::spawn(
                async move { cache.compile_revision(req).await },
            ));
        }
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while enqueued.load(Ordering::SeqCst) < MAX_PENDING_COMPILES {
                tokio::task::yield_now().await;
            }
        })
        .await?;

        let (overflow_req, _) = make_compile_request(
            ToolId::new(),
            NonZeroU64::MIN,
            "sha256:overflow",
            NodeId::new(),
            json!({"type": "object", "properties": {}}),
        )?;
        let error = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            cache.compile_revision(overflow_req),
        )
        .await?
        .err()
        .ok_or("expected Full queue rejection")?;
        assert_eq!(
            axum::response::IntoResponse::into_response(error).status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        release_guard.release();
        blocking.await?.map_err(|err| {
            format!(
                "{:?}",
                axum::response::IntoResponse::into_response(err).status()
            )
        })?;
        for handle in queued {
            handle.await?.map_err(|err| {
                format!(
                    "{:?}",
                    axum::response::IntoResponse::into_response(err).status()
                )
            })?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn compile_revision_prunes_closed_followers_before_overload() -> TestResult {
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = ReleaseSignal::default();
        let armed = Arc::new(std::sync::atomic::AtomicBool::new(true));

        let mut cache = SchemaCache::default();
        let entered_hook = Arc::clone(&entered);
        let release_hook = release.clone();
        let armed_hook = Arc::clone(&armed);
        cache.before_compile = Some(Arc::new(move || {
            if armed_hook.swap(false, Ordering::SeqCst) {
                entered_hook.notify_one();
                release_hook.wait();
            }
        }));
        let cache = Arc::new(cache);
        let release_guard = ReleaseGuard(release);

        let tool_a = ToolId::new();
        let node_a = NodeId::new();
        let (req_a, _) = make_compile_request(
            tool_a,
            NonZeroU64::MIN,
            "sha256:follower-prune-a",
            node_a,
            json!({"type": "object", "properties": {}}),
        )?;
        let entered_wait = entered.notified();
        let leader = {
            let cache = Arc::clone(&cache);
            tokio::spawn(async move { cache.compile_revision(req_a).await })
        };
        tokio::time::timeout(std::time::Duration::from_secs(3), entered_wait).await?;

        // Attach `MAX_PENDING_COMPILES - 1` live followers so total pending
        // waiters equals `MAX_PENDING_COMPILES` and an unrelated revision
        // receives `503 Service Unavailable`.
        let mut followers = Vec::with_capacity(MAX_PENDING_COMPILES - 1);
        for _ in 0..(MAX_PENDING_COMPILES - 1) {
            let (dup_req, _) = make_compile_request(
                tool_a,
                NonZeroU64::MIN,
                "sha256:follower-prune-a",
                node_a,
                json!({"type": "object", "properties": {}}),
            )?;
            let cache = Arc::clone(&cache);
            followers.push(tokio::spawn(async move {
                cache.compile_revision(dup_req).await
            }));
        }
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                let pending = {
                    let state = cache.state.lock().unwrap_or_else(|p| p.into_inner());
                    state.in_flight.len() + state.in_flight_waiters
                };
                if pending == MAX_PENDING_COMPILES {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await?;

        let (req_b, _) = make_compile_request(
            ToolId::new(),
            NonZeroU64::MIN,
            "sha256:follower-prune-b",
            NodeId::new(),
            json!({"type": "object", "properties": {}}),
        )?;
        let mut req_b_fut = std::pin::pin!(cache.compile_revision(req_b));
        let overloaded = match futures_util::poll!(req_b_fut.as_mut()) {
            std::task::Poll::Ready(Err(err)) => err,
            std::task::Poll::Ready(Ok(_)) => return Err("expected 503, got Ok".into()),
            std::task::Poll::Pending => {
                return Err("expected immediate 503 while queue is full, got Pending".into());
            }
        };
        assert_eq!(
            axum::response::IntoResponse::into_response(overloaded).status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        // Cancel half of the followers: `compile_revision` must prune their
        // closed oneshot senders before checking `MAX_PENDING_COMPILES` so an
        // unrelated cold compile is admitted cleanly.
        let cancelled = followers.split_off(followers.len() / 2);
        for handle in cancelled {
            handle.abort();
            let _ = handle.await;
        }
        let (req_c, _) = make_compile_request(
            ToolId::new(),
            NonZeroU64::MIN,
            "sha256:follower-prune-c",
            NodeId::new(),
            json!({"type": "object", "properties": {}}),
        )?;
        // Poll `admitted` synchronously BEFORE releasing `leader` so the
        // closed-follower pruning loop and `in_flight` insertion are proven to
        // execute while `leader` is still blocked on the compiler thread.
        let mut admitted = std::pin::pin!(cache.compile_revision(req_c));
        assert!(
            futures_util::poll!(admitted.as_mut()).is_pending(),
            "cold compile must enqueue behind blocked leader after pruning closed followers"
        );
        {
            let state = cache.state.lock().unwrap_or_else(PoisonError::into_inner);
            assert_eq!(state.in_flight.len(), 2);
            assert_eq!(state.in_flight_waiters, followers.len());
        }
        release_guard.release();
        leader.await?.map_err(|err| {
            format!(
                "{:?}",
                axum::response::IntoResponse::into_response(err).status()
            )
        })?;
        for handle in followers {
            handle.await?.map_err(|err| {
                format!(
                    "{:?}",
                    axum::response::IntoResponse::into_response(err).status()
                )
            })?;
        }
        admitted.await.map_err(|err| {
            format!(
                "{:?}",
                axum::response::IntoResponse::into_response(err).status()
            )
        })?;
        assert_eq!(
            cache
                .state
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .in_flight_waiters,
            0
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn regex_validation_pool_bounds_distinct_threads_under_wave_churn() -> TestResult {
        use std::collections::HashSet;

        let cache = Arc::new(SchemaCache::default());
        let schema = json!({
            "type": "object",
            "properties": {"code": {"type": "string", "pattern": "^[A-Z0-9]{1,128}$"}}
        });
        let (req, _) = make_compile_request(
            ToolId::new(),
            NonZeroU64::MIN,
            "sha256:regex-pool-churn",
            NodeId::new(),
            schema,
        )?;
        let (compiled, _) = cache.compile_revision(req).await?;
        assert!(compiled.has_patterns());

        let seen_threads = Arc::new(Mutex::new(HashSet::new()));
        // Run 8 sequential waves of 16 concurrent callers (128 tasks total) and
        // verify every regex validation executes strictly on the fixed pool.
        for _wave in 0..8 {
            let mut handles = Vec::with_capacity(16);
            for idx in 0..16 {
                let cache = Arc::clone(&cache);
                let compiled = Arc::clone(&compiled);
                let seen = Arc::clone(&seen_threads);
                handles.push(tokio::spawn(async move {
                    let arg = json!({"code": format!("ABC{idx:04}")});
                    cache
                        .run_regex_work(move || {
                            seen.lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .insert(std::thread::current().id());
                            SchemaCache::validate_with(&compiled, &arg)
                        })
                        .await
                        .map_err(|(err, _)| err)?
                }));
            }
            for handle in handles {
                handle.await?.map_err(|err| {
                    format!(
                        "{:?}",
                        axum::response::IntoResponse::into_response(err).status()
                    )
                })?;
            }
        }
        let pool_threads: HashSet<std::thread::ThreadId> = {
            let guard = cache
                .validators
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let handle = guard.as_ref().ok_or("validator pool should be spawned")?;
            handle
                .threads
                .iter()
                .map(|thread| thread.thread().id())
                .collect()
        };
        assert_eq!(pool_threads.len(), SCHEMA_REGEX_VALIDATORS);
        let observed = seen_threads.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(!observed.is_empty());
        assert!(
            observed.iter().all(|id| pool_threads.contains(id)),
            "every regex validation must run on ValidatorPoolHandle threads, not Tokio workers"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn regex_validation_pool_fails_fast_when_queue_full_and_handles_drop_without_self_join()
    -> TestResult {
        let cache = Arc::new(SchemaCache::default());
        let (entered_tx, entered_rx) = mpsc::channel();
        let release = ReleaseSignal::default();
        let release_guard = ReleaseGuard(release.clone());

        // 1. Fill all `SCHEMA_REGEX_VALIDATORS` active threads + `MAX_PENDING_VALIDATIONS`
        //    queued slots and assert the next submission fails fast with `503 overloaded`
        //    while returning the rejected job for off-Tokio dropping.
        let mut active = Vec::with_capacity(SCHEMA_REGEX_VALIDATORS);
        for _ in 0..SCHEMA_REGEX_VALIDATORS {
            let cache = Arc::clone(&cache);
            let entered_tx = entered_tx.clone();
            let release = release.clone();
            active.push(tokio::spawn(async move {
                cache
                    .run_regex_work(move || {
                        let _ = entered_tx.send(());
                        release.wait();
                    })
                    .await
                    .map_err(|(err, _)| err)
            }));
        }
        drop(entered_tx);
        tokio::task::spawn_blocking(move || -> Result<(), String> {
            for idx in 0..SCHEMA_REGEX_VALIDATORS {
                entered_rx
                    .recv_timeout(std::time::Duration::from_secs(3))
                    .map_err(|err| format!("validator worker {idx} did not enter: {err}"))?;
            }
            Ok(())
        })
        .await??;

        let mut queued = Vec::with_capacity(MAX_PENDING_VALIDATIONS);
        for _ in 0..MAX_PENDING_VALIDATIONS {
            let mut fut = Box::pin(cache.run_regex_work(|| ()));
            assert!(
                futures_util::poll!(fut.as_mut()).is_pending(),
                "queued validation should wait behind busy workers"
            );
            queued.push(fut);
        }

        {
            let mut overflow = std::pin::pin!(cache.run_regex_work(|| ()));
            let (err, rejected) = match futures_util::poll!(overflow.as_mut()) {
                std::task::Poll::Ready(Err(pair)) => pair,
                std::task::Poll::Ready(Ok(())) => return Err("expected 503 overloaded".into()),
                std::task::Poll::Pending => {
                    return Err("expected immediate 503, got Pending".into());
                }
            };
            assert!(
                rejected.is_some(),
                "overflow rejection must return the rejected job for off-Tokio dropping"
            );
            assert_eq!(
                axum::response::IntoResponse::into_response(err).status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
        }

        // Cancel queued callers and release active workers.
        drop(queued);
        release_guard.release();
        for handle in active {
            handle.await?.map_err(|err| {
                format!(
                    "{:?}",
                    axum::response::IntoResponse::into_response(err).status()
                )
            })?;
        }

        // 2. Even if a closure drops the last `Arc<SchemaCache>` on a validator
        //    worker thread, `SchemaCache::drop` must skip self-joining (`EDEADLK`).
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (dropped_tx, dropped_rx) = oneshot::channel();
        let cache_in_closure = Arc::clone(&cache);
        let self_drop = tokio::spawn({
            let cache = Arc::clone(&cache);
            async move {
                cache
                    .run_regex_work(move || {
                        let _ = entered_tx.send(());
                        let _ = release_rx.recv();
                        drop(cache_in_closure);
                        let _ = dropped_tx.send(());
                    })
                    .await
                    .map_err(|(err, _)| err)
            }
        });
        tokio::time::timeout(std::time::Duration::from_secs(3), entered_rx).await??;
        self_drop.abort();
        let _ = self_drop.await;
        drop(cache);
        let _ = release_tx.send(());
        tokio::time::timeout(std::time::Duration::from_secs(3), dropped_rx).await??;
        Ok(())
    }

    #[tokio::test]
    async fn unevaluated_properties_with_19_patterns_stays_cached() -> TestResult {
        let mut props = serde_json::Map::new();
        for i in 0..19 {
            props.insert(
                format!("p{i:02}"),
                json!({ "type": "string", "pattern": format!("^[a-z]{{{},64}}$", i + 1) }),
            );
        }
        let schema = json!({
            "type": "object",
            "allOf": [{ "properties": props }],
            "unevaluatedProperties": false,
        });
        let summary = efferian_protocol::summarize_input_schema(&schema)?;
        assert_eq!(summary.pattern_count, 19);
        assert!(
            summary.cache_bytes(SCHEMA_REGEX_CACHE_THREADS) <= MAX_CACHE_BYTES,
            "19-pattern unevaluatedProperties schema should fit SchemaCache"
        );
        let cache = SchemaCache::with_limits(MAX_SCHEMAS, MAX_CACHE_BYTES);
        let tool_id = ToolId::new();
        let version = NonZeroU64::MIN;
        let node = NodeId::new();
        let (request, schema_digest) = make_compile_request(tool_id, version, "def", node, schema)?;
        let (first, _) = cache.compile_revision(request).await.map_err(|err| {
            format!(
                "{:?}",
                axum::response::IntoResponse::into_response(err).status()
            )
        })?;
        let cached = cache
            .get(tool_id, version, "def", &schema_digest)
            .ok_or("expected 19-pattern unevaluatedProperties schema to stay cached")?;
        assert!(Arc::ptr_eq(&first, &cached));
        Ok(())
    }

    #[tokio::test]
    async fn cloned_pattern_properties_pools_trigger_cache_eviction() -> TestResult {
        let make_schema = |tag: usize| {
            let mut props = serde_json::Map::new();
            for i in 0..32 {
                props.insert(
                    format!("p{i:02}"),
                    json!({ "$ref": "#/$defs/Inner", "unevaluatedProperties": false }),
                );
            }
            json!({
                "type": "object",
                "$defs": {
                    "Inner": {
                        "allOf": [{
                            "properties": {
                                "k": {
                                    "type": "object",
                                    "patternProperties": {
                                        format!("^[a-z]{{{},16}}$", tag + 1): true
                                    },
                                    "additionalProperties": false
                                }
                            }
                        }]
                    }
                },
                "properties": props
            })
        };

        let cache = SchemaCache::with_limits(MAX_SCHEMAS, MAX_CACHE_BYTES);
        let version = NonZeroU64::MIN;
        let node = NodeId::new();
        let tool_a = ToolId::new();
        let tool_b = ToolId::new();
        let (req_a, digest_a) = make_compile_request(tool_a, version, "a", node, make_schema(1))?;
        let (req_b, digest_b) = make_compile_request(tool_b, version, "b", node, make_schema(2))?;
        let _ = cache.compile_revision(req_a).await.map_err(|err| {
            format!(
                "{:?}",
                axum::response::IntoResponse::into_response(err).status()
            )
        })?;
        assert!(cache.get(tool_a, version, "a", &digest_a).is_some());
        let _ = cache.compile_revision(req_b).await.map_err(|err| {
            format!(
                "{:?}",
                axum::response::IntoResponse::into_response(err).status()
            )
        })?;
        assert!(
            cache.get(tool_a, version, "a", &digest_a).is_none(),
            "two 33-pool cloned patternProperties schemas must evict the older entry under MAX_CACHE_BYTES"
        );
        assert!(cache.get(tool_b, version, "b", &digest_b).is_some());
        Ok(())
    }

    #[tokio::test]
    async fn compile_revision_rejects_lossy_json_numbers_without_caching() -> TestResult {
        let cache = SchemaCache::with_limits(MAX_SCHEMAS, MAX_CACHE_BYTES);
        let tool_id = ToolId::new();
        let version = NonZeroU64::MIN;
        let node = NodeId::new();
        // Build the request directly from a schema whose JSON contains a lossy
        // binary64 number so `req.schema_digest` matches (unmasking the
        // `first_lossy_json_number_offset` guard ahead of digest verification).
        let lossy_schema: Value = serde_json::from_str(
            r#"{"type":"object","properties":{"n":{"type":"number","minimum":1.0000000000000001e18}},"additionalProperties":false}"#,
        )?;
        let (req, digest) =
            make_compile_request(tool_id, version, "lossy-def", node, lossy_schema)?;
        assert!(efferian_protocol::first_lossy_json_number_offset(req.raw.as_bytes()).is_some());
        let err = cache
            .compile_revision(req)
            .await
            .err()
            .ok_or("expected 409 on lossy JSON number in raw revision")?;
        assert_eq!(
            axum::response::IntoResponse::into_response(err).status(),
            StatusCode::CONFLICT
        );
        assert!(cache.get(tool_id, version, "lossy-def", &digest).is_none());
        assert_eq!(cache.compile_count(), 0);
        Ok(())
    }
}
