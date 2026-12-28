//! Draft 2020-12 validation. Only immutable revisions enter the cache.

use std::{
    num::NonZeroU64,
    sync::{Arc, Mutex, PoisonError},
};

use efferian_protocol::{ToolId, error_codes};
use hashlink::LruCache;
use http::StatusCode;
use jsonschema::{Draft, PatternOptions, Validator};
use serde_json::Value;

use super::invalid_input;
use crate::http::{ApiError, ApiResult};

const MAX_SCHEMAS: usize = 256;
const MAX_CACHE_BYTES: usize = 64 * 1024 * 1024;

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

    fn insert(&mut self, key: CacheKey, validator: Arc<Validator>, weight_bytes: usize) {
        if let Some(previous) = self.entries.remove(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(previous.weight_bytes);
        }
        if weight_bytes > self.max_bytes {
            return;
        }
        while !self.entries.is_empty()
            && (self.entries.len() >= self.max_entries
                || self.total_bytes.saturating_add(weight_bytes) > self.max_bytes)
        {
            if let Some((_, evicted)) = self.entries.remove_lru() {
                self.total_bytes = self.total_bytes.saturating_sub(evicted.weight_bytes);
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
    }
}

pub(crate) struct SchemaCache {
    state: Mutex<CacheState>,
    compile_gate: Mutex<()>,
}

impl Default for SchemaCache {
    fn default() -> Self {
        Self {
            state: Mutex::new(CacheState::new(MAX_SCHEMAS, MAX_CACHE_BYTES)),
            compile_gate: Mutex::new(()),
        }
    }
}

impl SchemaCache {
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

    /// The caller verifies the exact revision, definition digest and schema
    /// digest on the same snapshot before populating the cache.
    pub(crate) fn validate(
        &self,
        id: ToolId,
        version: NonZeroU64,
        definition_digest: &str,
        schema_digest: &str,
        schema: &Value,
        arguments: &Value,
    ) -> ApiResult<()> {
        let key = (
            id,
            version,
            definition_digest.to_owned(),
            schema_digest.to_owned(),
        );
        let cached = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key);
        // Fast-path hits stay fully parallel without touching `compile_gate`.
        // Cold misses serialize through `compile_gate` (outside `state`) to
        // deduplicate concurrent misses on the same key and bound peak compile
        // memory and allocator arenas under multi-thread cache churn.
        let validator = match cached {
            Some(validator) => validator,
            None => {
                let _compile = self
                    .compile_gate
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let rechecked = self
                    .state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&key);
                match rechecked {
                    Some(validator) => validator,
                    None => {
                        let validator = Arc::new(compile(schema)?);
                        let weight_bytes =
                            efferian_protocol::estimate_input_schema_cache_bytes(schema);
                        self.state
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .insert(key, validator.clone(), weight_bytes);
                        validator
                    }
                }
            }
        };
        validate(&validator, arguments, "/arguments")
    }
}

pub(super) fn check_example(schema: &Value, example: &Value) -> ApiResult<()> {
    validate(&compile(schema)?, example, "/candidate/example")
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
    use super::*;
    use crate::test_support::TestResult;
    use serde_json::json;

    #[test]
    fn only_valid_schemas_are_cached_by_exact_revision_and_digest() -> TestResult {
        let cache = SchemaCache {
            state: Mutex::new(CacheState::new(2, MAX_CACHE_BYTES)),
            compile_gate: Mutex::new(()),
        };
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
        let cache = SchemaCache {
            state: Mutex::new(CacheState::new(16, weight * 2 + 1)),
            compile_gate: Mutex::new(()),
        };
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
        let cache = Arc::new(SchemaCache::default());
        let id = ToolId::new();
        let schema = Arc::new(json!({
            "type": "object",
            "properties": {"sku": {"type": "string", "pattern": "^[A-Z0-9]+$"}}
        }));
        let digest = Arc::new(efferian_protocol::compute_input_schema_sha256(&schema)?);
        let def_digest = Arc::new("d".repeat(64));
        let args = Arc::new(json!({"sku": "A1"}));
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let cache = Arc::clone(&cache);
            let schema = Arc::clone(&schema);
            let digest = Arc::clone(&digest);
            let def_digest = Arc::clone(&def_digest);
            let args = Arc::clone(&args);
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                cache.validate(id, NonZeroU64::MIN, &def_digest, &digest, &schema, &args)
            }));
        }
        for handle in handles {
            let result = handle.join().map_err(|_| "worker panicked")?;
            result?;
        }
        let state = cache.state.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(state.entries.len(), 1);
        Ok(())
    }
}
