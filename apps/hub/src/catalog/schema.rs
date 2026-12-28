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

const MAX_SCHEMAS: usize = 2048;
const PATTERN_SIZE_LIMIT_BYTES: usize = 1024 * 1024;
const PATTERN_BACKTRACK_LIMIT: usize = 100_000;

type CacheKey = (ToolId, NonZeroU64, String, String);

pub(crate) struct SchemaCache(Mutex<LruCache<CacheKey, Arc<Validator>>>);

impl Default for SchemaCache {
    fn default() -> Self {
        Self(Mutex::new(LruCache::new(MAX_SCHEMAS)))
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
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .cloned()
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
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .cloned();
        // Keep both compilation and validation outside the LRU lock. Concurrent
        // misses can safely compile the same immutable revision independently.
        let validator = match cached {
            Some(validator) => validator,
            None => {
                let validator = Arc::new(compile(schema)?);
                self.0
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(key, validator.clone());
                validator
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
                PatternOptions::fancy_regex()
                    .size_limit(PATTERN_SIZE_LIMIT_BYTES)
                    .dfa_size_limit(PATTERN_SIZE_LIMIT_BYTES)
                    .backtrack_limit(PATTERN_BACKTRACK_LIMIT),
            )
    };
    let validator = options().build(schema).map_err(|error| {
        invalid_input(format!(
            "/candidate/definition/input_schema{}",
            error.instance_path()
        ))
    })?;
    // Eagerly meta-validate referenced non-standard subschemas (e.g. `x-*`,
    // `definitions`) and compile unique regexes across unreachable Draft 2020-12
    // positions (`$defs`, standalone `then`/`else`, `contentSchema`).
    efferian_protocol::inspect_input_schema(
        schema,
        |path, target| {
            jsonschema::meta::validate(target)
                .map_err(|_| invalid_input(format!("/candidate/definition/input_schema{path}")))
        },
        |path, pattern| {
            let probe = serde_json::json!({ "pattern": pattern });
            options()
                .build(&probe)
                .map(drop)
                .map_err(|_| invalid_input(format!("/candidate/definition/input_schema{path}")))
        },
    )?;
    Ok(validator)
}

fn validate(validator: &Validator, value: &Value, path: &str) -> ApiResult<()> {
    validator.validate(value).map_err(|error| {
        ApiError::new(StatusCode::BAD_REQUEST, error_codes::INVALID_ARGUMENTS)
            .with_extension("path", format!("{path}{}", error.instance_path()).into())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestResult;
    use serde_json::json;

    #[test]
    fn only_valid_schemas_are_cached_by_exact_revision_and_digest() -> TestResult {
        let cache = SchemaCache(Mutex::new(LruCache::new(2)));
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
        let cached = cache.0.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(cached.contains_key(&(id, first, def_digest.clone(), digest.clone())));
        assert!(cached.contains_key(&(other_id, first, def_digest.clone(), digest.clone())));
        assert!(!cached.contains_key(&(id, second, def_digest, digest)));
        Ok(())
    }
}
