//! Single-resource Draft 2020-12 input schema structural validator and
//! deferred subschema inspector.
//!
//! Tool input schemas are self-contained Draft 2020-12 documents: optional root
//! `$id` is permitted, while embedded subresource `$id` declarations are
//! forbidden so `efferian-protocol` and `jsonschema` always share one resource
//! graph without URI split-brain.

use std::collections::{HashMap, HashSet};

use serde_json::Value;

use super::hex_digit;
use crate::{ToolValidationError, ValidationError, validation_error::MAX_ERROR_PATH_SEGMENT_BYTES};

const DRAFT_2020_12_SCHEMA_URI: &str = "https://json-schema.org/draft/2020-12/schema";
const MAX_INPUT_SCHEMA_EVAL_FANOUT: usize = 32;
const MAX_INPUT_SCHEMA_NOT_DEPTH: usize = 4;
const MAX_INPUT_SCHEMA_UNEVALUATED_EVALS: usize = 4;
const MAX_INPUT_SCHEMA_UNEVALUATED_COMPILE_NODES: usize = 512;
const MAX_INPUT_SCHEMA_UNEVALUATED_COMPILE_BYTES: usize = 256 * 1024;
const MAX_INPUT_SCHEMA_CLONED_BYTES: usize = 1024 * 1024;
const MAX_INPUT_SCHEMA_COSTLY_EVALS: usize = 8;
const MAX_INPUT_SCHEMA_NON_STRING_ENUM_ITEMS: usize = 32;
const MAX_INPUT_SCHEMA_DEPENDENT_REQUIRED_PAIRS: usize = 128;
const MAX_INPUT_SCHEMA_UNIQUE_COMPLEX_ITEMS: u64 = 64;
const MAX_INPUT_SCHEMA_LOCATION_BYTES: usize = 1024 * 1024;
const MAX_INPUT_SCHEMA_NODES: usize = 4_096;

pub const MAX_INPUT_SCHEMA_PATTERNS: usize = 32;
pub const MAX_INPUT_SCHEMA_PATTERN_PROPERTIES: usize = 2;
pub const MAX_INPUT_SCHEMA_PATTERN_BYTES: usize = 512;
pub const MAX_INPUT_SCHEMA_PATTERN_ESCAPES: usize = 16;
pub const INPUT_SCHEMA_PATTERN_SIZE_LIMIT_BYTES: usize = 16 * 1024;
pub const INPUT_SCHEMA_PATTERN_DFA_SIZE_LIMIT_BYTES: usize = 64 * 1024;
pub const INPUT_SCHEMA_PATTERN_DENSE_DFA_SIZE_LIMIT_BYTES: usize = 24 * 1024;
pub const INPUT_SCHEMA_PATTERN_PREFILTER_DFA_SIZE_LIMIT_BYTES: usize = 24 * 1024;
pub const INPUT_SCHEMA_PATTERN_ONEPASS_SIZE_LIMIT_BYTES: usize = 48 * 1024;
pub const INPUT_SCHEMA_PATTERN_DETERMINIZE_SIZE_LIMIT_BYTES: usize = 16 * 1024;
pub const INPUT_SCHEMA_PATTERN_MAX_DFA_STATES: usize = 512;

/// Structural summary produced alongside input schema validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InputSchemaSummary {
    /// Conservative compiled-validator structural weight estimate (in bytes),
    /// excluding per-worker lazy regex DFA caches.
    pub structural_bytes: usize,
    /// Number of regex pattern occurrences in the schema.
    pub pattern_count: usize,
    /// Extra independent regex `Pool<Cache>` instances cloned by `jsonschema`
    /// when `patternProperties` coexists with non-`true` `additionalProperties`
    /// (both on reachable schema nodes and across uncached
    /// `unevaluatedProperties`/`unevaluatedItems` inline re-walks).
    pub extra_regex_cache_pools: usize,
    /// True when any reachable schema node uses `anyOf` or `oneOf`.
    /// Consumers validating instances with `jsonschema` must use `is_valid`
    /// rather than `validate` when this is true so branch failures never
    /// trigger unbounded `collect_errors` allocations.
    pub has_union: bool,
}

impl InputSchemaSummary {
    /// Conservative compiled-cache weight estimate (in bytes) for a consumer
    /// validating cached schemas exclusively on `fixed_validator_threads`
    /// long-lived OS threads (including the compiler thread if it evaluates
    /// patterns during build).
    pub const fn cache_bytes(&self, fixed_validator_threads: usize) -> usize {
        // Fixed read-only per-pattern `Strategy` memory (`OnePass <= 48 KiB` +
        // full `Core.dfa` / `ReverseInner.dfa <= 40 KiB` + fwd/rev/prefix NFAs
        // `<= 48 KiB` + dual `Core.pre` / `ReverseInner.preinner` prefilters
        // `<= 56 KiB` = `192 KiB`) plus per-thread `Pool<Cache>` lazy DFA
        // caches: up to three 64 KiB lazy DFA caches (`hybrid.fwd`,
        // `hybrid.rev`, `revhybrid` under `ReverseInner`) plus bounded NFA/meta
        // cache overhead (~32 KiB) per thread.
        let fixed_strategy = INPUT_SCHEMA_PATTERN_SIZE_LIMIT_BYTES.saturating_mul(12);
        let per_thread_cache = INPUT_SCHEMA_PATTERN_DFA_SIZE_LIMIT_BYTES
            .saturating_mul(3)
            .saturating_add(INPUT_SCHEMA_PATTERN_SIZE_LIMIT_BYTES.saturating_mul(2));
        let pool_weight = per_thread_cache.saturating_mul(fixed_validator_threads);
        let pattern_weight = fixed_strategy.saturating_add(pool_weight);
        self.structural_bytes
            .saturating_add(self.pattern_count.saturating_mul(pattern_weight))
            .saturating_add(self.extra_regex_cache_pools.saturating_mul(pool_weight))
    }
}

/// Precomputed canonical positive decimal divisor for exact `multipleOf`
/// validation (`divisor = mantissa * 10^exp`, `mantissa > 0`, `10 ∤ mantissa`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExactMultipleOfDivisor {
    mantissa: u64,
    exp: i32,
}

impl ExactMultipleOfDivisor {
    /// Parse a positive finite JSON number divisor once at schema compile time.
    pub fn from_number(divisor: &serde_json::Number) -> Option<Self> {
        let (mantissa, exp) = canonical_decimal_abs(divisor)?;
        if mantissa == 0 || is_negative_number(divisor) {
            return None;
        }
        Some(Self { mantissa, exp })
    }

    /// Returns `true` when `value` is an exact mathematical multiple of `self`.
    pub fn divides(&self, value: &serde_json::Number) -> bool {
        let Some((val_mantissa, val_exp)) = canonical_decimal_abs(value) else {
            return false;
        };
        if val_mantissa == 0 {
            return true;
        }
        // Both mantissas are stripped of trailing base-10 zeros (`10` does not
        // divide `val_mantissa`), so `(val_mantissa / div_mantissa) * 10^diff`
        // can never be an integer when `diff < 0`.
        let Some(diff) = val_exp.checked_sub(self.exp) else {
            return false;
        };
        if diff < 0 {
            return false;
        }
        let d = u128::from(self.mantissa);
        let rem = ((u128::from(val_mantissa) % d) * pow_mod_u128(10, diff as u32, d)) % d;
        rem == 0
    }
}

fn is_negative_number(number: &serde_json::Number) -> bool {
    number.as_i64().is_some_and(|v| v < 0)
        || (number.as_u64().is_none() && number.as_f64().is_some_and(|v| v < 0.0))
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn canonical_decimal_abs(number: &serde_json::Number) -> Option<(u64, i32)> {
    if let Some(u) = number.as_u64() {
        return Some(strip_trailing_zeros(u, 0));
    }
    if let Some(i) = number.as_i64() {
        return Some(strip_trailing_zeros(i.unsigned_abs(), 0));
    }
    let f = number.as_f64()?;
    if !f.is_finite() {
        return None;
    }
    if f == 0.0 {
        return Some((0, 0));
    }
    // Match `jsonschema`'s exact `i64`/`u64` semantics for integer-valued floats
    // within `[i64::MIN, 2^64)` directly without decimal formatting.
    const I64_MIN_F64: f64 = -9_223_372_036_854_775_808.0; // -2^63
    const U64_UPPER_F64: f64 = 18_446_744_073_709_551_616.0; // 2^64
    if f.fract() == 0.0 && (I64_MIN_F64..U64_UPPER_F64).contains(&f) {
        let mag = if f >= 0.0 {
            f as u64
        } else {
            (f as i64).unsigned_abs()
        };
        return Some(strip_trailing_zeros(mag, 0));
    }
    struct StackStr {
        buf: [u8; 40],
        len: usize,
    }
    impl std::fmt::Write for StackStr {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            let end = self.len.checked_add(s.len()).ok_or(std::fmt::Error)?;
            if end > self.buf.len() {
                return Err(std::fmt::Error);
            }
            self.buf[self.len..end].copy_from_slice(s.as_bytes());
            self.len = end;
            Ok(())
        }
    }
    let mut stack = StackStr {
        buf: [0; 40],
        len: 0,
    };
    std::fmt::Write::write_fmt(&mut stack, format_args!("{number}")).ok()?;
    let text = std::str::from_utf8(&stack.buf[..stack.len]).ok()?;
    parse_canonical_decimal_str(text)
}

fn strip_trailing_zeros(mut mantissa: u64, mut exp: i32) -> (u64, i32) {
    if mantissa == 0 {
        return (0, 0);
    }
    while mantissa.is_multiple_of(10) {
        mantissa /= 10;
        exp = exp.saturating_add(1);
    }
    (mantissa, exp)
}

fn parse_canonical_decimal_str(text: &str) -> Option<(u64, i32)> {
    let text = text.strip_prefix('-').unwrap_or(text);
    let (sig, exp_part) = match text.split_once(['e', 'E']) {
        Some((sig, exp)) => (sig, Some(exp)),
        None => (text, None),
    };
    let mut exp: i32 = match exp_part {
        Some(raw) => raw.parse().ok()?,
        None => 0,
    };
    let (int_part, frac_part) = match sig.split_once('.') {
        Some((i, f)) => (i, f.trim_end_matches('0')),
        None => (sig, ""),
    };
    let mut mantissa = 0u64;
    for b in int_part.bytes() {
        if !b.is_ascii_digit() {
            return None;
        }
        mantissa = mantissa.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    for b in frac_part.bytes() {
        if !b.is_ascii_digit() {
            return None;
        }
        mantissa = mantissa.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
        exp = exp.checked_sub(1)?;
    }
    Some(strip_trailing_zeros(mantissa, exp))
}

fn pow_mod_u128(mut base: u128, mut exp: u32, modulus: u128) -> u128 {
    if modulus == 1 {
        return 0;
    }
    let mut acc = 1u128;
    base %= modulus;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = (acc * base) % modulus;
        }
        base = (base * base) % modulus;
        exp >>= 1;
    }
    acc
}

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

fn is_draft_2020_12_known_keyword(key: &str) -> bool {
    // Mirrors `referencing::Draft::Draft202012.is_known_keyword`. Any keyword
    // outside this set is deep-cloned verbatim into `SchemaNode.annotations`
    // by `jsonschema::compiler`.
    matches!(
        key,
        "$ref"
            | "$schema"
            | "additionalItems"
            | "additionalProperties"
            | "allOf"
            | "anyOf"
            | "definitions"
            | "dependencies"
            | "enum"
            | "exclusiveMaximum"
            | "exclusiveMinimum"
            | "format"
            | "items"
            | "maxItems"
            | "maxLength"
            | "maxProperties"
            | "maximum"
            | "minItems"
            | "minLength"
            | "minProperties"
            | "minimum"
            | "multipleOf"
            | "not"
            | "oneOf"
            | "pattern"
            | "patternProperties"
            | "properties"
            | "required"
            | "type"
            | "uniqueItems"
            | "$id"
            | "const"
            | "contains"
            | "propertyNames"
            | "contentEncoding"
            | "contentMediaType"
            | "contentSchema"
            | "else"
            | "if"
            | "then"
            | "$anchor"
            | "$defs"
            | "$recursiveAnchor"
            | "$recursiveRef"
            | "dependentRequired"
            | "dependentSchemas"
            | "maxContains"
            | "minContains"
            | "unevaluatedItems"
            | "unevaluatedProperties"
            | "$dynamicAnchor"
            | "$dynamicRef"
            | "prefixItems"
    )
}

/// Check Draft 2020-12 schema positions, local references, node/location/regex
/// budgets, negation depth, and depth-bounded complexity. Consumers compile the
/// schema separately with external resolution disabled.
pub fn validate_input_schema_structure(schema: &Value) -> Result<(), ValidationError> {
    summarize_input_schema(schema)
        .map(drop)
        .map_err(|issue| issue.error)
}

/// Validate input schema structure in a single pass and return its compiled
/// cache weight estimate and union-keyword flag.
pub fn summarize_input_schema(schema: &Value) -> Result<InputSchemaSummary, ToolValidationError> {
    let walk = analyze_input_schema(schema)?;
    let not_factor = walk.max_not_depth.saturating_add(1);
    let structural_bytes = walk
        .node_count
        .saturating_mul(2_048)
        .saturating_add(walk.string_bytes.saturating_mul(3))
        .saturating_mul(not_factor)
        .saturating_add(walk.extra_clone_bytes.saturating_mul(3))
        .saturating_add(walk.location_bytes.saturating_mul(3))
        .saturating_add(walk.uneval_compile_bytes)
        .max(4 * 1024);
    // `jsonschema` shares `Arc<regex::Regex>` for `pattern`, `patternProperties`,
    // and `unevaluatedProperties` across inline re-walks, but clones `Regex`
    // (allocating an extra `Pool<Cache>` while sharing `Arc<RegexI>`) whenever
    // `patternProperties` coexists with non-`true` `additionalProperties`.
    Ok(InputSchemaSummary {
        structural_bytes,
        pattern_count: walk.pattern_count,
        extra_regex_cache_pools: walk.extra_regex_cache_pools,
        has_union: walk.has_union,
    })
}

/// Iteratively inspect Draft 2020-12 subschemas and regular expressions:
/// - invokes `on_nonstandard_subschema` top-down (outermost ancestor first) for
///   `$ref`/`$dynamicRef` targets living outside standard Draft 2020-12
///   subschema positions (e.g. `definitions`, `x-*`),
/// - invokes `on_pattern(pattern, is_eager)` at most once per unique regex
///   string in `pattern` and `patternProperties` (both eagerly compiled and
///   deferred subschemas such as unused `$defs`/`definitions`, standalone
///   `if`/`then`/`else`, `contentSchema`, and `$ref`/`$dynamicRef` targets).
///   Because eager subschemas are drained first, `is_eager` is `true` only when
///   `jsonschema::build` compiles the pattern eagerly.
///
/// Error paths are formatted lazily via `map_error` only when a callback fails,
/// and paths remain pinned at the originating `$ref`/`$dynamicRef` site once a
/// reference is followed.
pub fn inspect_input_schema<E>(
    schema: &Value,
    mut on_nonstandard_subschema: impl FnMut(&Value) -> Result<(), ()>,
    mut on_pattern: impl FnMut(&str, bool) -> Result<(), ()>,
    mut map_error: impl FnMut(String) -> E,
) -> Result<(), E> {
    fn collect_subschemas<'a>(
        root: &'a Value,
        standard_schemas: &mut HashSet<*const Value>,
        anchors: &mut HashMap<&'a str, (&'a Value, usize)>,
        base_depth: usize,
    ) {
        // Stack entries: (value, pointer_depth, is_standard).
        // `definitions` entries are scanned for `$anchor`/`$dynamicAnchor` so
        // anchor refs targeting `definitions` resolve, while keeping them out
        // of `standard_schemas` so referenced targets still undergo
        // `on_nonstandard_subschema`.
        let mut collect_stack = vec![(root, base_depth, true)];
        let mut scanned_nonstandard = HashSet::new();
        while let Some((value, depth, is_standard)) = collect_stack.pop() {
            let ptr = value as *const Value;
            if is_standard {
                if !standard_schemas.insert(ptr) {
                    continue;
                }
            } else if standard_schemas.contains(&ptr) || !scanned_nonstandard.insert(ptr) {
                continue;
            }
            let Some(node) = value.as_object() else {
                continue;
            };
            for anchor_key in ["$anchor", "$dynamicAnchor"] {
                if let Some(anchor) = node.get(anchor_key).and_then(Value::as_str) {
                    anchors.insert(anchor, (value, depth));
                }
            }
            for (key, child) in node {
                match classify_keyword(key) {
                    SchemaKeyword::SchemaMap => {
                        if let Some(entries) = child.as_object() {
                            for entry in entries.values() {
                                collect_stack.push((entry, depth.saturating_add(2), is_standard));
                            }
                        }
                    }
                    SchemaKeyword::SchemaArray => {
                        if let Some(items) = child.as_array() {
                            for item in items {
                                collect_stack.push((item, depth.saturating_add(2), is_standard));
                            }
                        }
                    }
                    SchemaKeyword::Subschema => {
                        collect_stack.push((child, depth.saturating_add(1), is_standard));
                    }
                    SchemaKeyword::Literal | SchemaKeyword::Other => {
                        if key == "definitions"
                            && let Some(entries) = child.as_object()
                        {
                            for entry in entries.values() {
                                collect_stack.push((entry, depth.saturating_add(2), false));
                            }
                        }
                    }
                }
            }
        }
    }

    #[derive(Clone, Copy)]
    struct Item<'a> {
        value: &'a Value,
        path_node: Option<usize>,
        from_ref: bool,
        pinned_path: bool,
        eager: bool,
        ref_depth: usize,
    }

    impl<'a> Item<'a> {
        fn child(&self, arena: &mut PathArena<'a>, seg: PathSeg<'a>) -> Option<usize> {
            if self.pinned_path {
                self.path_node
            } else {
                Some(arena.child(self.path_node, seg))
            }
        }

        fn nested_child(
            &self,
            arena: &mut PathArena<'a>,
            parent: Option<usize>,
            seg: PathSeg<'a>,
        ) -> Option<usize> {
            if self.pinned_path {
                self.path_node
            } else {
                Some(arena.child(parent, seg))
            }
        }
    }

    let mut standard_schemas = HashSet::new();
    let mut anchors: HashMap<&str, (&Value, usize)> = HashMap::new();
    collect_subschemas(schema, &mut standard_schemas, &mut anchors, 0);

    let mut arena = PathArena::default();
    let mut visited = HashSet::new();
    let mut seen_patterns = HashSet::new();
    let mut nonstandard_targets: Vec<(usize, &Value, Option<usize>)> = Vec::new();
    let mut eager_worklist = vec![Item {
        value: schema,
        path_node: None,
        from_ref: false,
        pinned_path: false,
        eager: true,
        ref_depth: 0,
    }];
    let mut deferred_worklist: Vec<Item<'_>> = Vec::new();
    let mut unvisited_definitions: Vec<Item<'_>> = Vec::new();

    loop {
        let item = if let Some(item) = eager_worklist.pop() {
            item
        } else if let Some(item) = deferred_worklist.pop() {
            item
        } else if let Some(item) = unvisited_definitions.pop() {
            item
        } else {
            break;
        };

        let ptr = item.value as *const Value;
        if item.from_ref && !standard_schemas.contains(&ptr) {
            nonstandard_targets.push((item.ref_depth, item.value, item.path_node));
        }
        if !visited.insert(ptr) {
            continue;
        }
        let Some(node) = item.value.as_object() else {
            continue;
        };
        if let Some(pattern) = node.get("pattern").and_then(Value::as_str)
            && seen_patterns.insert(pattern)
            && on_pattern(pattern, item.eager).is_err()
        {
            let err_node = item.child(&mut arena, PathSeg::Key("pattern"));
            return Err(map_error(arena.format(err_node)));
        }
        if let Some(patterns) = node.get("patternProperties").and_then(Value::as_object) {
            let kw_node = item.child(&mut arena, PathSeg::Key("patternProperties"));
            let target_list = if item.eager {
                &mut eager_worklist
            } else {
                &mut deferred_worklist
            };
            for (regex, subschema) in patterns {
                let entry_node = item.nested_child(&mut arena, kw_node, PathSeg::Key(regex));
                if seen_patterns.insert(regex.as_str()) && on_pattern(regex, item.eager).is_err() {
                    return Err(map_error(arena.format(entry_node)));
                }
                target_list.push(Item {
                    value: subschema,
                    path_node: entry_node,
                    from_ref: false,
                    pinned_path: item.pinned_path,
                    eager: item.eager,
                    ref_depth: 0,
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
                    let ref_node = item.child(&mut arena, PathSeg::Key(key));
                    let Some(fragment) = reference.strip_prefix('#') else {
                        continue;
                    };
                    if fragment.is_empty() || fragment.starts_with('/') {
                        if let Ok((target, ref_depth)) = resolve_pointer_target(schema, reference) {
                            deferred_worklist.push(Item {
                                value: target,
                                path_node: ref_node,
                                from_ref: true,
                                pinned_path: true,
                                eager: false,
                                ref_depth,
                            });
                        }
                    } else if let Some(&(target, ref_depth)) = anchors.get(fragment) {
                        deferred_worklist.push(Item {
                            value: target,
                            path_node: ref_node,
                            from_ref: true,
                            pinned_path: true,
                            eager: false,
                            ref_depth,
                        });
                    }
                }
                "definitions" => {
                    if let Some(entries) = child.as_object() {
                        let kw_node = item.child(&mut arena, PathSeg::Key(key));
                        for (name, entry) in entries {
                            let entry_node =
                                item.nested_child(&mut arena, kw_node, PathSeg::Key(name));
                            unvisited_definitions.push(Item {
                                value: entry,
                                path_node: entry_node,
                                from_ref: false,
                                pinned_path: item.pinned_path,
                                eager: false,
                                ref_depth: 0,
                            });
                        }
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
                                let kw_node = item.child(&mut arena, PathSeg::Key(key));
                                for (name, entry) in entries {
                                    let entry_node =
                                        item.nested_child(&mut arena, kw_node, PathSeg::Key(name));
                                    target_list.push(Item {
                                        value: entry,
                                        path_node: entry_node,
                                        from_ref: false,
                                        pinned_path: item.pinned_path,
                                        eager: child_eager,
                                        ref_depth: 0,
                                    });
                                }
                            }
                        }
                        SchemaKeyword::SchemaArray => {
                            if let Some(items) = child.as_array() {
                                let kw_node = item.child(&mut arena, PathSeg::Key(key));
                                for (idx, entry) in items.iter().enumerate() {
                                    let item_node =
                                        item.nested_child(&mut arena, kw_node, PathSeg::Index(idx));
                                    target_list.push(Item {
                                        value: entry,
                                        path_node: item_node,
                                        from_ref: false,
                                        pinned_path: item.pinned_path,
                                        eager: child_eager,
                                        ref_depth: 0,
                                    });
                                }
                            }
                        }
                        SchemaKeyword::Subschema => {
                            let child_node = item.child(&mut arena, PathSeg::Key(key));
                            target_list.push(Item {
                                value: child,
                                path_node: child_node,
                                from_ref: false,
                                pinned_path: item.pinned_path,
                                eager: child_eager,
                                ref_depth: 0,
                            });
                        }
                        SchemaKeyword::Literal | SchemaKeyword::Other => {}
                    }
                }
            }
        }
    }

    // Meta-validate non-standard `$ref` targets top-down (shallowest pointer
    // depth first) so validating an outer ancestor marks all descendants in
    // `standard_schemas` and avoids quadratic re-validation on bottom-up refs.
    nonstandard_targets.sort_by_key(|&(depth, _, _)| depth);
    for (target_depth, target, path_node) in nonstandard_targets {
        let ptr = target as *const Value;
        if standard_schemas.contains(&ptr) {
            continue;
        }
        if on_nonstandard_subschema(target).is_err() {
            return Err(map_error(arena.format(path_node)));
        }
        collect_subschemas(target, &mut standard_schemas, &mut anchors, target_depth);
    }
    Ok(())
}

fn analyze_input_schema<'a>(schema: &'a Value) -> Result<SchemaWalk<'a>, ToolValidationError> {
    if schema.get("type").and_then(Value::as_str) != Some("object") {
        return Err(schema_issue("object input schema").under("type"));
    }
    let root_id_bytes = schema
        .get("$id")
        .and_then(Value::as_str)
        .map_or(0, |id| id.len().saturating_add(1));
    let mut walk = SchemaWalk {
        root_id_bytes,
        ..SchemaWalk::default()
    };
    check_schema_node(schema, true, 0, root_id_bytes, true, None, &mut walk)?;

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
        let target = if fragment.is_empty() || fragment.starts_with('/') {
            let (target, _) = resolve_pointer_target(schema, entry.target).map_err(|_| {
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
            target
        } else {
            let Some(&target) = walk.anchors.get(fragment) else {
                return Err(ToolValidationError::new(
                    walk.arena.format(entry.path_node),
                    ValidationError::InvalidField("input schema reference"),
                ));
            };
            target
        };
        if walk.root_id_bytes > 0 {
            let target_uri_bytes = walk
                .node_path_bytes
                .get(&(target as *const Value))
                .copied()
                .unwrap_or(walk.root_id_bytes);
            walk.charge_location_bytes(target_uri_bytes.saturating_mul(2))
                .map_err(|issue| {
                    ToolValidationError::new(walk.arena.format(entry.path_node), issue.error)
                })?;
        }
        if !walk.checked_schemas.contains(&(target as *const Value)) {
            // Pass 1 already charged `node_count`, `string_bytes`, and
            // `location_bytes` once for every JSON node at its exact root
            // document path. Pass `depth = 1` and `charge_tree = false` so
            // non-root targets never satisfy the root-only `$id` check.
            check_schema_node(target, true, 1, 0, false, entry.path_node, &mut walk).map_err(
                |issue| ToolValidationError::new(walk.arena.format(entry.path_node), issue.error),
            )?;
        }
    }

    if walk
        .checked_schemas
        .iter()
        .any(|ptr| walk.schema_containers.contains(ptr))
    {
        return Err(schema_issue("input schema reference"));
    }

    let complexity = check_schema_complexity(schema, &walk)?;
    walk.max_not_depth = complexity.max_not_depth;
    walk.has_union = complexity.has_union;
    walk.extra_clone_bytes = complexity.extra_clone_bytes;
    walk.uneval_compile_bytes = complexity.uneval_compile_bytes;
    walk.extra_regex_cache_pools = complexity.extra_regex_cache_pools;
    Ok(walk)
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
                PathSeg::Key(key) => {
                    if pointer_segment_bytes(key) - 1 > MAX_ERROR_PATH_SEGMENT_BYTES {
                        break;
                    }
                    push_pointer_segment(&mut path, key);
                }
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
}

#[derive(Default)]
struct SchemaWalk<'a> {
    arena: PathArena<'a>,
    anchors: HashMap<&'a str, &'a Value>,
    refs: Vec<SchemaRef<'a>>,
    checked_schemas: HashSet<*const Value>,
    checked_non_schemas: HashSet<*const Value>,
    schema_containers: HashSet<*const Value>,
    node_path_bytes: HashMap<*const Value, usize>,
    schema_nodes: Vec<&'a Value>,
    root_id_bytes: usize,
    has_union: bool,
    pattern_count: usize,
    location_bytes: usize,
    node_count: usize,
    string_bytes: usize,
    max_not_depth: usize,
    extra_clone_bytes: usize,
    uneval_compile_bytes: usize,
    extra_regex_cache_pools: usize,
}

impl SchemaWalk<'_> {
    fn charge_location_bytes(&mut self, bytes: usize) -> Result<(), ToolValidationError> {
        self.location_bytes = self.location_bytes.saturating_add(bytes);
        if self.location_bytes > MAX_INPUT_SCHEMA_LOCATION_BYTES {
            return Err(schema_issue("input schema size"));
        }
        Ok(())
    }

    fn charge_node(&mut self) -> Result<(), ToolValidationError> {
        self.node_count = self.node_count.saturating_add(1);
        if self.node_count > MAX_INPUT_SCHEMA_NODES {
            return Err(schema_issue("input schema node count"));
        }
        Ok(())
    }
}

const fn is_rfc3986_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

fn pointer_segment_bytes(segment: &str) -> usize {
    1 + segment.len() + segment.bytes().filter(|&b| b == b'~' || b == b'/').count()
}

fn pointer_segment_bytes_encoded(segment: &str, uri_encoded: bool) -> usize {
    if !uri_encoded {
        return pointer_segment_bytes(segment);
    }
    let mut len = 1usize;
    for byte in segment.bytes() {
        if byte == b'~' || byte == b'/' {
            // JSON Pointer escapes `~` -> `~0` and `/` -> `~1` (both unreserved).
            len = len.saturating_add(2);
        } else if is_rfc3986_unreserved(byte) {
            len = len.saturating_add(1);
        } else {
            // Percent-encoded in `referencing::uri::Path` (`%XX` = 3 bytes).
            len = len.saturating_add(3);
        }
    }
    len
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

fn check_literal_value(
    value: &Value,
    depth: usize,
    path_bytes: usize,
    charge_tree: bool,
    walk: &mut SchemaWalk<'_>,
) -> Result<(), ToolValidationError> {
    let uri_encoded = walk.root_id_bytes > 0;
    if charge_tree {
        walk.charge_node()?;
        walk.node_path_bytes
            .insert(value as *const Value, path_bytes);
    }
    match value {
        Value::Object(map) => {
            if depth >= crate::MAX_JSON_DEPTH {
                return Err(schema_issue("input schema depth"));
            }
            for (key, child) in map {
                let child_path =
                    path_bytes.saturating_add(pointer_segment_bytes_encoded(key, uri_encoded));
                if charge_tree {
                    walk.charge_location_bytes(child_path)
                        .map_err(|issue| issue.under(key))?;
                    walk.string_bytes = walk.string_bytes.saturating_add(key.len());
                }
                check_literal_value(child, depth + 1, child_path, charge_tree, walk)
                    .map_err(|issue| issue.under(key))?;
            }
            Ok(())
        }
        Value::Array(items) => {
            if depth >= crate::MAX_JSON_DEPTH {
                return Err(schema_issue("input schema depth"));
            }
            for (idx, item) in items.iter().enumerate() {
                let item_path = path_bytes.saturating_add(pointer_index_bytes(idx));
                if charge_tree {
                    walk.charge_location_bytes(item_path)
                        .map_err(|issue| issue.under(&idx.to_string()))?;
                }
                check_literal_value(item, depth + 1, item_path, charge_tree, walk)
                    .map_err(|issue| issue.under(&idx.to_string()))?;
            }
            Ok(())
        }
        Value::String(text) => {
            if charge_tree {
                walk.string_bytes = walk.string_bytes.saturating_add(text.len());
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

// Unknown keywords may be reached by local pointers. Also check them for
// non-local references and embedded `$id` without assigning schema semantics
// to their contents. Literal data and property names are not schema keywords.
fn check_schema_node<'a>(
    value: &'a Value,
    schema: bool,
    depth: usize,
    path_bytes: usize,
    charge_tree: bool,
    override_path: Option<usize>,
    walk: &mut SchemaWalk<'a>,
) -> Result<(), ToolValidationError> {
    if depth >= crate::MAX_JSON_DEPTH && (value.is_array() || value.is_object()) {
        return Err(schema_issue("input schema depth"));
    }
    let ptr = value as *const Value;
    if charge_tree {
        walk.charge_node()?;
        walk.node_path_bytes.insert(ptr, path_bytes);
        if schema {
            walk.charge_location_bytes(path_bytes)?;
        }
        if let Some(text) = value.as_str() {
            walk.string_bytes = walk.string_bytes.saturating_add(text.len());
        }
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
                charge_tree,
                override_path,
                walk,
            )?;
        }
        return Ok(());
    };

    if schema {
        if !walk.checked_schemas.insert(ptr) {
            return Ok(());
        }
    } else if walk.checked_schemas.contains(&ptr) || !walk.checked_non_schemas.insert(ptr) {
        return Ok(());
    }

    if schema {
        walk.schema_nodes.push(value);
        if let Some(pattern) = node.get("pattern").and_then(Value::as_str) {
            check_pattern_budget(pattern).map_err(|issue| issue.under("pattern"))?;
            walk.pattern_count = walk.pattern_count.saturating_add(1);
            if walk.pattern_count > MAX_INPUT_SCHEMA_PATTERNS {
                return Err(schema_issue("input schema pattern count").under("pattern"));
            }
        }
    }

    let uri_encoded = walk.root_id_bytes > 0;
    for (key, child) in node {
        let key_path = path_bytes.saturating_add(pointer_segment_bytes_encoded(key, uri_encoded));
        if charge_tree {
            walk.charge_location_bytes(key_path)?;
            walk.string_bytes = walk.string_bytes.saturating_add(key.len());
        }
        if override_path.is_none() {
            walk.arena.push(PathSeg::Key(key));
        }
        let result = match key.as_str() {
            "$id" => {
                if charge_tree {
                    walk.charge_node()?;
                }
                if charge_tree && depth == 0 && schema {
                    match child.as_str() {
                        Some(id) if is_valid_root_schema_id(id) => {
                            walk.string_bytes = walk.string_bytes.saturating_add(id.len());
                            Ok(())
                        }
                        _ => Err(schema_issue("input schema $id")),
                    }
                } else {
                    Err(schema_issue("embedded input schema $id"))
                }
            }
            "$schema" if schema => {
                if charge_tree {
                    walk.charge_node()?;
                }
                if charge_tree && depth == 0 && child.as_str() == Some(DRAFT_2020_12_SCHEMA_URI) {
                    walk.string_bytes = walk
                        .string_bytes
                        .saturating_add(DRAFT_2020_12_SCHEMA_URI.len());
                    Ok(())
                } else {
                    Err(schema_issue("input schema draft"))
                }
            }
            "$ref" | "$dynamicRef" => {
                if charge_tree {
                    walk.charge_node()?;
                }
                match child.as_str() {
                    Some(target) if target.starts_with('#') => {
                        if charge_tree {
                            walk.string_bytes = walk.string_bytes.saturating_add(target.len());
                        }
                        if schema {
                            let path_node = override_path.or_else(|| walk.arena.intern_stack());
                            walk.refs.push(SchemaRef { target, path_node });
                        }
                        Ok(())
                    }
                    _ => Err(schema_issue("non-local input schema reference")),
                }
            }
            "$anchor" | "$dynamicAnchor" if schema => {
                if charge_tree {
                    walk.charge_node()?;
                }
                let Some(anchor) = child.as_str() else {
                    return Err(schema_issue("input schema anchor").under(key));
                };
                if anchor.is_empty() {
                    return Err(schema_issue("input schema anchor").under(key));
                }
                if charge_tree {
                    walk.string_bytes = walk.string_bytes.saturating_add(anchor.len());
                    if walk.anchors.insert(anchor, value).is_some() {
                        return Err(schema_issue("duplicate input schema anchor").under(key));
                    }
                }
                Ok(())
            }
            // Draft-07 and Draft 2019-09 keywords still recognized by
            // `jsonschema`; reject them explicitly in Draft 2020-12 schemas to
            // avoid applicator and `$recursiveRef` split-brain.
            "dependencies" | "additionalItems" | "$recursiveRef" | "$recursiveAnchor" if schema => {
                Err(schema_issue("legacy input schema keyword"))
            }
            // `jsonschema` runs `UniqueItemsValidator` (priority 35) after
            // `MaxItemsValidator` (23) and before `ItemsValidator` (44), and
            // uses an order/nesting-colliding hash for arrays, so
            // `uniqueItems: true` always requires `maxItems <= 64` directly on
            // the same node (and `has_union` callers use `is_valid`, which
            // short-circuits at `MaxItemsValidator`).
            "uniqueItems" if schema => {
                if child.as_bool() == Some(true) && !has_bounded_max_items(node) {
                    Err(schema_issue("input schema uniqueItems"))
                } else {
                    check_schema_node(
                        child,
                        false,
                        depth + 1,
                        key_path,
                        charge_tree,
                        override_path,
                        walk,
                    )
                }
            }
            "required" if schema => match child.as_array() {
                Some(items) => {
                    if charge_tree {
                        walk.charge_node()?;
                    }
                    if depth + 1 >= crate::MAX_JSON_DEPTH {
                        Err(schema_issue("input schema depth"))
                    } else {
                        let mut seen =
                            HashSet::with_capacity(items.len().min(MAX_INPUT_SCHEMA_NODES));
                        items.iter().enumerate().try_for_each(|(idx, item)| {
                            let Some(name) = item.as_str() else {
                                return Err(
                                    schema_issue("input schema required").under(&idx.to_string())
                                );
                            };
                            if !seen.insert(name) {
                                return Err(
                                    schema_issue("input schema required").under(&idx.to_string())
                                );
                            }
                            if charge_tree {
                                walk.charge_node()
                                    .map_err(|issue| issue.under(&idx.to_string()))?;
                                walk.charge_location_bytes(
                                    key_path.saturating_add(pointer_index_bytes(idx)),
                                )
                                .map_err(|issue| issue.under(&idx.to_string()))?;
                                walk.string_bytes = walk.string_bytes.saturating_add(name.len());
                            }
                            Ok(())
                        })
                    }
                }
                None => Err(schema_issue("input schema required")),
            },
            "dependentRequired" if schema => match child.as_object() {
                Some(entries) => {
                    walk.schema_containers.insert(child as *const Value);
                    if charge_tree {
                        walk.charge_node()?;
                    }
                    if depth + 1 >= crate::MAX_JSON_DEPTH {
                        Err(schema_issue("input schema depth"))
                    } else {
                        let mut total_pairs = 0usize;
                        entries.iter().try_for_each(|(name, entry)| {
                            let entry_path = key_path
                                .saturating_add(pointer_segment_bytes_encoded(name, uri_encoded));
                            if charge_tree {
                                walk.charge_location_bytes(entry_path)
                                    .map_err(|issue| issue.under(name))?;
                                walk.string_bytes = walk.string_bytes.saturating_add(name.len());
                            }
                            let Some(items) = entry.as_array() else {
                                return Err(
                                    schema_issue("input schema dependentRequired").under(name)
                                );
                            };
                            total_pairs = total_pairs.saturating_add(items.len().max(1));
                            if total_pairs > MAX_INPUT_SCHEMA_DEPENDENT_REQUIRED_PAIRS {
                                return Err(
                                    schema_issue("input schema dependentRequired size").under(name)
                                );
                            }
                            if charge_tree {
                                walk.charge_node().map_err(|issue| issue.under(name))?;
                            }
                            if depth + 2 >= crate::MAX_JSON_DEPTH {
                                return Err(schema_issue("input schema depth").under(name));
                            }
                            let mut seen = HashSet::with_capacity(items.len());
                            items.iter().enumerate().try_for_each(|(idx, item)| {
                                let Some(dep) = item.as_str() else {
                                    return Err(schema_issue("input schema dependentRequired")
                                        .under(&idx.to_string())
                                        .under(name));
                                };
                                if !seen.insert(dep) {
                                    return Err(schema_issue("input schema dependentRequired")
                                        .under(&idx.to_string())
                                        .under(name));
                                }
                                if charge_tree {
                                    walk.charge_node().map_err(|issue| {
                                        issue.under(&idx.to_string()).under(name)
                                    })?;
                                    walk.charge_location_bytes(
                                        entry_path.saturating_add(pointer_index_bytes(idx)),
                                    )
                                    .map_err(|issue| issue.under(&idx.to_string()).under(name))?;
                                    walk.string_bytes = walk.string_bytes.saturating_add(dep.len());
                                }
                                Ok(())
                            })
                        })
                    }
                }
                None => Err(schema_issue("input schema dependentRequired")),
            },
            // Non-string/mixed `enum` lists may fall back to linear scanning in
            // `jsonschema`; keep their cardinality bounded while allowing larger
            // O(1) string-only (plus null) enums up to `MAX_INPUT_SCHEMA_NODES`.
            "enum" if schema => {
                if let Some(items) = child.as_array()
                    && !items
                        .iter()
                        .all(|item| matches!(item, Value::String(_) | Value::Null))
                    && items.len() > MAX_INPUT_SCHEMA_NON_STRING_ENUM_ITEMS
                {
                    Err(schema_issue("input schema enum size"))
                } else {
                    check_literal_value(child, depth + 1, key_path, charge_tree, walk)
                }
            }
            // Treat legacy `definitions` structurally like `$defs` so property
            // names (`properties.$ref`) and literals (`const`) work identically
            // while patterns, nested `$id`, and refs stay checked.
            "definitions" if schema => check_schema_map(
                child,
                false,
                depth,
                key_path,
                charge_tree,
                override_path,
                walk,
            ),
            _ => match classify_keyword(key) {
                SchemaKeyword::Literal if schema => {
                    check_literal_value(child, depth + 1, key_path, charge_tree, walk)
                }
                SchemaKeyword::SchemaMap if schema => check_schema_map(
                    child,
                    key == "patternProperties",
                    depth,
                    key_path,
                    charge_tree,
                    override_path,
                    walk,
                ),
                SchemaKeyword::SchemaArray if schema => match child.as_array() {
                    Some(items) => {
                        walk.schema_containers.insert(child as *const Value);
                        if charge_tree {
                            walk.charge_node()?;
                        }
                        if depth + 1 >= crate::MAX_JSON_DEPTH {
                            Err(schema_issue("input schema depth"))
                        } else {
                            check_schema_array(
                                items,
                                true,
                                depth + 2,
                                key_path,
                                charge_tree,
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
                    charge_tree,
                    override_path,
                    walk,
                ),
                _ => check_schema_node(
                    child,
                    false,
                    depth + 1,
                    key_path,
                    charge_tree,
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

fn check_schema_map<'a>(
    child: &'a Value,
    is_pattern_props: bool,
    depth: usize,
    key_path: usize,
    charge_tree: bool,
    override_path: Option<usize>,
    walk: &mut SchemaWalk<'a>,
) -> Result<(), ToolValidationError> {
    let Some(entries) = child.as_object() else {
        return Err(schema_issue("input subschema map"));
    };
    walk.schema_containers.insert(child as *const Value);
    if charge_tree {
        walk.charge_node()?;
    }
    if depth + 1 >= crate::MAX_JSON_DEPTH {
        return Err(schema_issue("input schema depth"));
    }
    if is_pattern_props && entries.len() > MAX_INPUT_SCHEMA_PATTERN_PROPERTIES {
        return Err(schema_issue("input schema patternProperties count"));
    }
    let uri_encoded = walk.root_id_bytes > 0;
    entries.iter().try_for_each(|(name, entry)| {
        let entry_path = key_path.saturating_add(pointer_segment_bytes_encoded(name, uri_encoded));
        if charge_tree {
            walk.charge_location_bytes(entry_path)
                .map_err(|issue| issue.under(name))?;
            walk.string_bytes = walk.string_bytes.saturating_add(name.len());
        }
        if is_pattern_props {
            check_pattern_budget(name).map_err(|issue| issue.under(name))?;
            walk.pattern_count = walk.pattern_count.saturating_add(1);
            if walk.pattern_count > MAX_INPUT_SCHEMA_PATTERNS {
                return Err(schema_issue("input schema pattern count").under(name));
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
            charge_tree,
            override_path,
            walk,
        );
        if override_path.is_none() {
            walk.arena.pop();
        }
        res.map_err(|issue| issue.under(name))
    })
}

fn check_schema_array<'a>(
    items: &'a [Value],
    schema: bool,
    depth: usize,
    path_bytes: usize,
    charge_tree: bool,
    override_path: Option<usize>,
    walk: &mut SchemaWalk<'a>,
) -> Result<(), ToolValidationError> {
    items.iter().enumerate().try_for_each(|(index, item)| {
        let item_path = path_bytes.saturating_add(pointer_index_bytes(index));
        if charge_tree {
            walk.charge_location_bytes(item_path)
                .map_err(|issue| issue.under(&index.to_string()))?;
        }
        if override_path.is_none() {
            walk.arena.push(PathSeg::Index(index));
        }
        let res = check_schema_node(
            item,
            schema,
            depth,
            item_path,
            charge_tree,
            override_path,
            walk,
        );
        if override_path.is_none() {
            walk.arena.pop();
        }
        res.map_err(|issue| issue.under(&index.to_string()))
    })
}

fn has_bounded_max_items(map: &serde_json::Map<String, Value>) -> bool {
    map.get("maxItems")
        .and_then(Value::as_number)
        .is_some_and(|number| {
            number
                .as_u64()
                .is_some_and(|n| n <= MAX_INPUT_SCHEMA_UNIQUE_COMPLEX_ITEMS)
                || number.as_f64().is_some_and(|v| {
                    v.is_finite()
                        && v >= 0.0
                        && v.fract() == 0.0
                        && v <= MAX_INPUT_SCHEMA_UNIQUE_COMPLEX_ITEMS as f64
                })
        })
}

// Bound raw pattern byte length, ECMA-262 shorthand/property/control escapes,
// and non-ECMA-262 Rust inline flag groups (`(?i)`, `(?i:...)`, `(?m:...)`)
// before `jsonschema-regex` translates the pattern (avoiding quadratic
// re-parsing, 72x `\s`/`\S` expansion, and Unicode `case_fold_simple` HIR
// blowup in `regex-syntax`).
fn check_pattern_budget(pattern: &str) -> Result<(), ToolValidationError> {
    if pattern.len() > MAX_INPUT_SCHEMA_PATTERN_BYTES {
        return Err(schema_issue("input schema pattern size"));
    }
    let bytes = pattern.as_bytes();
    let mut i = 0;
    let mut escapes = 0usize;
    let mut in_class = false;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                if let Some(&next) = bytes.get(i + 1) {
                    if matches!(
                        next,
                        b's' | b'S' | b'd' | b'D' | b'w' | b'W' | b'c' | b'p' | b'P'
                    ) {
                        escapes += 1;
                        if escapes > MAX_INPUT_SCHEMA_PATTERN_ESCAPES {
                            return Err(schema_issue("input schema pattern size"));
                        }
                    }
                    if next == b'c' {
                        if !bytes.get(i + 2).is_some_and(u8::is_ascii_alphabetic) {
                            return Err(schema_issue("input schema pattern"));
                        }
                        i += 3;
                        continue;
                    }
                    i += 2;
                    continue;
                }
            }
            b'[' if !in_class => in_class = true,
            b']' if in_class => in_class = false,
            b'(' if !in_class && bytes.get(i + 1) == Some(&b'?') => match bytes.get(i + 2) {
                Some(b':') => {
                    i += 3;
                    continue;
                }
                Some(b'<') => {
                    let Some(rel_gt) = bytes[i + 3..].iter().position(|&b| b == b'>') else {
                        return Err(schema_issue("input schema pattern"));
                    };
                    let gt = i + 3 + rel_gt;
                    let name = &pattern[i + 3..gt];
                    let mut chars = name.chars();
                    let valid_name = chars
                        .next()
                        .is_some_and(|ch| ch.is_alphabetic() || ch == '_')
                        && chars.all(|ch| ch.is_alphanumeric() || ch == '_');
                    if !valid_name {
                        return Err(schema_issue("input schema pattern"));
                    }
                    i = gt + 1;
                    continue;
                }
                _ => return Err(schema_issue("input schema pattern")),
            },
            _ => {}
        }
        i += 1;
    }
    Ok(())
}

// Bound Draft 2020-12 evaluation complexity, negation depth, and per-value/key
// costly evaluations across both same-instance edges and container-stepping
// edges (`properties`, `patternProperties`, `additionalProperties`,
// `unevaluatedProperties`, `propertyNames`, `prefixItems`, `items`, `contains`,
// `unevaluatedItems`) up to `MAX_JSON_DEPTH`, modeling `jsonschema`'s normal
// validation (`V`) and annotation-marking (`M`) passes explicitly so legitimate
// recursive JSON/tree schemas remain linear while exponential branching,
// cascading `unevaluated*` re-walks, negation cloning, and costly evaluation
// amplification fail upfront. (Callers never enter `jsonschema::collect_errors`
// because `InputSchemaSummary::has_union` gates union schemas to `is_valid`.)
struct SchemaComplexity {
    max_not_depth: usize,
    has_union: bool,
    extra_clone_bytes: usize,
    uneval_compile_bytes: usize,
    extra_regex_cache_pools: usize,
}

fn check_schema_complexity(
    root: &Value,
    walk: &SchemaWalk<'_>,
) -> Result<SchemaComplexity, ToolValidationError> {
    #[derive(Clone, Copy)]
    struct ConditionalEdge {
        if_child: Option<usize>,
        then_child: Option<Option<usize>>,
        else_child: Option<Option<usize>>,
    }

    impl ConditionalEdge {
        fn has_branch(self) -> bool {
            self.then_child.is_some() || self.else_child.is_some()
        }
    }

    #[derive(Clone, Copy, Default, PartialEq, Eq)]
    struct CostlyWeights {
        str: usize,
        num: usize,
        obj: usize,
        arr: usize,
        key: usize,
    }

    impl CostlyWeights {
        fn add(self, other: Self) -> Self {
            Self {
                str: self.str.saturating_add(other.str),
                num: self.num.saturating_add(other.num),
                obj: self.obj.saturating_add(other.obj),
                arr: self.arr.saturating_add(other.arr),
                key: self.key.saturating_add(other.key),
            }
        }

        fn max(self, other: Self) -> Self {
            Self {
                str: self.str.max(other.str),
                num: self.num.max(other.num),
                obj: self.obj.max(other.obj),
                arr: self.arr.max(other.arr),
                key: self.key.max(other.key),
            }
        }

        fn exceeds(self, limit: usize) -> bool {
            self.str > limit
                || self.num > limit
                || self.obj > limit
                || self.arr > limit
                || self.key > limit
        }
    }

    trait BandValue: Copy + Default {
        fn band_add(self, other: Self) -> Self;
        fn band_max(self, other: Self) -> Self;
    }

    impl BandValue for usize {
        fn band_add(self, other: Self) -> Self {
            self.saturating_add(other)
        }

        fn band_max(self, other: Self) -> Self {
            Ord::max(self, other)
        }
    }

    impl BandValue for CostlyWeights {
        fn band_add(self, other: Self) -> Self {
            CostlyWeights::add(self, other)
        }

        fn band_max(self, other: Self) -> Self {
            CostlyWeights::max(self, other)
        }
    }

    // Coupled `(V, M, V+M, 2V+M)` tuple so mutually exclusive `if`/`then`/`else`
    // branches under `unevaluatedProperties` / `unevaluatedItems` and nested
    // `allOf` never sum `V` from one branch with `M` from the opposite branch.
    #[derive(Clone, Copy, Default)]
    struct EvalBand<T> {
        val: T,
        mark: T,
        combined: T,
        double_combined: T,
    }

    impl<T: BandValue> EvalBand<T> {
        fn leaf(val: T, mark: T) -> Self {
            let combined = val.band_add(mark);
            Self {
                val,
                mark,
                combined,
                double_combined: val.band_add(combined),
            }
        }

        fn add_direct(&mut self, val: T, mark: T) {
            self.val = self.val.band_add(val);
            self.mark = self.mark.band_add(mark);
            self.combined = self.combined.band_add(val).band_add(mark);
            self.double_combined = self
                .double_combined
                .band_add(val)
                .band_add(val)
                .band_add(mark);
        }

        fn add_eval_and_mark(&mut self, child: Self, mark_active: bool) {
            self.val = self.val.band_add(child.val);
            if mark_active {
                self.mark = self.mark.band_add(child.combined);
                self.combined = self.combined.band_add(child.double_combined);
                self.double_combined = self
                    .double_combined
                    .band_add(child.val)
                    .band_add(child.double_combined);
            } else {
                self.combined = self.combined.band_add(child.val);
                self.double_combined = self.double_combined.band_add(child.val).band_add(child.val);
            }
        }

        fn add_mark_only(&mut self, child: Self, mark_active: bool) {
            self.val = self.val.band_add(child.val);
            if mark_active {
                self.mark = self.mark.band_add(child.mark);
                self.combined = self.combined.band_add(child.combined);
                self.double_combined = self.double_combined.band_add(child.double_combined);
            } else {
                self.combined = self.combined.band_add(child.val);
                self.double_combined = self.double_combined.band_add(child.val).band_add(child.val);
            }
        }

        fn add_cond(&mut self, if_b: Self, then_b: Self, else_b: Self, mark_active: bool) {
            let branch_val = then_b.val.band_max(else_b.val);
            let total_val = if_b.val.band_add(branch_val);
            self.val = self.val.band_add(total_val);
            if mark_active {
                let m_t = if_b.combined.band_add(then_b.mark);
                let m_f = if_b.val.band_add(else_b.mark);
                self.mark = self.mark.band_add(m_t.band_max(m_f));
                let c_t = if_b.double_combined.band_add(then_b.combined);
                let c_f = if_b.val.band_add(if_b.val).band_add(else_b.combined);
                self.combined = self.combined.band_add(c_t.band_max(c_f));
                let d_t = if_b
                    .val
                    .band_add(if_b.double_combined)
                    .band_add(then_b.double_combined);
                let d_f = if_b
                    .val
                    .band_add(if_b.val)
                    .band_add(if_b.val)
                    .band_add(else_b.double_combined);
                self.double_combined = self.double_combined.band_add(d_t.band_max(d_f));
            } else {
                self.combined = self.combined.band_add(total_val);
                self.double_combined = self.double_combined.band_add(total_val).band_add(total_val);
            }
        }

        fn add_standalone_if(&mut self, if_b: Self, mark_active: bool) {
            if mark_active {
                self.mark = self.mark.band_add(if_b.combined);
                self.combined = self.combined.band_add(if_b.combined);
                self.double_combined = self.double_combined.band_add(if_b.combined);
            }
        }

        fn add_not(&mut self, child_val: T) {
            self.val = self.val.band_add(child_val);
            self.combined = self.combined.band_add(child_val);
            self.double_combined = self.double_combined.band_add(child_val).band_add(child_val);
        }

        fn apply_reval(&mut self) {
            let new_val = self.combined;
            let new_combined = self.combined.band_add(self.mark);
            self.val = new_val;
            self.combined = new_combined;
            self.double_combined = new_val.band_add(new_combined);
        }
    }

    #[derive(Default)]
    struct NodeEdges {
        // Same-instance combinators where `mark_evaluated_*` invokes both
        // `is_valid` and `mark_evaluated_*` (`allOf`, `anyOf`, `oneOf`).
        eval_and_mark: Vec<Option<usize>>,
        // Pointer segment byte lengths corresponding to `eval_and_mark` entries.
        eval_and_mark_seg_bytes: Vec<usize>,
        // Same-instance applicators where `mark_evaluated_*` invokes ONLY
        // `child.mark_evaluated_*` (`$ref`, `$dynamicRef`).
        mark_only_any: Vec<Option<usize>>,
        // `(target_idx, normalized_local_fragment)` for every `$ref` and
        // `$dynamicRef` on this node, matching `referencing::uri::normalize`
        // so distinct RFC 3986 aliases targeting the same node are counted.
        ref_alias_edges: Vec<(usize, String)>,
        // `$ref` targets only (used for `Discriminator::compile` analysis).
        ref_targets: Vec<usize>,
        // `allOf` children only (used for `Discriminator::compile` analysis).
        all_of: Vec<Option<usize>>,
        // `anyOf`/`oneOf` arrays with `>= 3` branches (candidates for
        // `Discriminator::compile` string/key cloning).
        unions: Vec<Vec<Option<usize>>>,
        // Own pinned string length from `const: "..."` or 1-item `enum: ["..."]`.
        own_pinned_str_len: Option<usize>,
        // Own maximum required property key length from `required: [...]`.
        own_max_required_key_len: Option<usize>,
        // Active `if` with optional mutually-exclusive `then`/`else` branches
        // (standalone `then`/`else` without `if` are inactive in Draft 2020-12).
        cond: Option<ConditionalEdge>,
        // Direct `not` child (same-instance; ignored by `mark_evaluated_*`).
        not_child: Option<Option<usize>>,
        // `dependentSchemas` entries (same-instance, Object only, `mark_only`).
        same_obj: Vec<Option<usize>>,
        same_obj_seg_bytes: Vec<usize>,
        // Object child edges (evaluated at depth - 1 on Object instances).
        properties: Vec<Option<usize>>,
        properties_seg_bytes: Vec<usize>,
        pattern_properties: Vec<Option<usize>>,
        pattern_properties_seg_bytes: Vec<usize>,
        additional_properties: Option<Option<usize>>,
        has_non_true_additional_properties: bool,
        unevaluated_properties: Option<Option<usize>>,
        has_any_unevaluated_properties: bool,
        property_names: Option<Option<usize>>,
        // Array child edges (evaluated at depth - 1 on Array instances).
        prefix_items: Vec<Option<usize>>,
        items: Option<Option<usize>>,
        unevaluated_items: Option<Option<usize>>,
        contains: Option<Option<usize>>,
        // `jsonschema-0.60.2` compiles `contains` at `<loc>/minContains` or
        // `<loc>/maxContains` when only one of `minContains`/`maxContains` is
        // present, whereas `unevaluatedItems` compiles `contains` at
        // `<loc>/contains` — creating two distinct compilation locations per
        // parent compilation under an unshifted `unevaluatedItems` scope.
        has_split_contains_loc: bool,
        has_dynamic_ref: bool,
        // Number of keywords on this schema object (bounds `KeywordMetadata`
        // and keyword validator `Location`/`Uri` copies on uncached expansion).
        own_keyword_count: usize,
        // Estimated cloned property-key bytes (`key.len() + 32` per property,
        // patternProperty, or dependentSchemas key) for uncached
        // `PropertyValidators` compilation.
        own_prop_key_bytes: usize,
        // Number of `patternProperties` entries on this node.
        own_pattern_prop_count: usize,
        // Estimated bytes cloned when `compiler::compile` builds this node
        // inline under a shifted `ctx.location()` (literals, annotations,
        // `not`, `contentSchema`, `format`, `content*`, keys, discriminators).
        own_compile_bytes: usize,
        // Own costly evaluation weights split by JSON instance type so
        // mutually exclusive keywords on one node do not double-charge.
        costly_str: usize,
        costly_num: usize,
        costly_obj: usize,
        costly_arr: usize,
        costly_any: usize,
    }

    impl NodeEdges {
        fn cloned_regex_pools(&self) -> usize {
            if self.has_non_true_additional_properties {
                self.own_pattern_prop_count
            } else {
                0
            }
        }

        fn cond_children(&self) -> impl Iterator<Item = Option<usize>> {
            self.cond
                .into_iter()
                .flat_map(|c| [Some(c.if_child), c.then_child, c.else_child])
                .flatten()
        }

        fn cond_v_children(&self) -> impl Iterator<Item = Option<usize>> {
            self.cond
                .filter(|c| c.has_branch())
                .into_iter()
                .flat_map(|c| [Some(c.if_child), c.then_child, c.else_child])
                .flatten()
        }

        fn all_same_any(&self) -> impl Iterator<Item = Option<usize>> + '_ {
            self.eval_and_mark
                .iter()
                .copied()
                .chain(self.mark_only_any.iter().copied())
                .chain(self.cond_children())
                .chain(self.not_child)
        }

        fn all_same_v(&self) -> impl Iterator<Item = Option<usize>> + '_ {
            self.eval_and_mark
                .iter()
                .copied()
                .chain(self.mark_only_any.iter().copied())
                .chain(self.cond_v_children())
                .chain(self.not_child)
        }
    }

    // Precompute recursive raw JSON byte size for every value in the document
    // so inline-compiled subschemas under `unevaluated*` account for cloned
    // literals, `not`, `contentSchema`, and annotation payloads accurately.
    let mut subtree_bytes: HashMap<*const Value, usize> =
        HashMap::with_capacity(walk.node_count.max(1));
    let mut ast_depth: HashMap<*const Value, usize> =
        HashMap::with_capacity(walk.node_count.max(1));
    let mut size_stack: Vec<(&Value, usize, bool)> = vec![(root, 0, false)];
    while let Some((value, depth, exiting)) = size_stack.pop() {
        if exiting {
            let total = match value {
                Value::Null | Value::Bool(_) | Value::Number(_) => 24,
                Value::String(text) => text.len().saturating_add(32),
                Value::Array(items) => items.iter().fold(32usize, |acc, item| {
                    acc.saturating_add(
                        subtree_bytes
                            .get(&(item as *const Value))
                            .copied()
                            .unwrap_or(0),
                    )
                }),
                Value::Object(map) => map.iter().fold(64usize, |acc, (k, v)| {
                    acc.saturating_add(k.len().saturating_add(48))
                        .saturating_add(
                            subtree_bytes
                                .get(&(v as *const Value))
                                .copied()
                                .unwrap_or(0),
                        )
                }),
            };
            subtree_bytes.insert(value as *const Value, total);
            continue;
        }
        ast_depth.insert(value as *const Value, depth);
        size_stack.push((value, depth, true));
        let child_depth = depth.saturating_add(1);
        match value {
            Value::Array(items) => {
                for item in items {
                    size_stack.push((item, child_depth, false));
                }
            }
            Value::Object(map) => {
                for child in map.values() {
                    size_stack.push((child, child_depth, false));
                }
            }
            _ => {}
        }
    }
    let value_bytes = |v: &Value| {
        subtree_bytes
            .get(&(v as *const Value))
            .copied()
            .unwrap_or(24)
    };

    let node_count = walk.schema_nodes.len();
    let mut node_index: HashMap<*const Value, usize> = HashMap::with_capacity(node_count);
    for (idx, &node) in walk.schema_nodes.iter().enumerate() {
        node_index.insert(node as *const Value, idx);
    }
    let idx_of = |v: &Value| node_index.get(&(v as *const Value)).copied();

    let uri_encoded = walk.root_id_bytes > 0;
    let mut edges: Vec<NodeEdges> = Vec::with_capacity(node_count);
    for &node in &walk.schema_nodes {
        let mut e = NodeEdges::default();
        if let Some(map) = node.as_object() {
            e.own_keyword_count = map.len();
            e.own_compile_bytes = 256;
            let has_content_media_type = map.contains_key("contentMediaType");
            for (key, child) in map {
                let extra = match key.as_str() {
                    "enum" => value_bytes(child).saturating_mul(2),
                    "const" | "default" | "examples" | "not" | "required" | "dependentRequired"
                    | "format" | "contentMediaType" | "contentEncoding" => value_bytes(child),
                    "contentSchema" if has_content_media_type => value_bytes(child),
                    k if !is_draft_2020_12_known_keyword(k) => k
                        .len()
                        .saturating_add(48)
                        .saturating_add(value_bytes(child)),
                    _ => 0,
                };
                e.own_compile_bytes = e.own_compile_bytes.saturating_add(extra);
            }
            e.own_pinned_str_len = match (map.get("const"), map.get("enum")) {
                (Some(Value::String(s)), _) => Some(s.len()),
                (_, Some(Value::Array(items))) => match items.as_slice() {
                    [Value::String(s)] => Some(s.len()),
                    _ => None,
                },
                _ => None,
            };
            if let Some(items) = map.get("required").and_then(Value::as_array) {
                e.own_max_required_key_len =
                    items.iter().filter_map(Value::as_str).map(str::len).max();
            }
            if let Some(pat) = map.get("pattern").and_then(Value::as_str) {
                e.costly_str = e.costly_str.saturating_add(3);
                e.own_compile_bytes = e
                    .own_compile_bytes
                    .saturating_add(pat.len().saturating_add(64));
            }
            if let Some(number) = map.get("multipleOf").and_then(Value::as_number) {
                let weight = if number.as_f64().is_some_and(|value| value.fract() == 0.0) {
                    4
                } else {
                    5
                };
                e.costly_num = e.costly_num.saturating_add(weight);
            }
            if let Some(entries) = map.get("dependentRequired").and_then(Value::as_object) {
                // `jsonschema` builds one `SchemaNode::from_array` per
                // `dependentRequired` entry, retaining a `Location` plus two
                // URI-encoded `Arc<Uri<String>>` copies per entry under root
                // `$id`. Scale `own_keyword_count` so `UnevalCompileTracker`
                // bounds the per-entry location fan-out accurately.
                e.own_keyword_count = e
                    .own_keyword_count
                    .saturating_add(entries.len().saturating_mul(2));
                let pairs: usize = entries
                    .values()
                    .filter_map(Value::as_array)
                    .map(|items| items.len().max(1))
                    .sum();
                if pairs > 16 {
                    e.costly_obj = e.costly_obj.saturating_add(4);
                } else if pairs > 0 {
                    e.costly_obj = e.costly_obj.saturating_add(1);
                }
            }
            if map
                .get("required")
                .and_then(Value::as_array)
                .is_some_and(|items| items.len() > 32)
            {
                e.costly_obj = e.costly_obj.saturating_add(1);
            }
            if let Some(items) = map.get("enum").and_then(Value::as_array)
                && items.len() > 1
                && !items
                    .iter()
                    .all(|item| matches!(item, Value::String(_) | Value::Null))
            {
                let weight = if items.len() > 8
                    || items.iter().any(|item| item.is_object() || item.is_array())
                {
                    4
                } else {
                    1
                };
                e.costly_any = e.costly_any.saturating_add(weight);
            }
            if map.get("uniqueItems").and_then(Value::as_bool) == Some(true) {
                e.costly_arr = e.costly_arr.saturating_add(5);
            }
            e.has_dynamic_ref = map.get("$dynamicRef").and_then(Value::as_str).is_some();
            for key in ["$ref", "$dynamicRef"] {
                if let Some(reference) = map.get(key).and_then(Value::as_str)
                    && let Some(fragment) = reference.strip_prefix('#')
                {
                    let resolved = if fragment.is_empty() || fragment.starts_with('/') {
                        resolve_pointer_target(root, reference)
                            .ok()
                            .map(|(target, _)| target)
                    } else {
                        walk.anchors.get(fragment).copied()
                    };
                    if let Some(target) = resolved {
                        if walk.root_id_bytes > 0 {
                            let target_uri_bytes = walk
                                .node_path_bytes
                                .get(&(target as *const Value))
                                .copied()
                                .unwrap_or(walk.root_id_bytes);
                            e.own_compile_bytes = e
                                .own_compile_bytes
                                .saturating_add(target_uri_bytes.saturating_mul(2));
                        }
                        let target_idx = idx_of(target);
                        e.mark_only_any.push(target_idx);
                        if let Some(v) = target_idx {
                            e.ref_alias_edges
                                .push((v, normalize_local_ref_fragment(fragment)));
                            if key == "$ref" {
                                e.ref_targets.push(v);
                            }
                        }
                    }
                }
            }
            for key in ["allOf", "anyOf", "oneOf"] {
                if let Some(items) = map.get(key).and_then(Value::as_array) {
                    let kw_seg = pointer_segment_bytes(key);
                    let mut branches = if key != "allOf" && items.len() >= 3 {
                        Some(Vec::with_capacity(items.len()))
                    } else {
                        None
                    };
                    for (idx, item) in items.iter().enumerate() {
                        let child_idx = idx_of(item);
                        e.eval_and_mark.push(child_idx);
                        e.eval_and_mark_seg_bytes
                            .push(kw_seg.saturating_add(pointer_index_bytes(idx)));
                        if key == "allOf" {
                            e.all_of.push(child_idx);
                        }
                        if let Some(branch_list) = &mut branches {
                            branch_list.push(child_idx);
                        }
                    }
                    if let Some(branch_list) = branches {
                        e.unions.push(branch_list);
                    }
                }
            }
            if let Some(if_child) = map.get("if") {
                e.cond = Some(ConditionalEdge {
                    if_child: idx_of(if_child),
                    then_child: map.get("then").map(idx_of),
                    else_child: map.get("else").map(idx_of),
                });
            }
            if let Some(child) = map.get("not") {
                e.not_child = Some(idx_of(child));
            }
            if let Some(entries) = map.get("dependentSchemas").and_then(Value::as_object) {
                let kw_seg = pointer_segment_bytes_encoded("dependentSchemas", uri_encoded);
                for (key, entry) in entries {
                    let key_cost = key.len().saturating_add(32);
                    e.own_prop_key_bytes = e.own_prop_key_bytes.saturating_add(key_cost);
                    e.own_compile_bytes = e.own_compile_bytes.saturating_add(key_cost);
                    e.same_obj.push(idx_of(entry));
                    e.same_obj_seg_bytes.push(
                        kw_seg.saturating_add(pointer_segment_bytes_encoded(key, uri_encoded)),
                    );
                }
            }
            if let Some(entries) = map.get("properties").and_then(Value::as_object) {
                let kw_seg = pointer_segment_bytes_encoded("properties", uri_encoded);
                for (key, entry) in entries {
                    let key_cost = key.len().saturating_add(32);
                    e.own_prop_key_bytes = e.own_prop_key_bytes.saturating_add(key_cost);
                    e.own_compile_bytes = e.own_compile_bytes.saturating_add(key_cost);
                    e.properties.push(idx_of(entry));
                    e.properties_seg_bytes.push(
                        kw_seg.saturating_add(pointer_segment_bytes_encoded(key, uri_encoded)),
                    );
                }
            }
            if let Some(entries) = map.get("patternProperties").and_then(Value::as_object) {
                let kw_seg = pointer_segment_bytes_encoded("patternProperties", uri_encoded);
                for (key, entry) in entries {
                    let key_cost = key.len().saturating_add(32);
                    e.own_prop_key_bytes = e.own_prop_key_bytes.saturating_add(key_cost);
                    e.own_compile_bytes = e.own_compile_bytes.saturating_add(key_cost);
                    e.own_pattern_prop_count = e.own_pattern_prop_count.saturating_add(1);
                    e.pattern_properties.push(idx_of(entry));
                    e.pattern_properties_seg_bytes.push(
                        kw_seg.saturating_add(pointer_segment_bytes_encoded(key, uri_encoded)),
                    );
                }
            }
            if let Some(child) = map.get("additionalProperties") {
                e.additional_properties = Some(idx_of(child));
                e.has_non_true_additional_properties = child.as_bool() != Some(true);
            }
            if let Some(child) = map.get("unevaluatedProperties") {
                e.has_any_unevaluated_properties = true;
                if child.as_bool() != Some(true) {
                    e.unevaluated_properties = Some(idx_of(child));
                }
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
            if let Some(child) = map.get("unevaluatedItems")
                && child.as_bool() != Some(true)
            {
                e.unevaluated_items = Some(idx_of(child));
            }
            if let Some(child) = map.get("contains") {
                e.contains = Some(idx_of(child));
                e.has_split_contains_loc =
                    map.contains_key("minContains") ^ map.contains_key("maxContains");
                e.costly_arr = e.costly_arr.saturating_add(1);
            }
        }
        edges.push(e);
    }

    // Step 1: Topological sort over all same-instance edges (including
    // `dependentSchemas`) to reject same-instance cycles upfront and order
    // children strictly before parents.
    let mut state = vec![0u8; node_count];
    let mut topo = Vec::with_capacity(node_count);
    let mut stack: Vec<(usize, bool)> = Vec::new();
    for start in 0..node_count {
        if state[start] != 0 {
            continue;
        }
        stack.push((start, false));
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
            for v in e.all_same_any().chain(e.same_obj.iter().copied()).flatten() {
                match state[v] {
                    1 => return Err(schema_issue("input schema complexity")),
                    0 => stack.push((v, false)),
                    _ => {}
                }
            }
        }
    }

    // Step 2: Negation depth across both same-instance edges (including `$ref`
    // and `$dynamicRef`, independent of key order) and direct AST container
    // nesting (bounding `NotValidator::original` subschema cloning in
    // `jsonschema::build`).
    let mut same_not = vec![0usize; node_count];
    let mut max_not_depth = 0usize;
    for &u in &topo {
        let e = &edges[u];
        let mut depth = 0usize;
        for v in e
            .eval_and_mark
            .iter()
            .copied()
            .chain(e.mark_only_any.iter().copied())
            .chain(e.cond_children())
            .chain(e.same_obj.iter().copied())
            .flatten()
        {
            depth = depth.max(same_not[v]);
        }
        if let Some(child) = e.not_child {
            let child_depth = child.map_or(0, |v| same_not[v]);
            depth = depth.max(child_depth.saturating_add(1));
        }
        if depth > MAX_INPUT_SCHEMA_NOT_DEPTH {
            return Err(schema_issue("input schema negation depth"));
        }
        same_not[u] = depth;
        max_not_depth = max_not_depth.max(depth);
    }

    // Check AST negation nesting and cumulative deep-cloned subtree bytes across
    // the entire JSON document (`const` 1x, `enum` 2x, `not` 1x,
    // `contentMediaType` + `contentSchema` 1x, and unknown annotation keywords
    // cloned key+value by `jsonschema::compiler` into `SchemaNode.annotations`),
    // so nested `$ref` chains cannot bypass `SchemaCache` byte accounting.
    let mut extra_clone_bytes = 0usize;
    let mut ast_stack: Vec<(&Value, usize, usize)> = vec![(root, 0, 0)];
    while let Some((value, anc_nots, anc_clones)) = ast_stack.pop() {
        let extra_copies = anc_clones.saturating_sub(1);
        let own_bytes = match value {
            Value::Null | Value::Bool(_) | Value::Number(_) => 24,
            Value::String(text) => text.len().saturating_add(32),
            Value::Array(_) => 32,
            Value::Object(_) => 64,
        };
        if extra_copies > 0 {
            extra_clone_bytes =
                extra_clone_bytes.saturating_add(own_bytes.saturating_mul(extra_copies));
            if extra_clone_bytes > MAX_INPUT_SCHEMA_CLONED_BYTES {
                return Err(schema_issue("input schema size"));
            }
        }
        match value {
            Value::Object(map) => {
                let is_schema = walk.checked_schemas.contains(&(value as *const Value));
                let has_content_media_type = map.contains_key("contentMediaType");
                for (key, child) in map {
                    let next_nots = if is_schema && key == "not" {
                        let next = anc_nots.saturating_add(1);
                        if next > MAX_INPUT_SCHEMA_NOT_DEPTH {
                            return Err(schema_issue("input schema negation depth"));
                        }
                        max_not_depth = max_not_depth.max(next);
                        next
                    } else {
                        anc_nots
                    };
                    let is_unknown_kw = is_schema && !is_draft_2020_12_known_keyword(key);
                    let clone_delta = if is_schema {
                        match key.as_str() {
                            "enum" => 2,
                            "const" | "not" => 1,
                            "contentSchema" if has_content_media_type => 1,
                            _ if is_unknown_kw => 1,
                            _ => 0,
                        }
                    } else {
                        0
                    };
                    let next_clones = anc_clones.saturating_add(clone_delta);
                    let key_extra_copies = if is_unknown_kw {
                        next_clones.saturating_sub(1)
                    } else {
                        extra_copies
                    };
                    if key_extra_copies > 0 {
                        extra_clone_bytes = extra_clone_bytes.saturating_add(
                            key.len()
                                .saturating_add(48)
                                .saturating_mul(key_extra_copies),
                        );
                        if extra_clone_bytes > MAX_INPUT_SCHEMA_CLONED_BYTES {
                            return Err(schema_issue("input schema size"));
                        }
                    }
                    ast_stack.push((child, next_nots, next_clones));
                }
            }
            Value::Array(items) => {
                for item in items {
                    ast_stack.push((item, anc_nots, anc_clones));
                }
            }
            _ => {}
        }
    }

    // Precompute whether `unevaluatedProperties` on a node disables
    // `PropertyValidators::static_evaluated_exact()` and falls back to dynamic
    // `mark_evaluated_properties`. (`UnevaluatedItemsValidator` has no static
    // fast path and always calls `mark_evaluated_indexes` unless `items` is
    // present directly on the node.)
    let mut descendant_nonstatic_props = vec![false; node_count];
    let mut reval_props = vec![false; node_count];
    for &u in &topo {
        let e = &edges[u];
        let own_nonstatic_props = !e.eval_and_mark.is_empty()
            || !e.same_obj.is_empty()
            || e.has_dynamic_ref
            || e.cond.is_some();
        let ref_nonstatic = e
            .mark_only_any
            .iter()
            .copied()
            .flatten()
            .any(|v| descendant_nonstatic_props[v]);
        descendant_nonstatic_props[u] =
            own_nonstatic_props || e.has_any_unevaluated_properties || ref_nonstatic;
        reval_props[u] =
            e.unevaluated_properties.is_some() && (own_nonstatic_props || ref_nonstatic);
    }

    // Compute V-reachability (`reachable_v`) from root `0` across active
    // validation edges (excluding unused `$defs`, standalone `then`/`else`,
    // and standalone `if` without `then`/`else`, which
    // `jsonschema::keywords::if_::compile` skips). Then compute full
    // evaluation reachability (`reachable_eval`), which additionally traverses
    // same-instance annotation-marking edges (including standalone `if`) from
    // reachable `unevaluatedProperties`/`unevaluatedItems` nodes, since
    // `UnevaluatedPropertiesValidator`/`UnevaluatedItemsValidator` still
    // compile and evaluate standalone `if` for annotations.
    let mut reachable_v = vec![false; node_count];
    if node_count > 0 {
        reachable_v[0] = true;
        let mut work = vec![0usize];
        while let Some(u) = work.pop() {
            let e = &edges[u];
            let next_edges = e
                .all_same_v()
                .chain(e.same_obj.iter().copied())
                .chain(e.properties.iter().copied())
                .chain(e.pattern_properties.iter().copied())
                .chain(e.additional_properties)
                .chain(e.unevaluated_properties)
                .chain(e.property_names)
                .chain(e.prefix_items.iter().copied())
                .chain(e.items)
                .chain(e.unevaluated_items)
                .chain(e.contains);
            for v in next_edges.flatten() {
                if !reachable_v[v] {
                    reachable_v[v] = true;
                    work.push(v);
                }
            }
        }
    }
    let mut reachable_eval = reachable_v.clone();
    let mut mark_scope = vec![false; node_count];
    {
        let mut mark_work = Vec::new();
        for u in 0..node_count {
            if reachable_eval[u]
                && (edges[u].unevaluated_properties.is_some()
                    || edges[u].unevaluated_items.is_some())
            {
                mark_scope[u] = true;
                mark_work.push(u);
            }
        }
        let mut eval_work = Vec::new();
        while let Some(u) = mark_work.pop() {
            let e = &edges[u];
            let same_mark = e
                .eval_and_mark
                .iter()
                .copied()
                .chain(e.mark_only_any.iter().copied())
                .chain(e.same_obj.iter().copied())
                .chain(e.cond_children());
            for v in same_mark.flatten() {
                if !mark_scope[v] {
                    mark_scope[v] = true;
                    mark_work.push(v);
                }
                if !reachable_eval[v] {
                    reachable_eval[v] = true;
                    eval_work.push(v);
                }
            }
            while let Some(w) = eval_work.pop() {
                let ew = &edges[w];
                if (ew.unevaluated_properties.is_some() || ew.unevaluated_items.is_some())
                    && !mark_scope[w]
                {
                    mark_scope[w] = true;
                    mark_work.push(w);
                }
                let next_edges = ew
                    .all_same_v()
                    .chain(ew.same_obj.iter().copied())
                    .chain(ew.properties.iter().copied())
                    .chain(ew.pattern_properties.iter().copied())
                    .chain(ew.additional_properties)
                    .chain(ew.unevaluated_properties)
                    .chain(ew.property_names)
                    .chain(ew.prefix_items.iter().copied())
                    .chain(ew.items)
                    .chain(ew.unevaluated_items)
                    .chain(ew.contains);
                for x in next_edges.flatten() {
                    if !reachable_eval[x] {
                        reachable_eval[x] = true;
                        eval_work.push(x);
                    }
                }
            }
        }
    }

    // Account for `jsonschema::keywords::Discriminator::compile`, which runs
    // uncached on every `anyOf`/`oneOf` with `>= 3` branches, walks `$ref` and
    // `allOf` to collect pinned string `const`/1-item `enum` values and
    // `required` keys, and clones every branch's string plus the shared key.
    let mut pinned_str = vec![None; node_count];
    for &u in &topo {
        let mut best = edges[u].own_pinned_str_len;
        for &v in &edges[u].ref_targets {
            if let Some(len) = pinned_str[v] {
                best = Some(best.map_or(len, |cur| cur.max(len)));
            }
        }
        pinned_str[u] = best;
    }
    let mut disc_max_key = vec![None; node_count];
    let mut disc_max_val = vec![None; node_count];
    for &u in &topo {
        let e = &edges[u];
        let mut max_key = e.own_max_required_key_len;
        let mut max_val: Option<usize> = None;
        for v in e.properties.iter().copied().flatten() {
            if let Some(len) = pinned_str[v] {
                max_val = Some(max_val.map_or(len, |cur| cur.max(len)));
            }
        }
        for v in e
            .ref_targets
            .iter()
            .copied()
            .chain(e.all_of.iter().copied().flatten())
        {
            if let Some(len) = disc_max_key[v] {
                max_key = Some(max_key.map_or(len, |cur| cur.max(len)));
            }
            if let Some(len) = disc_max_val[v] {
                max_val = Some(max_val.map_or(len, |cur| cur.max(len)));
            }
        }
        disc_max_key[u] = max_key;
        disc_max_val[u] = max_val;
    }
    for u in 0..node_count {
        let mut disc_total = 0usize;
        for branches in &edges[u].unions {
            let all_pinned = branches
                .iter()
                .all(|b| b.is_some_and(|v| disc_max_key[v].is_some() && disc_max_val[v].is_some()));
            if !all_pinned {
                continue;
            }
            let branch_sum = branches.iter().flatten().fold(0usize, |acc, &v| {
                acc.saturating_add(disc_max_val[v].unwrap_or(0).saturating_add(64))
            });
            let key_bytes = branches[0]
                .and_then(|v| disc_max_key[v])
                .unwrap_or(0)
                .saturating_add(64);
            disc_total = disc_total.saturating_add(branch_sum.saturating_add(key_bytes));
        }
        if disc_total > 0 {
            edges[u].own_compile_bytes = edges[u].own_compile_bytes.saturating_add(disc_total);
            if reachable_eval[u] {
                extra_clone_bytes = extra_clone_bytes.saturating_add(disc_total);
                if extra_clone_bytes > MAX_INPUT_SCHEMA_CLONED_BYTES {
                    return Err(schema_issue("input schema size"));
                }
            }
        }
    }

    // Bound multi-round and multi-alias recompilation in `jsonschema::compiler`:
    // 1. Root `0` compiles initially with `dynamic_scope = []`, whereas any
    //    `$ref`/`$dynamicRef` evolves `dynamic_scope` to `[base_uri]`, so root
    //    `0` and `$ref` entries occupy distinct cache partitions and add rather
    //    than collapse.
    // 2. `seen` / `alias_placeholders` / `alias_nodes` are keyed by RFC 3986
    //    normalized alias URI while `location_nodes` is populated only after a
    //    node finishes compiling; distinct normalized aliases targeting the
    //    same node (`#/$defs/@` vs `#/$defs/%40`, `#/$defs/...` vs `#/%24defs/...`,
    //    `$anchor`, `$dynamicAnchor`) can each enter compilation independently.
    // 3. Deferred `$ref` rounds only reuse unsettled inline descendants within
    //    the round that compiled them.
    // Propagating `1[u == 0] + distinct_ref_aliases(u)` forward across all
    // inline-compiled `edges[u]` children in ascending JSON AST depth order
    // (guaranteed acyclic because every inline child has strictly greater AST
    // depth than its parent) bounds all three effects without skipping any
    // reachable schema node.
    let mut ref_aliases: Vec<HashSet<&str>> = vec![HashSet::new(); node_count];
    for u in 0..node_count {
        if !reachable_eval[u] {
            continue;
        }
        for (v, alias) in &edges[u].ref_alias_edges {
            ref_aliases[*v].insert(alias.as_str());
        }
    }
    let mut ast_order: Vec<usize> = (0..node_count).filter(|&u| reachable_eval[u]).collect();
    ast_order.sort_unstable_by_key(|&u| {
        ast_depth
            .get(&(walk.schema_nodes[u] as *const Value))
            .copied()
            .unwrap_or(0)
    });
    let mut uneval_items_scope = vec![false; node_count];
    let mut compile_mult = vec![0usize; node_count];
    let mut recompiled_bool_nodes = 0usize;
    for &u in &ast_order {
        let e = &edges[u];
        if e.unevaluated_items.is_some() {
            uneval_items_scope[u] = true;
        }
        if uneval_items_scope[u] {
            for v in e
                .eval_and_mark
                .iter()
                .copied()
                .chain(e.cond_children())
                .flatten()
            {
                if reachable_eval[v] {
                    uneval_items_scope[v] = true;
                }
            }
        }
        compile_mult[u] = compile_mult[u]
            .saturating_add(usize::from(u == 0))
            .saturating_add(ref_aliases[u].len());
        let cur = compile_mult[u];
        if cur == 0 {
            continue;
        }
        let cond_if_compiled = e.cond.is_some_and(ConditionalEdge::has_branch) || mark_scope[u];
        let cond_children = e.cond.into_iter().flat_map(|c| {
            [
                cond_if_compiled.then_some(c.if_child),
                c.then_child,
                c.else_child,
            ]
            .into_iter()
            .flatten()
        });
        let inline_children = e
            .eval_and_mark
            .iter()
            .copied()
            .chain(e.same_obj.iter().copied())
            .chain(e.properties.iter().copied())
            .chain(e.pattern_properties.iter().copied())
            .chain(e.prefix_items.iter().copied())
            .chain(
                [
                    e.additional_properties,
                    e.unevaluated_properties,
                    e.property_names,
                    e.items,
                    e.unevaluated_items,
                    e.contains,
                    e.not_child,
                ]
                .into_iter()
                .flatten(),
            )
            .chain(cond_children);
        let bool_extra = cur.saturating_sub(1);
        for child in inline_children {
            match child {
                Some(v) if reachable_eval[v] => {
                    compile_mult[v] = compile_mult[v].saturating_add(cur);
                }
                None => {
                    recompiled_bool_nodes = recompiled_bool_nodes.saturating_add(bool_extra);
                }
                _ => {}
            }
        }
        if uneval_items_scope[u]
            && e.has_split_contains_loc
            && let Some(child) = e.contains
        {
            match child {
                Some(v) if reachable_eval[v] => {
                    compile_mult[v] = compile_mult[v].saturating_add(cur);
                }
                None => {
                    recompiled_bool_nodes = recompiled_bool_nodes.saturating_add(cur);
                }
                _ => {}
            }
        }
    }
    for &u in &ast_order {
        compile_mult[u] = compile_mult[u].max(1);
    }
    let mut recompiled_nodes = recompiled_bool_nodes;
    if recompiled_nodes > MAX_INPUT_SCHEMA_UNEVALUATED_COMPILE_NODES {
        return Err(schema_issue("input schema complexity"));
    }
    let mut recompiled_cloned_pools = 0usize;
    for u in 0..node_count {
        if !reachable_eval[u] {
            continue;
        }
        let extra = compile_mult[u].saturating_sub(1);
        if extra == 0 {
            continue;
        }
        recompiled_nodes = recompiled_nodes.saturating_add(extra);
        if recompiled_nodes > MAX_INPUT_SCHEMA_UNEVALUATED_COMPILE_NODES {
            return Err(schema_issue("input schema complexity"));
        }
        let base_loc = walk
            .node_path_bytes
            .get(&(walk.schema_nodes[u] as *const Value))
            .copied()
            .unwrap_or(walk.root_id_bytes);
        let loc_cost = base_loc
            .saturating_mul(2usize.saturating_add(edges[u].own_keyword_count.saturating_mul(2)));
        let round_bytes = edges[u].own_compile_bytes.saturating_add(loc_cost);
        extra_clone_bytes = extra_clone_bytes.saturating_add(round_bytes.saturating_mul(extra));
        if extra_clone_bytes > MAX_INPUT_SCHEMA_CLONED_BYTES {
            return Err(schema_issue("input schema size"));
        }
        recompiled_cloned_pools = recompiled_cloned_pools
            .saturating_add(edges[u].cloned_regex_pools().saturating_mul(extra));
        if recompiled_cloned_pools > MAX_INPUT_SCHEMA_PATTERNS {
            return Err(schema_issue("input schema complexity"));
        }
    }

    // Bound compile-time uncached DAG expansion inside `jsonschema`'s
    // `PropertyValidators` and `ItemsValidators` compilers, mirroring their
    // exact traversal: `$ref`/`$dynamicRef` re-walks expand under the caller's
    // shifted `ctx.location()`, causing inline container descendants
    // (`additionalProperties`, `patternProperties`, `unevaluatedProperties`,
    // `contains`, `unevaluatedItems`, `allOf`/`anyOf`/`oneOf`, `if`) and any
    // nested `unevaluated*` sites inside them to re-compile uncached with the
    // caller's inherited `loc_bytes` (including any root `$id` base URI), while
    // canonical inline `then`/`else` subtrees keep their canonical location.
    // Pending-node reuse applies only to `$ref`/`$dynamicRef` cycles
    // (`compile_props_ref`/`compile_items_ref`), while nested inline
    // `unevaluated*` sites shadow outer pending entries just as in
    // `jsonschema-0.60.2/src/compiler.rs:755-784`. Every visited step
    // increments `expanded_nodes` and aborts immediately beyond
    // `MAX_INPUT_SCHEMA_UNEVALUATED_COMPILE_NODES`, bounding the simulator
    // itself to O(512) steps.
    struct UnevalCompileTracker<'a> {
        edges: &'a [NodeEdges],
        prop_active: Vec<bool>,
        item_active: Vec<bool>,
        expanded_nodes: usize,
        expanded_bytes: usize,
        cloned_regex_pools: usize,
    }

    impl UnevalCompileTracker<'_> {
        fn charge(
            &mut self,
            nodes: usize,
            bytes: usize,
            cloned_pools: usize,
        ) -> Result<(), ToolValidationError> {
            self.expanded_nodes = self.expanded_nodes.saturating_add(nodes);
            self.expanded_bytes = self.expanded_bytes.saturating_add(bytes);
            self.cloned_regex_pools = self.cloned_regex_pools.saturating_add(cloned_pools);
            if self.expanded_nodes > MAX_INPUT_SCHEMA_UNEVALUATED_COMPILE_NODES
                || self.expanded_bytes > MAX_INPUT_SCHEMA_UNEVALUATED_COMPILE_BYTES
                || self.cloned_regex_pools > MAX_INPUT_SCHEMA_PATTERNS
            {
                return Err(schema_issue("input schema unevaluated complexity"));
            }
            Ok(())
        }

        fn compile_opt_inline(
            &mut self,
            child: Option<usize>,
            loc_bytes: usize,
        ) -> Result<(), ToolValidationError> {
            match child {
                Some(v) => self.compile_inline(v, loc_bytes),
                None => self.charge(1, loc_bytes.saturating_mul(2), 0),
            }
        }

        fn compile_inline(
            &mut self,
            u: usize,
            loc_bytes: usize,
        ) -> Result<(), ToolValidationError> {
            let e = &self.edges[u];
            // Each compiled `SchemaNode` and every keyword validator/metadata
            // entry retains up to two copies of the inherited location/URI.
            // `pattern` and `patternProperties` share `Arc<regex::Regex>`,
            // whereas `additionalProperties` (when not `true`) combined with
            // `patternProperties` clones each `Regex` and its `Pool<Cache>`.
            let loc_cost = loc_bytes
                .saturating_mul(2usize.saturating_add(e.own_keyword_count.saturating_mul(2)));
            self.charge(
                1,
                e.own_compile_bytes.saturating_add(loc_cost),
                e.cloned_regex_pools(),
            )?;
            for (&child, &seg) in e.properties.iter().zip(&e.properties_seg_bytes) {
                self.compile_opt_inline(child, loc_bytes.saturating_add(seg))?;
            }
            for (&child, &seg) in e
                .pattern_properties
                .iter()
                .zip(&e.pattern_properties_seg_bytes)
            {
                self.compile_opt_inline(child, loc_bytes.saturating_add(seg))?;
            }
            let prefix_kw = pointer_segment_bytes("prefixItems");
            for (idx, &child) in e.prefix_items.iter().enumerate() {
                let seg = prefix_kw.saturating_add(pointer_index_bytes(idx));
                self.compile_opt_inline(child, loc_bytes.saturating_add(seg))?;
            }
            for (&child, &seg) in e.eval_and_mark.iter().zip(&e.eval_and_mark_seg_bytes) {
                self.compile_opt_inline(child, loc_bytes.saturating_add(seg))?;
            }
            for (&child, &seg) in e.same_obj.iter().zip(&e.same_obj_seg_bytes) {
                self.compile_opt_inline(child, loc_bytes.saturating_add(seg))?;
            }
            for (kw, child) in [
                ("additionalProperties", e.additional_properties),
                ("propertyNames", e.property_names),
                ("items", e.items),
                ("contains", e.contains),
                ("not", e.not_child),
            ] {
                if let Some(target) = child {
                    self.compile_opt_inline(
                        target,
                        loc_bytes.saturating_add(pointer_segment_bytes(kw)),
                    )?;
                }
            }
            if let Some(cond) = e.cond
                && cond.has_branch()
            {
                self.compile_opt_inline(
                    cond.if_child,
                    loc_bytes.saturating_add(pointer_segment_bytes("if")),
                )?;
                if let Some(then_child) = cond.then_child {
                    self.compile_opt_inline(
                        then_child,
                        loc_bytes.saturating_add(pointer_segment_bytes("then")),
                    )?;
                }
                if let Some(else_child) = cond.else_child {
                    self.compile_opt_inline(
                        else_child,
                        loc_bytes.saturating_add(pointer_segment_bytes("else")),
                    )?;
                }
            }
            // Regular `$ref` / `$dynamicRef` hits `alias_nodes` / `location_nodes`
            // cache in `jsonschema::keywords::ref_`, so inline recursion stops
            // there — EXCEPT sibling `unevaluatedProperties` / `unevaluatedItems`
            // on `u` still invoke `compile_props(u)` / `compile_items(u)` under
            // the shifted caller `ctx.location()`.
            if e.unevaluated_properties.is_some() {
                self.compile_props(u, loc_bytes, true)?;
            }
            if e.unevaluated_items.is_some() {
                self.compile_items(u, loc_bytes, true)?;
            }
            Ok(())
        }

        fn compile_props_ref(
            &mut self,
            u: usize,
            loc_bytes: usize,
        ) -> Result<(), ToolValidationError> {
            if self.prop_active[u] {
                return Ok(());
            }
            self.compile_props(u, loc_bytes, true)
        }

        fn compile_props(
            &mut self,
            u: usize,
            loc_bytes: usize,
            shifted: bool,
        ) -> Result<(), ToolValidationError> {
            let e = &self.edges[u];
            self.charge(1, e.own_prop_key_bytes.saturating_add(loc_bytes), 0)?;
            let prev = self.prop_active[u];
            self.prop_active[u] = true;
            let result = (|| {
                if shifted {
                    if let Some(child) = e.additional_properties {
                        self.compile_opt_inline(
                            child,
                            loc_bytes.saturating_add(pointer_segment_bytes("additionalProperties")),
                        )?;
                    }
                    for (&child, &seg) in e
                        .pattern_properties
                        .iter()
                        .zip(&e.pattern_properties_seg_bytes)
                    {
                        self.compile_opt_inline(child, loc_bytes.saturating_add(seg))?;
                    }
                    if let Some(child) = e.unevaluated_properties {
                        self.compile_opt_inline(
                            child,
                            loc_bytes
                                .saturating_add(pointer_segment_bytes("unevaluatedProperties")),
                        )?;
                    }
                }
                for (&child, &seg) in e.eval_and_mark.iter().zip(&e.eval_and_mark_seg_bytes) {
                    let child_loc = loc_bytes.saturating_add(seg);
                    if shifted {
                        self.compile_opt_inline(child, child_loc)?;
                    }
                    if let Some(v) = child {
                        self.compile_props(v, child_loc, shifted)?;
                    }
                }
                if let Some(cond) = e.cond {
                    let if_loc = loc_bytes.saturating_add(pointer_segment_bytes("if"));
                    if shifted {
                        self.compile_opt_inline(cond.if_child, if_loc)?;
                    }
                    if let Some(v) = cond.if_child {
                        self.compile_props(v, if_loc, shifted)?;
                    }
                    if let Some(Some(v)) = cond.then_child {
                        self.compile_props(
                            v,
                            loc_bytes.saturating_add(pointer_segment_bytes("then")),
                            shifted,
                        )?;
                    }
                    if let Some(Some(v)) = cond.else_child {
                        self.compile_props(
                            v,
                            loc_bytes.saturating_add(pointer_segment_bytes("else")),
                            shifted,
                        )?;
                    }
                }
                for v in e.mark_only_any.iter().copied().flatten() {
                    self.compile_props_ref(v, loc_bytes)?;
                }
                for (&child, &seg) in e.same_obj.iter().zip(&e.same_obj_seg_bytes) {
                    if let Some(v) = child {
                        self.compile_props(v, loc_bytes.saturating_add(seg), shifted)?;
                    }
                }
                Ok(())
            })();
            self.prop_active[u] = prev;
            result
        }

        fn compile_items_ref(
            &mut self,
            u: usize,
            loc_bytes: usize,
        ) -> Result<(), ToolValidationError> {
            if self.item_active[u] {
                return Ok(());
            }
            self.compile_items(u, loc_bytes, true)
        }

        fn compile_items(
            &mut self,
            u: usize,
            loc_bytes: usize,
            shifted: bool,
        ) -> Result<(), ToolValidationError> {
            self.charge(1, loc_bytes, 0)?;
            let prev = self.item_active[u];
            self.item_active[u] = true;
            let result = (|| {
                let e = &self.edges[u];
                if shifted && let Some(child) = e.unevaluated_items {
                    self.compile_opt_inline(
                        child,
                        loc_bytes.saturating_add(pointer_segment_bytes("unevaluatedItems")),
                    )?;
                }
                if (shifted || e.has_split_contains_loc)
                    && let Some(child) = e.contains
                {
                    self.compile_opt_inline(
                        child,
                        loc_bytes.saturating_add(pointer_segment_bytes("contains")),
                    )?;
                }
                for v in e.mark_only_any.iter().copied().flatten() {
                    self.compile_items_ref(v, loc_bytes)?;
                }
                for (&child, &seg) in e.eval_and_mark.iter().zip(&e.eval_and_mark_seg_bytes) {
                    let child_loc = loc_bytes.saturating_add(seg);
                    if shifted {
                        self.compile_opt_inline(child, child_loc)?;
                    }
                    if let Some(v) = child {
                        self.compile_items(v, child_loc, shifted)?;
                    }
                }
                if let Some(cond) = e.cond {
                    let if_loc = loc_bytes.saturating_add(pointer_segment_bytes("if"));
                    if shifted {
                        self.compile_opt_inline(cond.if_child, if_loc)?;
                    }
                    if let Some(v) = cond.if_child {
                        self.compile_items(v, if_loc, shifted)?;
                    }
                    if let Some(Some(v)) = cond.then_child {
                        self.compile_items(
                            v,
                            loc_bytes.saturating_add(pointer_segment_bytes("then")),
                            shifted,
                        )?;
                    }
                    if let Some(Some(v)) = cond.else_child {
                        self.compile_items(
                            v,
                            loc_bytes.saturating_add(pointer_segment_bytes("else")),
                            shifted,
                        )?;
                    }
                }
                Ok(())
            })();
            self.item_active[u] = prev;
            result
        }
    }

    let mut tracker = UnevalCompileTracker {
        edges: &edges,
        prop_active: vec![false; node_count],
        item_active: vec![false; node_count],
        expanded_nodes: 0,
        expanded_bytes: 0,
        cloned_regex_pools: 0,
    };
    for i in 0..node_count {
        if !reachable_eval[i] {
            continue;
        }
        let base_loc = walk
            .node_path_bytes
            .get(&(walk.schema_nodes[i] as *const Value))
            .copied()
            .unwrap_or(walk.root_id_bytes);
        for _ in 0..compile_mult[i] {
            if edges[i].unevaluated_properties.is_some() {
                tracker.compile_props(i, base_loc, false)?;
            }
            if edges[i].unevaluated_items.is_some() {
                tracker.compile_items(i, base_loc, false)?;
            }
        }
    }
    if recompiled_cloned_pools.saturating_add(tracker.cloned_regex_pools)
        > MAX_INPUT_SCHEMA_PATTERNS
    {
        return Err(schema_issue("input schema unevaluated complexity"));
    }
    let uneval_compile_bytes = tracker
        .expanded_nodes
        .saturating_mul(1_024)
        .saturating_add(tracker.expanded_bytes.saturating_mul(3));
    let main_cloned_pools =
        (0..node_count)
            .filter(|&i| reachable_eval[i])
            .fold(0usize, |acc, i| {
                acc.saturating_add(
                    edges[i]
                        .cloned_regex_pools()
                        .saturating_mul(compile_mult[i]),
                )
            });
    let extra_regex_cache_pools = main_cloned_pools.saturating_add(tracker.cloned_regex_pools);

    // Step 3: Exact-depth coupled `(V, M, V+M, 2V+M)` DP over `0..=MAX_JSON_DEPTH`
    // tracking on reachable nodes:
    // - leaf-visit fan-out (`<= 32` at every depth so linear recursive trees
    //   stay O(1)),
    // - `unevaluatedProperties`/`unevaluatedItems` evaluations across container
    //   steps (`<= 4`, including `M` re-walk passes),
    // - per-key/per-value costly evaluations (`<= 8` for `is_valid` / passing
    //   passes, split by JSON value type across `pattern`, `patternProperties`,
    //   `multipleOf`, `dependentRequired`, large `required`, non-string `enum`,
    //   `uniqueItems`, `contains`). For non-union schemas, `Validator::validate`
    //   runs `is_valid` followed by `validate` on at most one failing leaf
    //   across the entire instance before short-circuiting immediately via `?`
    //   (`jsonschema/src/node.rs`), adding strictly `<= 1` leaf call total.
    let mut r_val_str = vec![0usize; node_count];
    let mut r_val_num = vec![0usize; node_count];
    let mut r_val_obj = vec![EvalBand::<usize>::default(); node_count];
    let mut r_val_arr = vec![EvalBand::<usize>::default(); node_count];
    let mut r_obj_key = vec![EvalBand::<usize>::default(); node_count];
    let mut base_scalar = vec![1usize; node_count];

    for &u in &topo {
        if !reachable_eval[u] {
            continue;
        }
        let e = &edges[u];
        let arr_mark_active = e.items.is_none();

        let mut str_r = e.costly_str.saturating_add(e.costly_any);
        let mut num_r = e.costly_num.saturating_add(e.costly_any);
        let own_contains = usize::from(e.contains.is_some());
        let mut obj_r = EvalBand::leaf(e.costly_obj.saturating_add(e.costly_any), 0);
        let mut arr_r = EvalBand::leaf(
            e.costly_arr.saturating_add(e.costly_any),
            if arr_mark_active { own_contains } else { 0 },
        );

        for v in e.eval_and_mark.iter().copied().flatten() {
            str_r = str_r.saturating_add(r_val_str[v]);
            num_r = num_r.saturating_add(r_val_num[v]);
            obj_r.add_eval_and_mark(r_val_obj[v], true);
            arr_r.add_eval_and_mark(r_val_arr[v], arr_mark_active);
        }
        for v in e.mark_only_any.iter().copied().flatten() {
            str_r = str_r.saturating_add(r_val_str[v]);
            num_r = num_r.saturating_add(r_val_num[v]);
            obj_r.add_mark_only(r_val_obj[v], true);
            arr_r.add_mark_only(r_val_arr[v], arr_mark_active);
        }
        if let Some(cond) = e.cond {
            let v_branch = |branch: Option<Option<usize>>, arr: &[usize]| {
                branch.flatten().map_or(0, |v| arr[v])
            };
            let b_branch = |branch: Option<Option<usize>>, arr: &[EvalBand<usize>]| {
                branch.flatten().map_or_else(EvalBand::default, |v| arr[v])
            };
            if cond.has_branch() {
                let if_str = cond.if_child.map_or(0, |v| r_val_str[v]);
                str_r = str_r.saturating_add(if_str).saturating_add(
                    v_branch(cond.then_child, &r_val_str)
                        .max(v_branch(cond.else_child, &r_val_str)),
                );
                let if_num = cond.if_child.map_or(0, |v| r_val_num[v]);
                num_r = num_r.saturating_add(if_num).saturating_add(
                    v_branch(cond.then_child, &r_val_num)
                        .max(v_branch(cond.else_child, &r_val_num)),
                );
                obj_r.add_cond(
                    b_branch(Some(cond.if_child), &r_val_obj),
                    b_branch(cond.then_child, &r_val_obj),
                    b_branch(cond.else_child, &r_val_obj),
                    true,
                );
                arr_r.add_cond(
                    b_branch(Some(cond.if_child), &r_val_arr),
                    b_branch(cond.then_child, &r_val_arr),
                    b_branch(cond.else_child, &r_val_arr),
                    arr_mark_active,
                );
            } else {
                obj_r.add_standalone_if(b_branch(Some(cond.if_child), &r_val_obj), true);
                arr_r.add_standalone_if(b_branch(Some(cond.if_child), &r_val_arr), arr_mark_active);
            }
        }
        for v in e.same_obj.iter().copied().flatten() {
            obj_r.add_mark_only(r_val_obj[v], true);
        }
        if let Some(Some(v)) = e.not_child {
            str_r = str_r.saturating_add(r_val_str[v]);
            num_r = num_r.saturating_add(r_val_num[v]);
            obj_r.add_not(r_val_obj[v].val);
            arr_r.add_not(r_val_arr[v].val);
        }
        if reval_props[u] {
            obj_r.apply_reval();
        }
        if e.unevaluated_items.is_some() && arr_mark_active {
            arr_r.apply_reval();
        }
        if str_r > MAX_INPUT_SCHEMA_COSTLY_EVALS
            || num_r > MAX_INPUT_SCHEMA_COSTLY_EVALS
            || obj_r.val > MAX_INPUT_SCHEMA_COSTLY_EVALS
            || arr_r.val > MAX_INPUT_SCHEMA_COSTLY_EVALS
        {
            return Err(schema_issue("input schema costly evaluation count"));
        }
        r_val_str[u] = str_r;
        r_val_num[u] = num_r;
        r_val_obj[u] = obj_r;
        r_val_arr[u] = arr_r;

        let mut scalar = 1usize;
        for child in e
            .eval_and_mark
            .iter()
            .copied()
            .chain(e.mark_only_any.iter().copied())
            .chain(e.not_child)
        {
            scalar = scalar.saturating_add(child.map_or(1, |v| base_scalar[v]));
        }
        if let Some(cond) = e.cond
            && cond.has_branch()
        {
            let if_s = cond.if_child.map_or(1, |v| base_scalar[v]);
            let then_s = cond
                .then_child
                .map_or(0, |c| c.map_or(1, |v| base_scalar[v]));
            let else_s = cond
                .else_child
                .map_or(0, |c| c.map_or(1, |v| base_scalar[v]));
            scalar = scalar
                .saturating_add(if_s)
                .saturating_add(then_s.max(else_s));
        }
        if scalar > MAX_INPUT_SCHEMA_EVAL_FANOUT {
            return Err(schema_issue("input schema complexity"));
        }
        base_scalar[u] = scalar;
    }

    // Compute per-key costly evaluations (`patternProperties` + `propertyNames`)
    // after `r_val_str` is fully populated so container-edge `propertyNames`
    // targets are always initialized regardless of topological order.
    for &u in &topo {
        if !reachable_eval[u] {
            continue;
        }
        let e = &edges[u];
        let pat_cost = e.pattern_properties.len().saturating_mul(3);
        let prop_names_cost = e.property_names.flatten().map_or(0, |v| r_val_str[v]);
        let mut key_r = EvalBand::leaf(pat_cost.saturating_add(prop_names_cost), pat_cost);
        for v in e.eval_and_mark.iter().copied().flatten() {
            key_r.add_eval_and_mark(r_obj_key[v], true);
        }
        for v in e
            .mark_only_any
            .iter()
            .copied()
            .chain(e.same_obj.iter().copied())
            .flatten()
        {
            key_r.add_mark_only(r_obj_key[v], true);
        }
        if let Some(cond) = e.cond {
            let b_branch = |branch: Option<Option<usize>>| {
                branch
                    .flatten()
                    .map_or_else(EvalBand::default, |v| r_obj_key[v])
            };
            if cond.has_branch() {
                key_r.add_cond(
                    b_branch(Some(cond.if_child)),
                    b_branch(cond.then_child),
                    b_branch(cond.else_child),
                    true,
                );
            } else {
                key_r.add_standalone_if(b_branch(Some(cond.if_child)), true);
            }
        }
        if let Some(Some(v)) = e.not_child {
            key_r.add_not(r_obj_key[v].val);
        }
        // `UnevaluatedPropertiesValidator` re-matches `patternProperties` even
        // on the static fast path (`StaticEvaluated::covers`) unless
        // `additionalProperties` short-circuits it.
        if reval_props[u]
            || (e.unevaluated_properties.is_some() && e.additional_properties.is_none())
        {
            key_r.apply_reval();
        }
        if key_r.val > MAX_INPUT_SCHEMA_COSTLY_EVALS {
            return Err(schema_issue("input schema costly evaluation count"));
        }
        r_obj_key[u] = key_r;
    }

    let mut prev_any = vec![1usize; node_count];
    let mut curr_obj = vec![EvalBand::<usize>::default(); node_count];
    let mut curr_arr = vec![EvalBand::<usize>::default(); node_count];
    let mut prev_r_any = vec![CostlyWeights::default(); node_count];
    let mut curr_r_obj = vec![EvalBand::<CostlyWeights>::default(); node_count];
    let mut curr_r_arr = vec![EvalBand::<CostlyWeights>::default(); node_count];
    let mut prev_u_any = vec![0usize; node_count];
    let mut curr_u_obj = vec![EvalBand::<usize>::default(); node_count];
    let mut curr_u_arr = vec![EvalBand::<usize>::default(); node_count];

    for depth in 0..=crate::MAX_JSON_DEPTH {
        let bool_same = usize::from(depth == 0);
        let bool_band = EvalBand::leaf(bool_same, 0);
        for &u in &topo {
            if !reachable_eval[u] {
                continue;
            }
            let e = &edges[u];
            let arr_mark_active = e.items.is_none();
            let mut obj = bool_band;
            let mut arr = bool_band;
            let mut r_ov = EvalBand::<CostlyWeights>::default();
            let mut r_ar = EvalBand::<CostlyWeights>::default();
            let mut u_obj = EvalBand::leaf(
                usize::from(depth == 0 && e.unevaluated_properties.is_some()),
                0,
            );
            let mut u_arr =
                EvalBand::leaf(usize::from(depth == 0 && e.unevaluated_items.is_some()), 0);

            for &child in &e.eval_and_mark {
                match child {
                    Some(v) => {
                        obj.add_eval_and_mark(curr_obj[v], true);
                        arr.add_eval_and_mark(curr_arr[v], arr_mark_active);
                        r_ov.add_eval_and_mark(curr_r_obj[v], true);
                        r_ar.add_eval_and_mark(curr_r_arr[v], arr_mark_active);
                        u_obj.add_eval_and_mark(curr_u_obj[v], true);
                        u_arr.add_eval_and_mark(curr_u_arr[v], arr_mark_active);
                    }
                    None => {
                        obj.add_eval_and_mark(bool_band, true);
                        arr.add_eval_and_mark(bool_band, arr_mark_active);
                    }
                }
            }
            for &child in &e.mark_only_any {
                match child {
                    Some(v) => {
                        obj.add_mark_only(curr_obj[v], true);
                        arr.add_mark_only(curr_arr[v], arr_mark_active);
                        r_ov.add_mark_only(curr_r_obj[v], true);
                        r_ar.add_mark_only(curr_r_arr[v], arr_mark_active);
                        u_obj.add_mark_only(curr_u_obj[v], true);
                        u_arr.add_mark_only(curr_u_arr[v], arr_mark_active);
                    }
                    None => {
                        obj.add_mark_only(bool_band, true);
                        arr.add_mark_only(bool_band, arr_mark_active);
                    }
                }
            }
            if let Some(cond) = e.cond {
                let eval_band = |child: Option<Option<usize>>, arr: &[EvalBand<usize>]| match child
                {
                    None => EvalBand::default(),
                    Some(None) => bool_band,
                    Some(Some(v)) => arr[v],
                };
                let zero_band = |child: Option<Option<usize>>, arr: &[EvalBand<usize>]| {
                    child.flatten().map_or_else(EvalBand::default, |v| arr[v])
                };
                let w_band = |child: Option<Option<usize>>, arr: &[EvalBand<CostlyWeights>]| {
                    child.flatten().map_or_else(EvalBand::default, |v| arr[v])
                };

                if cond.has_branch() {
                    obj.add_cond(
                        eval_band(Some(cond.if_child), &curr_obj),
                        eval_band(cond.then_child, &curr_obj),
                        eval_band(cond.else_child, &curr_obj),
                        true,
                    );
                    arr.add_cond(
                        eval_band(Some(cond.if_child), &curr_arr),
                        eval_band(cond.then_child, &curr_arr),
                        eval_band(cond.else_child, &curr_arr),
                        arr_mark_active,
                    );
                    r_ov.add_cond(
                        w_band(Some(cond.if_child), &curr_r_obj),
                        w_band(cond.then_child, &curr_r_obj),
                        w_band(cond.else_child, &curr_r_obj),
                        true,
                    );
                    r_ar.add_cond(
                        w_band(Some(cond.if_child), &curr_r_arr),
                        w_band(cond.then_child, &curr_r_arr),
                        w_band(cond.else_child, &curr_r_arr),
                        arr_mark_active,
                    );
                    u_obj.add_cond(
                        zero_band(Some(cond.if_child), &curr_u_obj),
                        zero_band(cond.then_child, &curr_u_obj),
                        zero_band(cond.else_child, &curr_u_obj),
                        true,
                    );
                    u_arr.add_cond(
                        zero_band(Some(cond.if_child), &curr_u_arr),
                        zero_band(cond.then_child, &curr_u_arr),
                        zero_band(cond.else_child, &curr_u_arr),
                        arr_mark_active,
                    );
                } else {
                    obj.add_standalone_if(eval_band(Some(cond.if_child), &curr_obj), true);
                    arr.add_standalone_if(
                        eval_band(Some(cond.if_child), &curr_arr),
                        arr_mark_active,
                    );
                    r_ov.add_standalone_if(w_band(Some(cond.if_child), &curr_r_obj), true);
                    r_ar.add_standalone_if(
                        w_band(Some(cond.if_child), &curr_r_arr),
                        arr_mark_active,
                    );
                    u_obj.add_standalone_if(zero_band(Some(cond.if_child), &curr_u_obj), true);
                    u_arr.add_standalone_if(
                        zero_band(Some(cond.if_child), &curr_u_arr),
                        arr_mark_active,
                    );
                }
            }
            if let Some(child) = e.not_child {
                match child {
                    Some(v) => {
                        obj.add_not(curr_obj[v].val);
                        arr.add_not(curr_arr[v].val);
                        r_ov.add_not(curr_r_obj[v].val);
                        r_ar.add_not(curr_r_arr[v].val);
                        u_obj.add_not(curr_u_obj[v].val);
                        u_arr.add_not(curr_u_arr[v].val);
                    }
                    None => {
                        obj.add_not(bool_same);
                        arr.add_not(bool_same);
                    }
                }
            }
            for &child in &e.same_obj {
                match child {
                    Some(v) => {
                        obj.add_mark_only(curr_obj[v], true);
                        r_ov.add_mark_only(curr_r_obj[v], true);
                        u_obj.add_mark_only(curr_u_obj[v], true);
                    }
                    None => {
                        obj.add_mark_only(bool_band, true);
                    }
                }
            }

            if depth > 0 {
                let prev_cost =
                    |child: Option<usize>| child.map_or(usize::from(depth == 1), |v| prev_any[v]);
                let prev_r = |child: Option<usize>| {
                    child.map_or(CostlyWeights::default(), |v| prev_r_any[v])
                };
                let prev_u = |child: Option<usize>| child.map_or(0, |v| prev_u_any[v]);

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
                let prop_names = if depth == 1 {
                    e.property_names
                        .map_or(0, |child| child.map_or(1, |v| base_scalar[v]))
                } else {
                    0
                };
                let obj_child = max_prop
                    .saturating_add(sum_pat)
                    .max(addl_props)
                    .max(uneval_props)
                    .saturating_add(prop_names);
                obj.add_direct(
                    obj_child,
                    if matches!(e.unevaluated_properties, Some(Some(_))) {
                        uneval_props
                    } else {
                        0
                    },
                );

                // Property-name-agnostic `max` across `properties` is an
                // intentional O(N) conservative upper bound avoiding O(N*P*D)
                // per-key DP maps across combinators.
                let max_r_prop = e
                    .properties
                    .iter()
                    .copied()
                    .map(prev_r)
                    .fold(CostlyWeights::default(), CostlyWeights::max);
                let mut sum_r_pat = CostlyWeights::default();
                for &child in &e.pattern_properties {
                    sum_r_pat = sum_r_pat.add(prev_r(child));
                }
                let addl_r = e
                    .additional_properties
                    .map_or(CostlyWeights::default(), prev_r);
                let uneval_r = e
                    .unevaluated_properties
                    .map_or(CostlyWeights::default(), prev_r);
                r_ov.add_direct(
                    max_r_prop.add(sum_r_pat).max(addl_r).max(uneval_r),
                    if matches!(e.unevaluated_properties, Some(Some(_))) {
                        uneval_r
                    } else {
                        CostlyWeights::default()
                    },
                );

                let max_u_prop = e.properties.iter().copied().map(prev_u).max().unwrap_or(0);
                let mut sum_u_pat: usize = 0;
                for &child in &e.pattern_properties {
                    sum_u_pat = sum_u_pat.saturating_add(prev_u(child));
                }
                let addl_u = e.additional_properties.map_or(0, prev_u);
                let uneval_u = e.unevaluated_properties.map_or(0, prev_u);
                u_obj.add_direct(
                    max_u_prop
                        .saturating_add(sum_u_pat)
                        .max(addl_u)
                        .max(uneval_u),
                    if matches!(e.unevaluated_properties, Some(Some(_))) {
                        uneval_u
                    } else {
                        0
                    },
                );

                let max_prefix = e
                    .prefix_items
                    .iter()
                    .copied()
                    .map(prev_cost)
                    .max()
                    .unwrap_or(0);
                let items = e.items.map_or(0, prev_cost);
                let uneval_items = if arr_mark_active {
                    e.unevaluated_items.map_or(0, prev_cost)
                } else {
                    0
                };
                let contains = e.contains.map_or(0, prev_cost);
                let arr_child = max_prefix
                    .max(items)
                    .max(uneval_items)
                    .saturating_add(contains);
                let arr_mark = if arr_mark_active {
                    contains.saturating_add(if matches!(e.unevaluated_items, Some(Some(_))) {
                        uneval_items
                    } else {
                        0
                    })
                } else {
                    0
                };
                arr.add_direct(arr_child, arr_mark);

                let max_r_prefix = e
                    .prefix_items
                    .iter()
                    .copied()
                    .map(prev_r)
                    .fold(CostlyWeights::default(), CostlyWeights::max);
                let items_r = e.items.map_or(CostlyWeights::default(), prev_r);
                let uneval_items_r = if arr_mark_active {
                    e.unevaluated_items.map_or(CostlyWeights::default(), prev_r)
                } else {
                    CostlyWeights::default()
                };
                let contains_r = e.contains.map_or(CostlyWeights::default(), prev_r);
                let arr_child_r = max_r_prefix
                    .max(items_r)
                    .max(uneval_items_r)
                    .add(contains_r);
                let arr_mark_r = if arr_mark_active {
                    let base = if matches!(e.unevaluated_items, Some(Some(_))) {
                        uneval_items_r
                    } else {
                        CostlyWeights::default()
                    };
                    base.add(contains_r)
                } else {
                    CostlyWeights::default()
                };
                r_ar.add_direct(arr_child_r, arr_mark_r);

                let max_u_prefix = e
                    .prefix_items
                    .iter()
                    .copied()
                    .map(prev_u)
                    .max()
                    .unwrap_or(0);
                let items_u = e.items.map_or(0, prev_u);
                let uneval_items_u = if arr_mark_active {
                    e.unevaluated_items.map_or(0, prev_u)
                } else {
                    0
                };
                let contains_u = e.contains.map_or(0, prev_u);
                let arr_child_u = max_u_prefix
                    .max(items_u)
                    .max(uneval_items_u)
                    .saturating_add(contains_u);
                let arr_mark_u = if arr_mark_active {
                    contains_u.saturating_add(if matches!(e.unevaluated_items, Some(Some(_))) {
                        uneval_items_u
                    } else {
                        0
                    })
                } else {
                    0
                };
                u_arr.add_direct(arr_child_u, arr_mark_u);
            }

            if reval_props[u] {
                obj.apply_reval();
                r_ov.apply_reval();
                u_obj.apply_reval();
            }
            if e.unevaluated_items.is_some() && arr_mark_active {
                arr.apply_reval();
                r_ar.apply_reval();
                u_arr.apply_reval();
            }

            if obj.val > MAX_INPUT_SCHEMA_EVAL_FANOUT || arr.val > MAX_INPUT_SCHEMA_EVAL_FANOUT {
                return Err(schema_issue("input schema complexity"));
            }
            if u_obj.val > MAX_INPUT_SCHEMA_UNEVALUATED_EVALS
                || u_arr.val > MAX_INPUT_SCHEMA_UNEVALUATED_EVALS
            {
                return Err(schema_issue("input schema unevaluated complexity"));
            }
            if r_ov.val.exceeds(MAX_INPUT_SCHEMA_COSTLY_EVALS)
                || r_ar.val.exceeds(MAX_INPUT_SCHEMA_COSTLY_EVALS)
            {
                return Err(schema_issue("input schema costly evaluation count"));
            }
            curr_obj[u] = obj;
            curr_arr[u] = arr;
            curr_r_obj[u] = r_ov;
            curr_r_arr[u] = r_ar;
            curr_u_obj[u] = u_obj;
            curr_u_arr[u] = u_arr;
        }
        let mut any_nonzero_next = false;
        for i in 0..node_count {
            if !reachable_eval[i] {
                continue;
            }
            prev_any[i] = curr_obj[i].val.max(curr_arr[i].val);
            prev_r_any[i] = if depth == 0 {
                CostlyWeights {
                    str: r_val_str[i],
                    num: r_val_num[i],
                    obj: r_val_obj[i].val,
                    arr: r_val_arr[i].val,
                    key: r_obj_key[i].val,
                }
            } else {
                curr_r_obj[i].val.max(curr_r_arr[i].val)
            };
            prev_u_any[i] = curr_u_obj[i].val.max(curr_u_arr[i].val);
            if prev_any[i] != 0 || prev_u_any[i] != 0 || prev_r_any[i] != CostlyWeights::default() {
                any_nonzero_next = true;
            }
        }
        // For `depth >= 2`, every base term is zero (`bool_same == 0` and
        // `depth == 1` boolean/propertyNames seeds are inactive), so once all
        // propagated states reach zero after `depth >= 1`, all deeper passes
        // are identically zero.
        if depth > 0 && !any_nonzero_next {
            break;
        }
    }
    let has_union = (0..node_count).any(|i| {
        reachable_v[i]
            && walk.schema_nodes[i]
                .as_object()
                .is_some_and(|map| map.contains_key("anyOf") || map.contains_key("oneOf"))
    });
    Ok(SchemaComplexity {
        max_not_depth,
        has_union,
        extra_clone_bytes,
        uneval_compile_bytes,
        extra_regex_cache_pools,
    })
}

fn is_valid_root_schema_id(id: &str) -> bool {
    if id.is_empty() || id.contains('#') {
        return false;
    }
    let bytes = id.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if bytes.get(i + 1).is_none_or(|b| hex_digit(*b).is_none())
                    || bytes.get(i + 2).is_none_or(|b| hex_digit(*b).is_none())
                {
                    return false;
                }
                i += 3;
            }
            b if b <= b' '
                || b >= 0x7f
                || matches!(
                    b,
                    b'<' | b'>' | b'"' | b'{' | b'}' | b'|' | b'\\' | b'^' | b'`'
                ) =>
            {
                return false;
            }
            _ => i += 1,
        }
    }
    // RFC 3986 §3.1 / §4.2: a colon before the first `/` or `?` (outside a
    // network-path `//` reference) must be preceded by a valid URI scheme.
    let mut rest = id;
    if !id.starts_with("//") {
        let first_delim = id.find([':', '/', '?']);
        if let Some(pos) = first_delim
            && id.as_bytes()[pos] == b':'
        {
            let scheme = &id.as_bytes()[..pos];
            if !scheme.first().is_some_and(u8::is_ascii_alphabetic)
                || !scheme[1..]
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
            {
                return false;
            }
            rest = &id[pos + 1..];
        }
    }
    // RFC 3986 §3.2.2: `[` and `]` are only permitted wrapping an IP-literal
    // host inside an authority component (`//authority`), never in path/query.
    if let Some(after_slashes) = rest.strip_prefix("//") {
        let auth_end = after_slashes
            .find(['/', '?'])
            .unwrap_or(after_slashes.len());
        let authority = &after_slashes[..auth_end];
        let tail = &after_slashes[auth_end..];
        if tail.contains(['[', ']']) {
            return false;
        }
        let host_port = match authority.split_once('@') {
            Some((userinfo, hp)) => {
                if userinfo.contains(['[', ']']) || hp.contains('@') {
                    return false;
                }
                hp
            }
            None => authority,
        };
        if host_port.contains(['[', ']']) {
            let Some(after_open) = host_port.strip_prefix('[') else {
                return false;
            };
            let Some((ip_literal, after_close)) = after_open.split_once(']') else {
                return false;
            };
            if ip_literal.is_empty()
                || ip_literal.contains(['[', ']'])
                || after_close.contains(['[', ']'])
                || !(after_close.is_empty()
                    || after_close
                        .strip_prefix(':')
                        .is_some_and(|p| p.bytes().all(|b| b.is_ascii_digit())))
            {
                return false;
            }
        }
    } else if rest.contains(['[', ']']) {
        return false;
    }
    url::Url::parse("https://example.invalid/")
        .and_then(|base| base.join(id))
        .is_ok()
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
                if bytes.get(i + 1).is_none_or(|b| hex_digit(*b).is_none())
                    || bytes.get(i + 2).is_none_or(|b| hex_digit(*b).is_none())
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

fn resolve_pointer_target<'a>(root: &'a Value, reference: &str) -> Result<(&'a Value, usize), ()> {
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
        return Ok((root, 0));
    }
    if !fragment.starts_with('/') {
        return Err(());
    }
    let decoded = percent_decode_utf8(&fragment[1..])?;
    let mut current = root;
    let mut pos = Pos::Schema;
    let mut depth = 0usize;
    for raw in decoded.split('/') {
        depth += 1;
        let token = unescape_pointer_segment(raw)?;
        if pos == Pos::Schema
            && (matches!(classify_keyword(&token), SchemaKeyword::Literal)
                || matches!(
                    token.as_str(),
                    "dependentRequired" | "$anchor" | "$dynamicAnchor"
                ))
        {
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
    }
    if matches!(pos, Pos::SchemaMap | Pos::SchemaArray) {
        return Err(());
    }
    Ok((current, depth))
}

fn percent_decode_utf8(input: &str) -> Result<String, ()> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = hex_digit(*bytes.get(i + 1).ok_or(())?).ok_or(())?;
            let lo = hex_digit(*bytes.get(i + 2).ok_or(())?).ok_or(())?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

fn normalize_local_ref_fragment(fragment: &str) -> String {
    let bytes = fragment.as_bytes();
    let mut out = String::with_capacity(fragment.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let (Some(&b1), Some(&b2)) = (bytes.get(i + 1), bytes.get(i + 2))
            && let (Some(hi), Some(lo)) = (hex_digit(b1), hex_digit(b2))
        {
            let decoded = (hi << 4) | lo;
            if decoded.is_ascii_alphanumeric() || matches!(decoded, b'-' | b'.' | b'_' | b'~') {
                out.push(decoded as char);
            } else {
                out.push('%');
                out.push(b1.to_ascii_uppercase() as char);
                out.push(b2.to_ascii_uppercase() as char);
            }
            i += 3;
        } else {
            let ch = fragment[i..].chars().next().unwrap_or_default();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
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
