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
const MAX_INPUT_SCHEMA_ERROR_EVAL_FANOUT: usize = MAX_INPUT_SCHEMA_EVAL_FANOUT * 2;
const MAX_INPUT_SCHEMA_NOT_DEPTH: usize = 4;
const MAX_INPUT_SCHEMA_UNEVALUATED_EVALS: usize = 4;
const MAX_INPUT_SCHEMA_COSTLY_EVALS: usize = 8;
const MAX_INPUT_SCHEMA_ERROR_COSTLY_EVALS: usize = MAX_INPUT_SCHEMA_COSTLY_EVALS * 2;
const MAX_INPUT_SCHEMA_NON_STRING_ENUM_ITEMS: usize = 32;
const MAX_INPUT_SCHEMA_DEPENDENT_REQUIRED_PAIRS: usize = 128;
const MAX_INPUT_SCHEMA_UNIQUE_COMPLEX_ITEMS: u64 = 64;
const MAX_INPUT_SCHEMA_LOCATION_BYTES: usize = 1024 * 1024;
const MAX_INPUT_SCHEMA_NODES: usize = 4_096;

pub const MAX_INPUT_SCHEMA_PATTERNS: usize = 32;
pub const MAX_INPUT_SCHEMA_PATTERN_PROPERTIES: usize = 2;
pub const INPUT_SCHEMA_PATTERN_SIZE_LIMIT_BYTES: usize = 10 * 1024;
pub const INPUT_SCHEMA_PATTERN_DFA_SIZE_LIMIT_BYTES: usize = 16 * 1024;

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

/// Check Draft 2020-12 schema positions, local references, node/location/regex
/// budgets, negation depth, and depth-bounded complexity. Consumers compile the
/// schema separately with external resolution disabled.
pub fn validate_input_schema_structure(schema: &Value) -> Result<(), ValidationError> {
    check_input_schema(schema).map_err(|issue| issue.error)
}

/// Conservative compiled-cache weight estimate (in bytes) for a validated input
/// schema, used by the Hub schema LRU to bound retained memory (accounting for
/// per-thread lazy `Pool<Cache>` allocations across concurrent CPU workers).
pub fn estimate_input_schema_cache_bytes(schema: &Value) -> usize {
    match analyze_input_schema(schema) {
        Ok(walk) => {
            let not_factor = walk.max_not_depth.saturating_add(1);
            let pattern_weight = INPUT_SCHEMA_PATTERN_DFA_SIZE_LIMIT_BYTES.saturating_mul(64);
            walk.node_count
                .saturating_mul(2_048)
                .saturating_add(walk.string_bytes.saturating_mul(2))
                .saturating_mul(not_factor)
                .saturating_add(walk.location_bytes.saturating_mul(2))
                .saturating_add(walk.pattern_count.saturating_mul(pattern_weight))
                .max(4 * 1024)
        }
        Err(_) => MAX_INPUT_SCHEMA_LOCATION_BYTES,
    }
}

/// Iteratively inspect Draft 2020-12 subschemas that `jsonschema::build` may
/// skip or defer:
/// - invokes `on_nonstandard_subschema` top-down (outermost ancestor first) for
///   `$ref`/`$dynamicRef` targets living outside standard Draft 2020-12
///   subschema positions (e.g. `definitions`, `x-*`),
/// - invokes `on_pattern` at most once per unique deferred regex string in
///   `pattern` and `patternProperties` (unused `$defs`/`definitions`,
///   standalone `if`, standalone `then`/`else`, `contentSchema`, and
///   `$ref`/`$dynamicRef` targets) while skipping patterns already eagerly
///   compiled by `jsonschema::build`.
///
/// Error paths are formatted lazily via `map_error` only when a callback fails,
/// and paths remain pinned at the originating `$ref`/`$dynamicRef` site once a
/// reference is followed.
pub fn inspect_input_schema<E>(
    schema: &Value,
    mut on_nonstandard_subschema: impl FnMut(&Value) -> Result<(), ()>,
    mut on_pattern: impl FnMut(&str) -> Result<(), ()>,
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
        if !visited.insert(ptr) {
            continue;
        }
        if item.from_ref && !standard_schemas.contains(&ptr) {
            nonstandard_targets.push((item.ref_depth, item.value, item.path_node));
        }
        let Some(node) = item.value.as_object() else {
            continue;
        };
        if let Some(pattern) = node.get("pattern").and_then(Value::as_str)
            && seen_patterns.insert(pattern)
            && !item.eager
            && on_pattern(pattern).is_err()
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
                if seen_patterns.insert(regex.as_str()) && !item.eager && on_pattern(regex).is_err()
                {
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

pub(crate) fn check_input_schema(schema: &Value) -> Result<(), ToolValidationError> {
    analyze_input_schema(schema).map(drop)
}

fn analyze_input_schema<'a>(schema: &'a Value) -> Result<SchemaWalk<'a>, ToolValidationError> {
    if schema.get("type").and_then(Value::as_str) != Some("object") {
        return Err(schema_issue("object input schema").under("type"));
    }
    let mut walk = SchemaWalk::default();
    check_schema_node(schema, true, 0, 0, true, None, &mut walk)?;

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

    walk.max_not_depth = check_schema_complexity(schema, &walk)?;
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
    schema_nodes: Vec<&'a Value>,
    unique_items_paths: HashMap<*const Value, Option<usize>>,
    pattern_count: usize,
    location_bytes: usize,
    node_count: usize,
    string_bytes: usize,
    max_not_depth: usize,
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

fn pointer_segment_bytes(segment: &str) -> usize {
    1 + segment.len() + segment.bytes().filter(|&b| b == b'~' || b == b'/').count()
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
    charge_tree: bool,
    walk: &mut SchemaWalk<'_>,
) -> Result<(), ToolValidationError> {
    if charge_tree {
        walk.charge_node()?;
    }
    match value {
        Value::Object(map) => {
            if depth >= crate::MAX_JSON_DEPTH {
                return Err(schema_issue("input schema depth"));
            }
            for (key, child) in map {
                if charge_tree {
                    walk.string_bytes = walk.string_bytes.saturating_add(key.len());
                }
                check_literal_value(child, depth + 1, charge_tree, walk)
                    .map_err(|issue| issue.under(key))?;
            }
            Ok(())
        }
        Value::Array(items) => {
            if depth >= crate::MAX_JSON_DEPTH {
                return Err(schema_issue("input schema depth"));
            }
            for (idx, item) in items.iter().enumerate() {
                check_literal_value(item, depth + 1, charge_tree, walk)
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
    if charge_tree {
        walk.charge_node()?;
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

    let ptr = value as *const Value;
    if schema {
        if !walk.checked_schemas.insert(ptr) {
            return Ok(());
        }
    } else if walk.checked_schemas.contains(&ptr) || !walk.checked_non_schemas.insert(ptr) {
        return Ok(());
    }

    if schema {
        walk.schema_nodes.push(value);
        if node.get("pattern").and_then(Value::as_str).is_some() {
            walk.pattern_count = walk.pattern_count.saturating_add(1);
            if walk.pattern_count > MAX_INPUT_SCHEMA_PATTERNS {
                return Err(schema_issue("input schema pattern count").under("pattern"));
            }
        }
    }

    for (key, child) in node {
        let key_path = path_bytes.saturating_add(pointer_segment_bytes(key));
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
            "$schema" if child.as_str() != Some(DRAFT_2020_12_SCHEMA_URI) => {
                Err(schema_issue("input schema draft"))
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
            // `jsonschema` runs `UniqueItemsValidator` (priority 35) before
            // `ItemsValidator` (44) and uses an order/nesting-colliding hash for
            // arrays, so `uniqueItems: true` always requires `maxItems <= 64`
            // directly on the same node (and is also disallowed under
            // `anyOf`/`oneOf` in `check_schema_complexity`).
            "uniqueItems" if schema => {
                if child.as_bool() == Some(true) {
                    if !has_bounded_max_items(node) {
                        Err(schema_issue("input schema uniqueItems"))
                    } else {
                        let path_node = override_path.or_else(|| walk.arena.intern_stack());
                        walk.unique_items_paths
                            .entry(value as *const Value)
                            .or_insert(path_node);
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
                    if charge_tree {
                        walk.charge_node()?;
                    }
                    if depth + 1 >= crate::MAX_JSON_DEPTH {
                        Err(schema_issue("input schema depth"))
                    } else {
                        let mut total_pairs = 0usize;
                        entries.iter().try_for_each(|(name, entry)| {
                            let entry_path = key_path.saturating_add(pointer_segment_bytes(name));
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
                    check_literal_value(child, depth + 1, charge_tree, walk)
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
                    check_literal_value(child, depth + 1, charge_tree, walk)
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
    if charge_tree {
        walk.charge_node()?;
    }
    if depth + 1 >= crate::MAX_JSON_DEPTH {
        return Err(schema_issue("input schema depth"));
    }
    if is_pattern_props && entries.len() > MAX_INPUT_SCHEMA_PATTERN_PROPERTIES {
        return Err(schema_issue("input schema patternProperties count"));
    }
    entries.iter().try_for_each(|(name, entry)| {
        let entry_path = key_path.saturating_add(pointer_segment_bytes(name));
        if charge_tree {
            walk.charge_location_bytes(entry_path)
                .map_err(|issue| issue.under(name))?;
            walk.string_bytes = walk.string_bytes.saturating_add(name.len());
        }
        if is_pattern_props {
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

// Bound Draft 2020-12 evaluation complexity, negation depth, and per-value/key
// costly evaluations across both same-instance edges and container-stepping
// edges (`properties`, `patternProperties`, `additionalProperties`,
// `unevaluatedProperties`, `propertyNames`, `prefixItems`, `items`, `contains`,
// `unevaluatedItems`) up to `MAX_JSON_DEPTH`, modeling `jsonschema`'s normal
// validation (`V`), annotation-marking (`M`), and `anyOf`/`oneOf`
// error-collection (`E`) passes explicitly so legitimate recursive JSON/tree
// schemas remain linear while exponential branching, cascading `unevaluated*`
// re-walks, `collect_errors` amplification, negation cloning, and costly
// evaluation amplification fail upfront.
fn check_schema_complexity(
    root: &Value,
    walk: &SchemaWalk<'_>,
) -> Result<usize, ToolValidationError> {
    #[derive(Default)]
    struct NodeEdges {
        // Same-instance `allOf` / `if` combinators: `mark_evaluated_*` invokes
        // both `is_valid` and `mark_evaluated_*`, while `collect_errors` does
        // not re-run `is_valid` before collecting child errors.
        all_of_and_if: Vec<Option<usize>>,
        // Same-instance `anyOf` / `oneOf` combinators: `mark_evaluated_*`
        // invokes `is_valid` + `mark_evaluated_*`, AND failed `validate` /
        // `collect_errors` runs `is_valid` + `collect_errors` on every branch.
        any_or_one_of: Vec<Option<usize>>,
        // Same-instance applicators where `mark_evaluated_*` invokes ONLY
        // `child.mark_evaluated_*` (`then`, `else`, `$ref`, `$dynamicRef`).
        mark_only_any: Vec<Option<usize>>,
        // Local `$ref` / `$dynamicRef` targets (subset of `mark_only_any`,
        // kept for `PropertyValidators::collect_static` detection).
        ref_same_any: Vec<Option<usize>>,
        // Direct `not` child (same-instance; ignored by `mark_evaluated_*`,
        // runs only `is_valid` on `collect_errors`).
        not_child: Option<Option<usize>>,
        // `dependentSchemas` entries (same-instance, Object only, `mark_only`).
        same_obj: Vec<Option<usize>>,
        // Object child edges (evaluated at depth - 1 on Object instances).
        properties: Vec<Option<usize>>,
        pattern_properties: Vec<Option<usize>>,
        additional_properties: Option<Option<usize>>,
        unevaluated_properties: Option<Option<usize>>,
        property_names: Option<Option<usize>>,
        // Array child edges (evaluated at depth - 1 on Array instances).
        prefix_items: Vec<Option<usize>>,
        items: Option<Option<usize>>,
        unevaluated_items: Option<Option<usize>>,
        contains: Option<Option<usize>>,
        has_dynamic_ref: bool,
        costly_val: usize,
        has_unique_items: bool,
    }

    impl NodeEdges {
        fn eval_and_mark(&self) -> impl Iterator<Item = Option<usize>> + '_ {
            self.all_of_and_if
                .iter()
                .copied()
                .chain(self.any_or_one_of.iter().copied())
        }

        fn all_same_any(&self) -> impl Iterator<Item = Option<usize>> + '_ {
            self.eval_and_mark()
                .chain(self.mark_only_any.iter().copied())
                .chain(self.not_child)
        }

        fn all_children(&self) -> impl Iterator<Item = Option<usize>> + '_ {
            self.all_same_any()
                .chain(self.same_obj.iter().copied())
                .chain(self.properties.iter().copied())
                .chain(self.pattern_properties.iter().copied())
                .chain(self.additional_properties)
                .chain(self.unevaluated_properties)
                .chain(self.property_names)
                .chain(self.prefix_items.iter().copied())
                .chain(self.items)
                .chain(self.unevaluated_items)
                .chain(self.contains)
        }
    }

    let node_count = walk.schema_nodes.len();
    let mut node_index: HashMap<*const Value, usize> = HashMap::with_capacity(node_count);
    for (idx, &node) in walk.schema_nodes.iter().enumerate() {
        node_index.insert(node as *const Value, idx);
    }
    let idx_of = |v: &Value| node_index.get(&(v as *const Value)).copied();

    let mut edges: Vec<NodeEdges> = Vec::with_capacity(node_count);
    for &node in &walk.schema_nodes {
        let mut e = NodeEdges::default();
        if let Some(map) = node.as_object() {
            if map.get("pattern").and_then(Value::as_str).is_some() {
                e.costly_val = e.costly_val.saturating_add(3);
            }
            if let Some(number) = map.get("multipleOf").and_then(Value::as_number) {
                let weight = if number.as_f64().is_some_and(|value| value.fract() == 0.0) {
                    4
                } else {
                    5
                };
                e.costly_val = e.costly_val.saturating_add(weight);
            }
            if let Some(entries) = map.get("dependentRequired").and_then(Value::as_object) {
                let pairs: usize = entries
                    .values()
                    .filter_map(Value::as_array)
                    .map(|items| items.len().max(1))
                    .sum();
                if pairs > 16 {
                    e.costly_val = e.costly_val.saturating_add(4);
                } else if pairs > 0 {
                    e.costly_val = e.costly_val.saturating_add(1);
                }
            }
            if map
                .get("required")
                .and_then(Value::as_array)
                .is_some_and(|items| items.len() > 32)
            {
                e.costly_val = e.costly_val.saturating_add(1);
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
                e.costly_val = e.costly_val.saturating_add(weight);
            }
            e.has_unique_items = map.get("uniqueItems").and_then(Value::as_bool) == Some(true);
            e.has_dynamic_ref = map.get("$dynamicRef").and_then(Value::as_str).is_some();
            for key in ["$ref", "$dynamicRef"] {
                if let Some(reference) = map.get(key).and_then(Value::as_str)
                    && let Some(fragment) = reference.strip_prefix('#')
                {
                    let resolved = if fragment.is_empty() || fragment.starts_with('/') {
                        resolve_pointer_target(root, reference)
                            .ok()
                            .map(|(target, _)| idx_of(target))
                    } else {
                        walk.anchors.get(fragment).map(|&target| idx_of(target))
                    };
                    if let Some(target_idx) = resolved {
                        e.ref_same_any.push(target_idx);
                        e.mark_only_any.push(target_idx);
                    }
                }
            }
            if let Some(items) = map.get("allOf").and_then(Value::as_array) {
                for item in items {
                    e.all_of_and_if.push(idx_of(item));
                }
            }
            for key in ["anyOf", "oneOf"] {
                if let Some(items) = map.get(key).and_then(Value::as_array) {
                    for item in items {
                        e.any_or_one_of.push(idx_of(item));
                    }
                }
            }
            if let Some(child) = map.get("if") {
                e.all_of_and_if.push(idx_of(child));
            }
            for key in ["then", "else"] {
                if let Some(child) = map.get(key) {
                    e.mark_only_any.push(idx_of(child));
                }
            }
            if let Some(child) = map.get("not") {
                e.not_child = Some(idx_of(child));
            }
            if let Some(entries) = map.get("dependentSchemas").and_then(Value::as_object) {
                for entry in entries.values() {
                    e.same_obj.push(idx_of(entry));
                }
            }
            if let Some(entries) = map.get("properties").and_then(Value::as_object) {
                for entry in entries.values() {
                    e.properties.push(idx_of(entry));
                }
            }
            if let Some(entries) = map.get("patternProperties").and_then(Value::as_object) {
                for entry in entries.values() {
                    e.pattern_properties.push(idx_of(entry));
                }
            }
            if let Some(child) = map.get("additionalProperties") {
                e.additional_properties = Some(idx_of(child));
            }
            if let Some(child) = map.get("unevaluatedProperties") {
                e.unevaluated_properties = Some(idx_of(child));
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
            if let Some(child) = map.get("unevaluatedItems") {
                e.unevaluated_items = Some(idx_of(child));
            }
            if let Some(child) = map.get("contains") {
                e.contains = Some(idx_of(child));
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
            .eval_and_mark()
            .chain(e.mark_only_any.iter().copied())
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

    // Check AST negation nesting across the entire JSON document (including
    // `$defs`, `definitions`, arrays, and Pass-2 `x-*` subschemas, even when a
    // second `$ref` enters a literal keyword under a referenced `x-*` parent)
    // so `NotValidator::original` subschema cloning in `jsonschema::build`
    // cannot bypass `MAX_INPUT_SCHEMA_NOT_DEPTH`. Unreferenced literals are not
    // in `walk.checked_schemas` (`is_schema == false`), so they never increment
    // `anc_nots`.
    let mut ast_stack: Vec<(&Value, usize)> = vec![(root, 0)];
    while let Some((value, anc_nots)) = ast_stack.pop() {
        match value {
            Value::Object(map) => {
                let is_schema = walk.checked_schemas.contains(&(value as *const Value));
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
                    ast_stack.push((child, next_nots));
                }
            }
            Value::Array(items) => {
                for item in items {
                    ast_stack.push((item, anc_nots));
                }
            }
            _ => {}
        }
    }

    // Disallow `uniqueItems: true` anywhere reachable under `anyOf` or `oneOf`:
    // on branch failure `jsonschema` calls `SchemaNode::collect_errors`, which
    // continues past `MaxItemsValidator` (priority 23) and executes
    // `UniqueItemsValidator` (priority 35) on unbounded arrays.
    let mut reach_union = vec![false; node_count];
    let mut union_queue = Vec::new();
    for e in &edges {
        for v in e.any_or_one_of.iter().copied().flatten() {
            if !reach_union[v] {
                reach_union[v] = true;
                union_queue.push(v);
            }
        }
    }
    while let Some(u) = union_queue.pop() {
        if edges[u].has_unique_items {
            let path = walk
                .unique_items_paths
                .get(&(walk.schema_nodes[u] as *const Value))
                .and_then(|&node| node)
                .map(|node| walk.arena.format(Some(node)))
                .unwrap_or_default();
            return Err(ToolValidationError::new(
                path,
                ValidationError::InvalidField("input schema uniqueItems"),
            ));
        }
        for v in edges[u].all_children().flatten() {
            if !reach_union[v] {
                reach_union[v] = true;
                union_queue.push(v);
            }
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
        let own_nonstatic_props = !e.all_of_and_if.is_empty()
            || !e.any_or_one_of.is_empty()
            || !e.same_obj.is_empty()
            || e.has_dynamic_ref;
        descendant_nonstatic_props[u] = own_nonstatic_props
            || e.unevaluated_properties.is_some()
            || e.eval_and_mark()
                .chain(e.mark_only_any.iter().copied())
                .chain(e.same_obj.iter().copied())
                .flatten()
                .any(|v| descendant_nonstatic_props[v]);
        reval_props[u] = e.unevaluated_properties.is_some()
            && (own_nonstatic_props
                || e.ref_same_any
                    .iter()
                    .copied()
                    .flatten()
                    .any(|v| descendant_nonstatic_props[v]));
    }

    // Step 3: Exact-depth three-component `(V, M, E)` DP over
    // `0..=MAX_JSON_DEPTH` tracking:
    // - leaf-visit fan-out (`<= 32` normal, `<= 64` on `anyOf`/`oneOf` error
    //   collection, at every depth so linear recursive trees stay O(1)),
    // - `unevaluatedProperties`/`unevaluatedItems` evaluations across container
    //   steps (`<= 4`, including `M` re-walk passes),
    // - per-key/per-value costly evaluations (`<= 8` normal, `<= 16` on
    //   `anyOf`/`oneOf` error collection, across `pattern`, `patternProperties`,
    //   `multipleOf`, `dependentRequired`, large `required`, non-string `enum`,
    //   `uniqueItems`, `contains`).
    let mut r_val_scalar = vec![0usize; node_count];
    let mut e_r_val_scalar = vec![0usize; node_count];
    let mut r_val_obj = vec![0usize; node_count];
    let mut m_r_val_obj = vec![0usize; node_count];
    let mut e_r_val_obj = vec![0usize; node_count];
    let mut r_val_arr = vec![0usize; node_count];
    let mut m_r_val_arr = vec![0usize; node_count];
    let mut e_r_val_arr = vec![0usize; node_count];
    let mut r_obj_key = vec![0usize; node_count];
    let mut m_r_obj_key = vec![0usize; node_count];
    let mut e_r_obj_key = vec![0usize; node_count];
    let mut base_scalar = vec![1usize; node_count];
    let mut e_base_scalar = vec![1usize; node_count];

    for &u in &topo {
        let e = &edges[u];

        let mut scalar_r = e.costly_val;
        let mut e_scalar_r = e.costly_val;
        for v in e.all_of_and_if.iter().copied().flatten() {
            scalar_r = scalar_r.saturating_add(r_val_scalar[v]);
            e_scalar_r = e_scalar_r.saturating_add(e_r_val_scalar[v]);
        }
        for v in e.any_or_one_of.iter().copied().flatten() {
            scalar_r = scalar_r.saturating_add(r_val_scalar[v]);
            e_scalar_r = e_scalar_r
                .saturating_add(r_val_scalar[v])
                .saturating_add(e_r_val_scalar[v]);
        }
        for v in e.mark_only_any.iter().copied().flatten() {
            scalar_r = scalar_r.saturating_add(r_val_scalar[v]);
            e_scalar_r = e_scalar_r.saturating_add(e_r_val_scalar[v]);
        }
        if let Some(Some(v)) = e.not_child {
            scalar_r = scalar_r.saturating_add(r_val_scalar[v]);
            e_scalar_r = e_scalar_r.saturating_add(r_val_scalar[v]);
        }
        r_val_scalar[u] = scalar_r;
        e_r_val_scalar[u] = e_scalar_r;

        let own_unique: usize = if e.has_unique_items { 5 } else { 0 };
        let own_contains = usize::from(e.contains.is_some());
        let own_arr = own_unique.saturating_add(own_contains);

        let mut mo_r = 0usize;
        let mut vo_r = e.costly_val;
        let mut evo_r = e.costly_val;
        let mut ma_r = if e.items.is_none() { own_contains } else { 0 };
        let mut va_r = e.costly_val.saturating_add(own_arr);
        let mut eva_r = e.costly_val.saturating_add(own_arr);

        for v in e.all_of_and_if.iter().copied().flatten() {
            vo_r = vo_r.saturating_add(r_val_obj[v]);
            mo_r = mo_r
                .saturating_add(r_val_obj[v])
                .saturating_add(m_r_val_obj[v]);
            evo_r = evo_r.saturating_add(e_r_val_obj[v]);
            va_r = va_r.saturating_add(r_val_arr[v]);
            if e.items.is_none() {
                ma_r = ma_r
                    .saturating_add(r_val_arr[v])
                    .saturating_add(m_r_val_arr[v]);
            }
            eva_r = eva_r.saturating_add(e_r_val_arr[v]);
        }
        for v in e.any_or_one_of.iter().copied().flatten() {
            vo_r = vo_r.saturating_add(r_val_obj[v]);
            mo_r = mo_r
                .saturating_add(r_val_obj[v])
                .saturating_add(m_r_val_obj[v]);
            evo_r = evo_r
                .saturating_add(r_val_obj[v])
                .saturating_add(e_r_val_obj[v]);
            va_r = va_r.saturating_add(r_val_arr[v]);
            if e.items.is_none() {
                ma_r = ma_r
                    .saturating_add(r_val_arr[v])
                    .saturating_add(m_r_val_arr[v]);
            }
            eva_r = eva_r
                .saturating_add(r_val_arr[v])
                .saturating_add(e_r_val_arr[v]);
        }
        for v in e.mark_only_any.iter().copied().flatten() {
            vo_r = vo_r.saturating_add(r_val_obj[v]);
            mo_r = mo_r.saturating_add(m_r_val_obj[v]);
            evo_r = evo_r.saturating_add(e_r_val_obj[v]);
            va_r = va_r.saturating_add(r_val_arr[v]);
            if e.items.is_none() {
                ma_r = ma_r.saturating_add(m_r_val_arr[v]);
            }
            eva_r = eva_r.saturating_add(e_r_val_arr[v]);
        }
        for v in e.same_obj.iter().copied().flatten() {
            vo_r = vo_r.saturating_add(r_val_obj[v]);
            mo_r = mo_r.saturating_add(m_r_val_obj[v]);
            evo_r = evo_r.saturating_add(e_r_val_obj[v]);
        }
        if let Some(Some(v)) = e.not_child {
            vo_r = vo_r.saturating_add(r_val_obj[v]);
            evo_r = evo_r.saturating_add(r_val_obj[v]);
            va_r = va_r.saturating_add(r_val_arr[v]);
            eva_r = eva_r.saturating_add(r_val_arr[v]);
        }
        if reval_props[u] {
            vo_r = vo_r.saturating_add(mo_r);
            evo_r = evo_r.saturating_add(mo_r);
        }
        if e.unevaluated_items.is_some() && e.items.is_none() {
            va_r = va_r.saturating_add(ma_r);
            eva_r = eva_r.saturating_add(ma_r);
        }
        if vo_r > MAX_INPUT_SCHEMA_COSTLY_EVALS
            || va_r > MAX_INPUT_SCHEMA_COSTLY_EVALS
            || evo_r > MAX_INPUT_SCHEMA_ERROR_COSTLY_EVALS
            || eva_r > MAX_INPUT_SCHEMA_ERROR_COSTLY_EVALS
        {
            return Err(schema_issue("input schema costly evaluation count"));
        }
        r_val_obj[u] = vo_r;
        m_r_val_obj[u] = mo_r;
        e_r_val_obj[u] = evo_r;
        r_val_arr[u] = va_r;
        m_r_val_arr[u] = ma_r;
        e_r_val_arr[u] = eva_r;

        let mut scalar = 1usize;
        let mut e_scalar = 1usize;
        for &child in &e.all_of_and_if {
            scalar = scalar.saturating_add(child.map_or(1, |v| base_scalar[v]));
            e_scalar = e_scalar.saturating_add(child.map_or(1, |v| e_base_scalar[v]));
        }
        for &child in &e.any_or_one_of {
            scalar = scalar.saturating_add(child.map_or(1, |v| base_scalar[v]));
            e_scalar = e_scalar.saturating_add(
                child.map_or(2, |v| base_scalar[v].saturating_add(e_base_scalar[v])),
            );
        }
        for &child in &e.mark_only_any {
            scalar = scalar.saturating_add(child.map_or(1, |v| base_scalar[v]));
            e_scalar = e_scalar.saturating_add(child.map_or(1, |v| e_base_scalar[v]));
        }
        if let Some(child) = e.not_child {
            let v_cost = child.map_or(1, |v| base_scalar[v]);
            scalar = scalar.saturating_add(v_cost);
            e_scalar = e_scalar.saturating_add(v_cost);
        }
        if scalar > MAX_INPUT_SCHEMA_EVAL_FANOUT || e_scalar > MAX_INPUT_SCHEMA_ERROR_EVAL_FANOUT {
            return Err(schema_issue("input schema complexity"));
        }
        base_scalar[u] = scalar;
        e_base_scalar[u] = e_scalar;
    }

    // Compute per-key costly evaluations (`patternProperties` + `propertyNames`)
    // after `r_val_scalar` is fully populated so container-edge `propertyNames`
    // targets are always initialized regardless of topological order.
    for &u in &topo {
        let e = &edges[u];
        let pat_cost = e.pattern_properties.len().saturating_mul(3);
        let mut mk_r = pat_cost;
        let mut vk_r = pat_cost;
        let mut ek_r = pat_cost;
        if let Some(Some(v)) = e.property_names {
            vk_r = vk_r.saturating_add(r_val_scalar[v]);
            ek_r = ek_r.saturating_add(e_r_val_scalar[v]);
        }
        for v in e.all_of_and_if.iter().copied().flatten() {
            vk_r = vk_r.saturating_add(r_obj_key[v]);
            mk_r = mk_r
                .saturating_add(r_obj_key[v])
                .saturating_add(m_r_obj_key[v]);
            ek_r = ek_r.saturating_add(e_r_obj_key[v]);
        }
        for v in e.any_or_one_of.iter().copied().flatten() {
            vk_r = vk_r.saturating_add(r_obj_key[v]);
            mk_r = mk_r
                .saturating_add(r_obj_key[v])
                .saturating_add(m_r_obj_key[v]);
            ek_r = ek_r
                .saturating_add(r_obj_key[v])
                .saturating_add(e_r_obj_key[v]);
        }
        for v in e
            .mark_only_any
            .iter()
            .copied()
            .chain(e.same_obj.iter().copied())
            .flatten()
        {
            vk_r = vk_r.saturating_add(r_obj_key[v]);
            mk_r = mk_r.saturating_add(m_r_obj_key[v]);
            ek_r = ek_r.saturating_add(e_r_obj_key[v]);
        }
        if let Some(Some(v)) = e.not_child {
            vk_r = vk_r.saturating_add(r_obj_key[v]);
            ek_r = ek_r.saturating_add(r_obj_key[v]);
        }
        // `UnevaluatedPropertiesValidator` re-matches `patternProperties` even
        // on the static fast path (`StaticEvaluated::covers`) unless
        // `additionalProperties` short-circuits it.
        if reval_props[u]
            || (e.unevaluated_properties.is_some() && e.additional_properties.is_none())
        {
            vk_r = vk_r.saturating_add(mk_r);
            ek_r = ek_r.saturating_add(mk_r);
        }
        if vk_r > MAX_INPUT_SCHEMA_COSTLY_EVALS || ek_r > MAX_INPUT_SCHEMA_ERROR_COSTLY_EVALS {
            return Err(schema_issue("input schema costly evaluation count"));
        }
        r_obj_key[u] = vk_r;
        m_r_obj_key[u] = mk_r;
        e_r_obj_key[u] = ek_r;
    }

    let mut prev_any = vec![1usize; node_count];
    let mut e_prev_any = vec![1usize; node_count];
    let mut curr_obj = vec![1usize; node_count];
    let mut m_obj = vec![0usize; node_count];
    let mut e_curr_obj = vec![1usize; node_count];
    let mut curr_arr = vec![1usize; node_count];
    let mut m_arr = vec![0usize; node_count];
    let mut e_curr_arr = vec![1usize; node_count];
    let mut prev_r_any: Vec<usize> = (0..node_count)
        .map(|i| r_val_obj[i].max(r_val_arr[i]).max(r_obj_key[i]))
        .collect();
    let mut e_prev_r_any: Vec<usize> = (0..node_count)
        .map(|i| e_r_val_obj[i].max(e_r_val_arr[i]).max(e_r_obj_key[i]))
        .collect();
    let mut curr_r_obj_val = vec![0usize; node_count];
    let mut m_r_obj_val = vec![0usize; node_count];
    let mut e_curr_r_obj_val = vec![0usize; node_count];
    let mut curr_r_arr = vec![0usize; node_count];
    let mut m_r_arr = vec![0usize; node_count];
    let mut e_curr_r_arr = vec![0usize; node_count];
    let mut prev_u_any = vec![0usize; node_count];
    let mut curr_u_obj = vec![0usize; node_count];
    let mut m_u_obj_arr = vec![0usize; node_count];
    let mut curr_u_arr = vec![0usize; node_count];
    let mut m_u_arr_vec = vec![0usize; node_count];

    for depth in 0..=crate::MAX_JSON_DEPTH {
        let bool_same = usize::from(depth == 0);
        for &u in &topo {
            let e = &edges[u];
            let mut obj = bool_same;
            let mut mo = 0usize;
            let mut e_obj = bool_same;
            let mut arr = bool_same;
            let mut ma = 0usize;
            let mut e_arr = bool_same;
            let mut r_ov = 0usize;
            let mut m_rov = 0usize;
            let mut e_r_ov = 0usize;
            let mut r_ar = 0usize;
            let mut m_rar = 0usize;
            let mut e_r_ar = 0usize;
            let mut u_obj = usize::from(depth == 0 && e.unevaluated_properties.is_some());
            let mut mu_obj = 0usize;
            let mut u_arr = usize::from(depth == 0 && e.unevaluated_items.is_some());
            let mut mu_arr = 0usize;

            for &child in &e.all_of_and_if {
                match child {
                    Some(v) => {
                        obj = obj.saturating_add(curr_obj[v]);
                        mo = mo.saturating_add(curr_obj[v]).saturating_add(m_obj[v]);
                        e_obj = e_obj.saturating_add(e_curr_obj[v]);
                        arr = arr.saturating_add(curr_arr[v]);
                        if e.items.is_none() {
                            ma = ma.saturating_add(curr_arr[v]).saturating_add(m_arr[v]);
                        }
                        e_arr = e_arr.saturating_add(e_curr_arr[v]);
                        r_ov = r_ov.saturating_add(curr_r_obj_val[v]);
                        m_rov = m_rov
                            .saturating_add(curr_r_obj_val[v])
                            .saturating_add(m_r_obj_val[v]);
                        e_r_ov = e_r_ov.saturating_add(e_curr_r_obj_val[v]);
                        r_ar = r_ar.saturating_add(curr_r_arr[v]);
                        if e.items.is_none() {
                            m_rar = m_rar
                                .saturating_add(curr_r_arr[v])
                                .saturating_add(m_r_arr[v]);
                        }
                        e_r_ar = e_r_ar.saturating_add(e_curr_r_arr[v]);
                        u_obj = u_obj.saturating_add(curr_u_obj[v]);
                        mu_obj = mu_obj
                            .saturating_add(curr_u_obj[v])
                            .saturating_add(m_u_obj_arr[v]);
                        u_arr = u_arr.saturating_add(curr_u_arr[v]);
                        if e.items.is_none() {
                            mu_arr = mu_arr
                                .saturating_add(curr_u_arr[v])
                                .saturating_add(m_u_arr_vec[v]);
                        }
                    }
                    None => {
                        obj = obj.saturating_add(bool_same);
                        mo = mo.saturating_add(bool_same);
                        e_obj = e_obj.saturating_add(bool_same);
                        arr = arr.saturating_add(bool_same);
                        if e.items.is_none() {
                            ma = ma.saturating_add(bool_same);
                        }
                        e_arr = e_arr.saturating_add(bool_same);
                    }
                }
            }
            for &child in &e.any_or_one_of {
                match child {
                    Some(v) => {
                        obj = obj.saturating_add(curr_obj[v]);
                        mo = mo.saturating_add(curr_obj[v]).saturating_add(m_obj[v]);
                        e_obj = e_obj
                            .saturating_add(curr_obj[v])
                            .saturating_add(e_curr_obj[v]);
                        arr = arr.saturating_add(curr_arr[v]);
                        if e.items.is_none() {
                            ma = ma.saturating_add(curr_arr[v]).saturating_add(m_arr[v]);
                        }
                        e_arr = e_arr
                            .saturating_add(curr_arr[v])
                            .saturating_add(e_curr_arr[v]);
                        r_ov = r_ov.saturating_add(curr_r_obj_val[v]);
                        m_rov = m_rov
                            .saturating_add(curr_r_obj_val[v])
                            .saturating_add(m_r_obj_val[v]);
                        e_r_ov = e_r_ov
                            .saturating_add(curr_r_obj_val[v])
                            .saturating_add(e_curr_r_obj_val[v]);
                        r_ar = r_ar.saturating_add(curr_r_arr[v]);
                        if e.items.is_none() {
                            m_rar = m_rar
                                .saturating_add(curr_r_arr[v])
                                .saturating_add(m_r_arr[v]);
                        }
                        e_r_ar = e_r_ar
                            .saturating_add(curr_r_arr[v])
                            .saturating_add(e_curr_r_arr[v]);
                        u_obj = u_obj.saturating_add(curr_u_obj[v]);
                        mu_obj = mu_obj
                            .saturating_add(curr_u_obj[v])
                            .saturating_add(m_u_obj_arr[v]);
                        u_arr = u_arr.saturating_add(curr_u_arr[v]);
                        if e.items.is_none() {
                            mu_arr = mu_arr
                                .saturating_add(curr_u_arr[v])
                                .saturating_add(m_u_arr_vec[v]);
                        }
                    }
                    None => {
                        obj = obj.saturating_add(bool_same);
                        mo = mo.saturating_add(bool_same);
                        e_obj = e_obj.saturating_add(bool_same.saturating_mul(2));
                        arr = arr.saturating_add(bool_same);
                        if e.items.is_none() {
                            ma = ma.saturating_add(bool_same);
                        }
                        e_arr = e_arr.saturating_add(bool_same.saturating_mul(2));
                    }
                }
            }
            for &child in &e.mark_only_any {
                match child {
                    Some(v) => {
                        obj = obj.saturating_add(curr_obj[v]);
                        mo = mo.saturating_add(m_obj[v]);
                        e_obj = e_obj.saturating_add(e_curr_obj[v]);
                        arr = arr.saturating_add(curr_arr[v]);
                        if e.items.is_none() {
                            ma = ma.saturating_add(m_arr[v]);
                        }
                        e_arr = e_arr.saturating_add(e_curr_arr[v]);
                        r_ov = r_ov.saturating_add(curr_r_obj_val[v]);
                        m_rov = m_rov.saturating_add(m_r_obj_val[v]);
                        e_r_ov = e_r_ov.saturating_add(e_curr_r_obj_val[v]);
                        r_ar = r_ar.saturating_add(curr_r_arr[v]);
                        if e.items.is_none() {
                            m_rar = m_rar.saturating_add(m_r_arr[v]);
                        }
                        e_r_ar = e_r_ar.saturating_add(e_curr_r_arr[v]);
                        u_obj = u_obj.saturating_add(curr_u_obj[v]);
                        mu_obj = mu_obj.saturating_add(m_u_obj_arr[v]);
                        u_arr = u_arr.saturating_add(curr_u_arr[v]);
                        if e.items.is_none() {
                            mu_arr = mu_arr.saturating_add(m_u_arr_vec[v]);
                        }
                    }
                    None => {
                        obj = obj.saturating_add(bool_same);
                        e_obj = e_obj.saturating_add(bool_same);
                        arr = arr.saturating_add(bool_same);
                        e_arr = e_arr.saturating_add(bool_same);
                    }
                }
            }
            if let Some(child) = e.not_child {
                match child {
                    Some(v) => {
                        obj = obj.saturating_add(curr_obj[v]);
                        e_obj = e_obj.saturating_add(curr_obj[v]);
                        arr = arr.saturating_add(curr_arr[v]);
                        e_arr = e_arr.saturating_add(curr_arr[v]);
                        r_ov = r_ov.saturating_add(curr_r_obj_val[v]);
                        e_r_ov = e_r_ov.saturating_add(curr_r_obj_val[v]);
                        r_ar = r_ar.saturating_add(curr_r_arr[v]);
                        e_r_ar = e_r_ar.saturating_add(curr_r_arr[v]);
                        u_obj = u_obj.saturating_add(curr_u_obj[v]);
                        u_arr = u_arr.saturating_add(curr_u_arr[v]);
                    }
                    None => {
                        obj = obj.saturating_add(bool_same);
                        e_obj = e_obj.saturating_add(bool_same);
                        arr = arr.saturating_add(bool_same);
                        e_arr = e_arr.saturating_add(bool_same);
                    }
                }
            }
            for &child in &e.same_obj {
                match child {
                    Some(v) => {
                        obj = obj.saturating_add(curr_obj[v]);
                        mo = mo.saturating_add(m_obj[v]);
                        e_obj = e_obj.saturating_add(e_curr_obj[v]);
                        r_ov = r_ov.saturating_add(curr_r_obj_val[v]);
                        m_rov = m_rov.saturating_add(m_r_obj_val[v]);
                        e_r_ov = e_r_ov.saturating_add(e_curr_r_obj_val[v]);
                        u_obj = u_obj.saturating_add(curr_u_obj[v]);
                        mu_obj = mu_obj.saturating_add(m_u_obj_arr[v]);
                    }
                    None => {
                        obj = obj.saturating_add(bool_same);
                        e_obj = e_obj.saturating_add(bool_same);
                    }
                }
            }

            if depth > 0 {
                let prev_cost =
                    |child: Option<usize>| child.map_or(usize::from(depth == 1), |v| prev_any[v]);
                let e_prev_cost =
                    |child: Option<usize>| child.map_or(usize::from(depth == 1), |v| e_prev_any[v]);
                let prev_r = |child: Option<usize>| child.map_or(0, |v| prev_r_any[v]);
                let e_prev_r = |child: Option<usize>| child.map_or(0, |v| e_prev_r_any[v]);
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
                obj = obj.saturating_add(obj_child);
                if matches!(e.unevaluated_properties, Some(Some(_))) {
                    mo = mo.saturating_add(uneval_props);
                }

                let e_max_prop = e
                    .properties
                    .iter()
                    .copied()
                    .map(e_prev_cost)
                    .max()
                    .unwrap_or(0);
                let mut e_sum_pat: usize = 0;
                for &child in &e.pattern_properties {
                    e_sum_pat = e_sum_pat.saturating_add(e_prev_cost(child));
                }
                let e_addl_props = e.additional_properties.map_or(0, e_prev_cost);
                let e_uneval_props = e.unevaluated_properties.map_or(0, e_prev_cost);
                let e_prop_names = if depth == 1 {
                    e.property_names
                        .map_or(0, |child| child.map_or(1, |v| e_base_scalar[v]))
                } else {
                    0
                };
                e_obj = e_obj.saturating_add(
                    e_max_prop
                        .saturating_add(e_sum_pat)
                        .max(e_addl_props)
                        .max(e_uneval_props)
                        .saturating_add(e_prop_names),
                );

                let max_r_prop = e.properties.iter().copied().map(prev_r).max().unwrap_or(0);
                let mut sum_r_pat: usize = 0;
                for &child in &e.pattern_properties {
                    sum_r_pat = sum_r_pat.saturating_add(prev_r(child));
                }
                let addl_r = e.additional_properties.map_or(0, prev_r);
                let uneval_r = e.unevaluated_properties.map_or(0, prev_r);
                r_ov = r_ov.saturating_add(
                    max_r_prop
                        .saturating_add(sum_r_pat)
                        .max(addl_r)
                        .max(uneval_r),
                );
                if matches!(e.unevaluated_properties, Some(Some(_))) {
                    m_rov = m_rov.saturating_add(uneval_r);
                }

                let e_max_r_prop = e
                    .properties
                    .iter()
                    .copied()
                    .map(e_prev_r)
                    .max()
                    .unwrap_or(0);
                let mut e_sum_r_pat: usize = 0;
                for &child in &e.pattern_properties {
                    e_sum_r_pat = e_sum_r_pat.saturating_add(e_prev_r(child));
                }
                let e_addl_r = e.additional_properties.map_or(0, e_prev_r);
                let e_uneval_r = e.unevaluated_properties.map_or(0, e_prev_r);
                e_r_ov = e_r_ov.saturating_add(
                    e_max_r_prop
                        .saturating_add(e_sum_r_pat)
                        .max(e_addl_r)
                        .max(e_uneval_r),
                );

                let max_u_prop = e.properties.iter().copied().map(prev_u).max().unwrap_or(0);
                let mut sum_u_pat: usize = 0;
                for &child in &e.pattern_properties {
                    sum_u_pat = sum_u_pat.saturating_add(prev_u(child));
                }
                let addl_u = e.additional_properties.map_or(0, prev_u);
                let uneval_u = e.unevaluated_properties.map_or(0, prev_u);
                u_obj = u_obj.saturating_add(
                    max_u_prop
                        .saturating_add(sum_u_pat)
                        .max(addl_u)
                        .max(uneval_u),
                );
                if matches!(e.unevaluated_properties, Some(Some(_))) {
                    mu_obj = mu_obj.saturating_add(uneval_u);
                }

                let max_prefix = e
                    .prefix_items
                    .iter()
                    .copied()
                    .map(prev_cost)
                    .max()
                    .unwrap_or(0);
                let items = e.items.map_or(0, prev_cost);
                let uneval_items = e.unevaluated_items.map_or(0, prev_cost);
                let contains = e.contains.map_or(0, prev_cost);
                let arr_child = max_prefix
                    .max(items)
                    .max(uneval_items)
                    .saturating_add(contains);
                arr = arr.saturating_add(arr_child);
                if e.items.is_none() {
                    if matches!(e.unevaluated_items, Some(Some(_))) {
                        ma = ma.saturating_add(uneval_items);
                    }
                    ma = ma.saturating_add(contains);
                }

                let e_max_prefix = e
                    .prefix_items
                    .iter()
                    .copied()
                    .map(e_prev_cost)
                    .max()
                    .unwrap_or(0);
                let e_items = e.items.map_or(0, e_prev_cost);
                let e_uneval_items = e.unevaluated_items.map_or(0, e_prev_cost);
                let e_contains = e.contains.map_or(0, e_prev_cost);
                e_arr = e_arr.saturating_add(
                    e_max_prefix
                        .max(e_items)
                        .max(e_uneval_items)
                        .saturating_add(e_contains),
                );

                let max_r_prefix = e
                    .prefix_items
                    .iter()
                    .copied()
                    .map(prev_r)
                    .max()
                    .unwrap_or(0);
                let items_r = e.items.map_or(0, prev_r);
                let uneval_items_r = e.unevaluated_items.map_or(0, prev_r);
                let contains_r = e.contains.map_or(0, prev_r);
                let arr_child_r = max_r_prefix
                    .max(items_r)
                    .max(uneval_items_r)
                    .saturating_add(contains_r);
                r_ar = r_ar.saturating_add(arr_child_r);
                if e.items.is_none() {
                    if matches!(e.unevaluated_items, Some(Some(_))) {
                        m_rar = m_rar.saturating_add(uneval_items_r);
                    }
                    m_rar = m_rar.saturating_add(contains_r);
                }

                let e_max_r_prefix = e
                    .prefix_items
                    .iter()
                    .copied()
                    .map(e_prev_r)
                    .max()
                    .unwrap_or(0);
                let e_items_r = e.items.map_or(0, e_prev_r);
                let e_uneval_items_r = e.unevaluated_items.map_or(0, e_prev_r);
                let e_contains_r = e.contains.map_or(0, e_prev_r);
                e_r_ar = e_r_ar.saturating_add(
                    e_max_r_prefix
                        .max(e_items_r)
                        .max(e_uneval_items_r)
                        .saturating_add(e_contains_r),
                );

                let max_u_prefix = e
                    .prefix_items
                    .iter()
                    .copied()
                    .map(prev_u)
                    .max()
                    .unwrap_or(0);
                let items_u = e.items.map_or(0, prev_u);
                let uneval_items_u = e.unevaluated_items.map_or(0, prev_u);
                let contains_u = e.contains.map_or(0, prev_u);
                u_arr = u_arr.saturating_add(
                    max_u_prefix
                        .max(items_u)
                        .max(uneval_items_u)
                        .saturating_add(contains_u),
                );
                if e.items.is_none() {
                    if matches!(e.unevaluated_items, Some(Some(_))) {
                        mu_arr = mu_arr.saturating_add(uneval_items_u);
                    }
                    mu_arr = mu_arr.saturating_add(contains_u);
                }
            }

            if reval_props[u] {
                obj = obj.saturating_add(mo);
                e_obj = e_obj.saturating_add(mo);
                r_ov = r_ov.saturating_add(m_rov);
                e_r_ov = e_r_ov.saturating_add(m_rov);
                u_obj = u_obj.saturating_add(mu_obj);
            }
            if e.unevaluated_items.is_some() && e.items.is_none() {
                arr = arr.saturating_add(ma);
                e_arr = e_arr.saturating_add(ma);
                r_ar = r_ar.saturating_add(m_rar);
                e_r_ar = e_r_ar.saturating_add(m_rar);
                u_arr = u_arr.saturating_add(mu_arr);
            }

            // Recursive JSON schemas using `oneOf`/`anyOf` across container
            // steps accumulate linear error-path visits (`O(depth)`), whereas
            // same-instance nesting or exponential branching exceeds this
            // linear envelope and costly evaluations stay capped at 16.
            let max_e_fanout =
                MAX_INPUT_SCHEMA_ERROR_EVAL_FANOUT.saturating_add(depth.saturating_mul(8));
            if obj > MAX_INPUT_SCHEMA_EVAL_FANOUT
                || arr > MAX_INPUT_SCHEMA_EVAL_FANOUT
                || e_obj > max_e_fanout
                || e_arr > max_e_fanout
            {
                return Err(schema_issue("input schema complexity"));
            }
            if u_obj > MAX_INPUT_SCHEMA_UNEVALUATED_EVALS
                || u_arr > MAX_INPUT_SCHEMA_UNEVALUATED_EVALS
            {
                return Err(schema_issue("input schema unevaluated complexity"));
            }
            if r_ov > MAX_INPUT_SCHEMA_COSTLY_EVALS
                || r_ar > MAX_INPUT_SCHEMA_COSTLY_EVALS
                || e_r_ov > MAX_INPUT_SCHEMA_ERROR_COSTLY_EVALS
                || e_r_ar > MAX_INPUT_SCHEMA_ERROR_COSTLY_EVALS
            {
                return Err(schema_issue("input schema costly evaluation count"));
            }
            curr_obj[u] = obj;
            m_obj[u] = mo;
            e_curr_obj[u] = e_obj;
            curr_arr[u] = arr;
            m_arr[u] = ma;
            e_curr_arr[u] = e_arr;
            curr_r_obj_val[u] = r_ov;
            m_r_obj_val[u] = m_rov;
            e_curr_r_obj_val[u] = e_r_ov;
            curr_r_arr[u] = r_ar;
            m_r_arr[u] = m_rar;
            e_curr_r_arr[u] = e_r_ar;
            curr_u_obj[u] = u_obj;
            m_u_obj_arr[u] = mu_obj;
            curr_u_arr[u] = u_arr;
            m_u_arr_vec[u] = mu_arr;
        }
        for i in 0..node_count {
            prev_any[i] = curr_obj[i].max(curr_arr[i]);
            e_prev_any[i] = e_curr_obj[i].max(e_curr_arr[i]);
            prev_r_any[i] = r_val_obj[i]
                .max(r_val_arr[i])
                .max(r_obj_key[i])
                .max(curr_r_obj_val[i])
                .max(curr_r_arr[i]);
            e_prev_r_any[i] = e_r_val_obj[i]
                .max(e_r_val_arr[i])
                .max(e_r_obj_key[i])
                .max(e_curr_r_obj_val[i])
                .max(e_curr_r_arr[i]);
            prev_u_any[i] = curr_u_obj[i].max(curr_u_arr[i]);
        }
    }
    Ok(max_not_depth)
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
