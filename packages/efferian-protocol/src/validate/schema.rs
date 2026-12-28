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
const MAX_SCHEMA_EXPANSIONS: usize = 1_024;
const MAX_INPUT_SCHEMA_NOT_DEPTH: usize = 4;

pub const MAX_INPUT_SCHEMA_PATTERNS: usize = 32;
pub const MAX_INPUT_SCHEMA_PATTERN_PROPERTIES: usize = 8;
pub const INPUT_SCHEMA_PATTERN_SIZE_LIMIT_BYTES: usize = 16 * 1024;
pub const INPUT_SCHEMA_PATTERN_DFA_SIZE_LIMIT_BYTES: usize = 32 * 1024;
pub const MAX_INPUT_SCHEMA_LOCATION_BYTES: usize = 1024 * 1024;
pub const MAX_INPUT_SCHEMA_NODES: usize = 4_096;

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
/// schema, used by the Hub schema LRU to bound retained memory.
pub fn estimate_input_schema_cache_bytes(schema: &Value) -> usize {
    match analyze_input_schema(schema) {
        Ok(walk) => walk
            .node_count
            .saturating_mul(1_024)
            .saturating_add(walk.location_bytes.saturating_mul(2))
            .saturating_add(walk.patterns.len().saturating_mul(32 * 1024))
            .max(4 * 1024),
        Err(_) => MAX_INPUT_SCHEMA_LOCATION_BYTES,
    }
}

/// Iteratively inspect Draft 2020-12 subschemas that `jsonschema::build` may
/// skip or defer:
/// - invokes `on_nonstandard_subschema` top-down (outermost ancestor first) for
///   `$ref`/`$dynamicRef` targets living outside standard Draft 2020-12
///   subschema positions (e.g. `definitions`, `x-*`),
/// - invokes `on_pattern` at most once per unique deferred regex string in
///   `pattern` and `patternProperties` (unused `$defs`, standalone `if`,
///   standalone `then`/`else`, `contentSchema`, and `$ref`/`$dynamicRef`
///   targets) while skipping patterns already eagerly compiled by
///   `jsonschema::build`.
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
        anchors: &mut HashMap<&'a str, &'a Value>,
    ) {
        let mut collect_stack = vec![root];
        while let Some(value) = collect_stack.pop() {
            let ptr = value as *const Value;
            if !standard_schemas.insert(ptr) {
                continue;
            }
            let Some(node) = value.as_object() else {
                continue;
            };
            for anchor_key in ["$anchor", "$dynamicAnchor"] {
                if let Some(anchor) = node.get(anchor_key).and_then(Value::as_str) {
                    anchors.insert(anchor, value);
                }
            }
            for (key, child) in node {
                match classify_keyword(key) {
                    SchemaKeyword::SchemaMap => {
                        if let Some(entries) = child.as_object() {
                            for entry in entries.values() {
                                collect_stack.push(entry);
                            }
                        }
                    }
                    SchemaKeyword::SchemaArray => {
                        if let Some(items) = child.as_array() {
                            for item in items {
                                collect_stack.push(item);
                            }
                        }
                    }
                    SchemaKeyword::Subschema => {
                        collect_stack.push(child);
                    }
                    SchemaKeyword::Literal | SchemaKeyword::Other => {}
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
    let mut anchors: HashMap<&str, &Value> = HashMap::new();
    collect_subschemas(schema, &mut standard_schemas, &mut anchors);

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
    let mut pending_anchor_refs: Vec<(&str, Option<usize>)> = Vec::new();

    loop {
        let item = if let Some(item) = eager_worklist.pop() {
            item
        } else if let Some(item) = deferred_worklist.pop() {
            item
        } else if !pending_anchor_refs.is_empty() {
            for (fragment, ref_node) in std::mem::take(&mut pending_anchor_refs) {
                if let Some(&target) = anchors.get(fragment) {
                    deferred_worklist.push(Item {
                        value: target,
                        path_node: ref_node,
                        from_ref: true,
                        pinned_path: true,
                        eager: false,
                        ref_depth: usize::MAX,
                    });
                }
            }
            continue;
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
        if item.from_ref {
            for anchor_key in ["$anchor", "$dynamicAnchor"] {
                if let Some(anchor) = node.get(anchor_key).and_then(Value::as_str) {
                    anchors.insert(anchor, item.value);
                }
            }
        }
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
                    } else if let Some(&target) = anchors.get(fragment) {
                        deferred_worklist.push(Item {
                            value: target,
                            path_node: ref_node,
                            from_ref: true,
                            pinned_path: true,
                            eager: false,
                            ref_depth: usize::MAX,
                        });
                    } else {
                        pending_anchor_refs.push((fragment, ref_node));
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
    for (_, target, path_node) in nonstandard_targets {
        let ptr = target as *const Value;
        if standard_schemas.contains(&ptr) {
            continue;
        }
        if on_nonstandard_subschema(target).is_err() {
            return Err(map_error(arena.format(path_node)));
        }
        collect_subschemas(target, &mut standard_schemas, &mut anchors);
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
    check_schema_node(schema, true, 0, 0, 0, true, None, &mut walk)?;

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
            // Pass 1 already charged `node_count` and `location_bytes` once for
            // every JSON node at its exact root document path.
            check_schema_node(target, true, 0, 0, 0, false, entry.path_node, &mut walk).map_err(
                |issue| ToolValidationError::new(walk.arena.format(entry.path_node), issue.error),
            )?;
        }
    }

    check_schema_complexity(schema, &walk)?;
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
    patterns: HashSet<&'a str>,
    location_bytes: usize,
    node_count: usize,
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
        _ => Ok(()),
    }
}

// Unknown keywords may be reached by local pointers. Also check them for
// non-local references and embedded `$id` without assigning schema semantics
// to their contents. Literal data and property names are not schema keywords.
#[allow(clippy::too_many_arguments)]
fn check_schema_node<'a>(
    value: &'a Value,
    schema: bool,
    depth: usize,
    not_depth: usize,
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
                not_depth,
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
        if let Some(pattern) = node.get("pattern").and_then(Value::as_str) {
            walk.patterns.insert(pattern);
            if walk.patterns.len() > MAX_INPUT_SCHEMA_PATTERNS {
                return Err(schema_issue("input schema pattern count").under("pattern"));
            }
        }
    }

    for (key, child) in node {
        let key_path = path_bytes.saturating_add(pointer_segment_bytes(key));
        if charge_tree {
            walk.charge_location_bytes(key_path)?;
        }
        if override_path.is_none() {
            walk.arena.push(PathSeg::Key(key));
        }
        let result = match key.as_str() {
            "$id" => {
                if charge_tree {
                    walk.charge_node()?;
                }
                if depth == 0 && schema {
                    match child.as_str() {
                        Some(id) if !id.is_empty() && !id.contains('#') => Ok(()),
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
                if let Some(anchor) = child.as_str()
                    && walk.anchors.insert(anchor, value).is_some()
                {
                    return Err(schema_issue("duplicate input schema anchor").under(key));
                }
                Ok(())
            }
            "dependentRequired" if schema => match child.as_object() {
                Some(entries) => {
                    if charge_tree {
                        walk.charge_node()?;
                    }
                    if depth + 1 >= crate::MAX_JSON_DEPTH {
                        Err(schema_issue("input schema depth"))
                    } else {
                        entries.iter().try_for_each(|(name, entry)| {
                            if charge_tree {
                                let entry_path =
                                    key_path.saturating_add(pointer_segment_bytes(name));
                                walk.charge_location_bytes(entry_path)
                                    .map_err(|issue| issue.under(name))?;
                            }
                            check_literal_value(entry, depth + 2, charge_tree, walk)
                                .map_err(|issue| issue.under(name))
                        })
                    }
                }
                None => Err(schema_issue("input subschema map")),
            },
            // Treat legacy `definitions` structurally like `$defs` so property
            // names (`properties.$ref`) and literals (`const`) work identically
            // while patterns, nested `$id`, and refs stay checked.
            "definitions" if schema => check_schema_map(
                child,
                false,
                depth,
                not_depth,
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
                    not_depth,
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
                                not_depth,
                                key_path,
                                charge_tree,
                                override_path,
                                walk,
                            )
                        }
                    }
                    None => Err(schema_issue("input subschema array")),
                },
                SchemaKeyword::Subschema if schema => {
                    let next_not_depth = if key == "not" {
                        let next = not_depth.saturating_add(1);
                        if next > MAX_INPUT_SCHEMA_NOT_DEPTH {
                            return Err(schema_issue("input schema negation depth").under(key));
                        }
                        next
                    } else {
                        not_depth
                    };
                    check_schema_node(
                        child,
                        true,
                        depth + 1,
                        next_not_depth,
                        key_path,
                        charge_tree,
                        override_path,
                        walk,
                    )
                }
                _ => check_schema_node(
                    child,
                    false,
                    depth + 1,
                    not_depth,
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

#[allow(clippy::too_many_arguments)]
fn check_schema_map<'a>(
    child: &'a Value,
    is_pattern_props: bool,
    depth: usize,
    not_depth: usize,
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
        }
        if is_pattern_props {
            walk.patterns.insert(name.as_str());
            if walk.patterns.len() > MAX_INPUT_SCHEMA_PATTERNS {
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
            not_depth,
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

#[allow(clippy::too_many_arguments)]
fn check_schema_array<'a>(
    items: &'a [Value],
    schema: bool,
    depth: usize,
    not_depth: usize,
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
            not_depth,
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

// Bound Draft 2020-12 evaluation complexity across both same-instance edges and
// container-stepping edges (`properties`, `patternProperties`, `additionalProperties`,
// `unevaluatedProperties`, `propertyNames`, `prefixItems`, `items`, `contains`,
// `unevaluatedItems`) up to `MAX_JSON_DEPTH`, tracking Object vs Array runtime
// shapes separately so legitimate recursive JSON/tree schemas remain linear while
// exponential branching fails upfront.
fn check_schema_complexity(root: &Value, walk: &SchemaWalk<'_>) -> Result<(), ToolValidationError> {
    #[derive(Default)]
    struct NodeEdges {
        // Same-instance combinators and local `$ref`/`$dynamicRef` edges.
        // `None` represents a boolean subschema (cost 1).
        same_any: Vec<Option<usize>>,
        // `dependentSchemas` entries (same-instance, Object only).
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
            for key in ["$ref", "$dynamicRef"] {
                if let Some(reference) = map.get(key).and_then(Value::as_str)
                    && let Some(fragment) = reference.strip_prefix('#')
                {
                    if fragment.is_empty() || fragment.starts_with('/') {
                        if let Ok((target, _)) = resolve_pointer_target(root, reference) {
                            e.same_any.push(idx_of(target));
                        }
                    } else if let Some(&target) = walk.anchors.get(fragment) {
                        e.same_any.push(idx_of(target));
                    }
                }
            }
            for key in ["allOf", "anyOf", "oneOf"] {
                if let Some(items) = map.get(key).and_then(Value::as_array) {
                    for item in items {
                        e.same_any.push(idx_of(item));
                    }
                }
            }
            for key in ["not", "if", "then", "else"] {
                if let Some(child) = map.get(key) {
                    e.same_any.push(idx_of(child));
                }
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
            for &child in e.same_any.iter().chain(e.same_obj.iter()) {
                if let Some(v) = child {
                    match state[v] {
                        1 => return Err(schema_issue("input schema complexity")),
                        0 => stack.push((v, false)),
                        _ => {}
                    }
                }
            }
        }
    }

    // Step 2: Depth-bounded DP over `0..=MAX_JSON_DEPTH`.
    let mut prev_any = vec![1usize; node_count];
    let mut base_scalar = vec![1usize; node_count];
    let mut curr_obj = vec![1usize; node_count];
    let mut curr_arr = vec![1usize; node_count];

    for depth in 0..=crate::MAX_JSON_DEPTH {
        for &u in &topo {
            let e = &edges[u];
            let mut obj: usize = 1;
            let mut arr: usize = 1;

            for &child in &e.same_any {
                let (co, ca) = match child {
                    Some(v) => (curr_obj[v], curr_arr[v]),
                    None => (1, 1),
                };
                obj = obj.saturating_add(co);
                arr = arr.saturating_add(ca);
            }
            for &child in &e.same_obj {
                let co = child.map_or(1, |v| curr_obj[v]);
                obj = obj.saturating_add(co);
            }

            if depth > 0 {
                let prev_cost = |child: Option<usize>| child.map_or(1, |v| prev_any[v]);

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
                let prop_names = e
                    .property_names
                    .map_or(0, |child| child.map_or(1, |v| base_scalar[v]));
                let obj_child = max_prop
                    .saturating_add(sum_pat)
                    .max(addl_props)
                    .max(uneval_props)
                    .saturating_add(prop_names);
                obj = obj.saturating_add(obj_child);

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
            }

            if obj > MAX_SCHEMA_EXPANSIONS || arr > MAX_SCHEMA_EXPANSIONS {
                return Err(schema_issue("input schema complexity"));
            }
            curr_obj[u] = obj;
            curr_arr[u] = arr;
        }
        if depth == 0 {
            base_scalar.copy_from_slice(&curr_arr);
        }
        for i in 0..node_count {
            prev_any[i] = curr_obj[i].max(curr_arr[i]);
        }
    }
    Ok(())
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
        if pos == Pos::Schema && matches!(classify_keyword(&token), SchemaKeyword::Literal) {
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
