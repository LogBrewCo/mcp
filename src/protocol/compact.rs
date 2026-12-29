//! Compact JSON Schema 2020-12 input and output schemas for `tools/list`.

use alloc::collections::{BTreeMap, BTreeSet};

use rmcp::model::JsonObject;
use serde_json::{Map, Value, json};

const DEFS_PREFIX: &str = "#/$defs/";

/// Build a compact Draft 2020-12 input schema for a listed tool.
///
/// Drops root-only metadata (`$schema`, `title`, `description`), collapses
/// multi-line description whitespace, strips wire-only validation metadata
/// (`additionalProperties: false`, string `pattern`/`format`/`minLength`/`maxLength`)
/// that the server still enforces against the full catalog schema at runtime,
/// converts single-type `const` `oneOf` lists to `enum`, simplifies optional
/// nullable wrappers and `null` defaults, and inlines single-use or enum `$defs`.
pub(super) fn input_schema(schema: &Value) -> JsonObject {
    let Some(mut root) = schema.as_object().cloned() else {
        return JsonObject::new();
    };
    for key in ["$schema", "title", "description"] {
        drop(root.remove(key));
    }
    let mut wrapped = Value::Object(root);
    normalize(&mut wrapped);
    let Value::Object(mut compact) = wrapped else {
        return JsonObject::new();
    };
    inline_defs(&mut compact);
    compact
}

/// Build a compact Draft 2020-12 output schema for a listed operation tool,
/// wrapping the operation's `output_schema` root type in the server's
/// `{data, error, provenance}` result envelope.
pub(super) fn output_schema(schema: &Value) -> JsonObject {
    let data = match schema.get("type").and_then(Value::as_str) {
        Some(kind) => json!({"type": [kind, "null"]}),
        None => json!({}),
    };
    json!({
        "type": "object",
        "properties": {
            "data": data,
            "error": {},
            "provenance": {},
        },
        "required": ["data", "error", "provenance"],
    })
    .as_object()
    .cloned()
    .unwrap_or_default()
}

/// Normalize schema nodes in place before `$defs` inlining.
fn normalize(value: &mut Value) {
    if let Some(object) = value.as_object_mut() {
        normalize_object(object);
        return;
    }
    if let Some(items) = value.as_array_mut() {
        for item in items {
            normalize(item);
        }
    }
}

/// Normalize one JSON Schema object node.
fn normalize_object(object: &mut Map<String, Value>) {
    flatten_const_enum(object);
    strip_wire_constraints(object);
    collapse_description(object);
    drop_null_type(object);
    unwrap_nullable_any_of(object);
    drop_null_default(object);
    for child in object.values_mut() {
        normalize(child);
    }
}

/// Turn `oneOf: [{"const": ..., "type": "string", ...}]` into `enum`.
fn flatten_const_enum(object: &mut Map<String, Value>) {
    let Some((values, uniform_type)) = const_enum_parts(object.get("oneOf")) else {
        return;
    };
    drop(object.remove("oneOf"));
    if let Some(kind) = uniform_type {
        drop(object.insert("type".to_owned(), Value::String(kind)));
    }
    drop(object.insert("enum".to_owned(), Value::Array(values)));
}

/// Extract enum values and an optional uniform type from a `const`-only `oneOf`.
fn const_enum_parts(value: Option<&Value>) -> Option<(Vec<Value>, Option<String>)> {
    let branches = value.and_then(Value::as_array)?;
    if branches.is_empty() {
        return None;
    }
    let mut values = Vec::with_capacity(branches.len());
    let mut types = BTreeSet::new();
    for branch in branches {
        let entry = branch.as_object()?;
        if !entry.contains_key("const")
            || entry
                .keys()
                .any(|key| !matches!(key.as_str(), "const" | "type" | "description"))
        {
            return None;
        }
        values.push(entry.get("const")?.clone());
        if let Some(kind) = entry.get("type").and_then(Value::as_str) {
            let _inserted: bool = types.insert(kind.to_owned());
        }
    }
    let uniform = (types.len() == 1)
        .then(|| types.into_iter().next())
        .flatten();
    Some((values, uniform))
}

/// Remove validation-only keywords enforced server-side from advertised schemas.
fn strip_wire_constraints(object: &mut Map<String, Value>) {
    if object.get("additionalProperties") == Some(&Value::Bool(false)) {
        drop(object.remove("additionalProperties"));
    }
    for key in ["format", "pattern"] {
        if object.get(key).is_some_and(Value::is_string) {
            drop(object.remove(key));
        }
    }
    for key in ["minLength", "maxLength"] {
        if object.get(key).is_some_and(Value::is_number) {
            drop(object.remove(key));
        }
    }
}

/// Collapse wrapped multi-line whitespace inside a `description` string.
fn collapse_description(object: &mut Map<String, Value>) {
    let Some(collapsed) = object
        .get("description")
        .and_then(Value::as_str)
        .filter(|text| text.contains('\n') || text.contains("  "))
        .map(|text| text.split_whitespace().collect::<Vec<&str>>().join(" "))
    else {
        return;
    };
    drop(object.insert("description".to_owned(), Value::String(collapsed)));
}

/// Strip `"null"` from `"type": [..., "null"]` on advertised tool inputs.
fn drop_null_type(object: &mut Map<String, Value>) {
    let Some(types) = object.get("type").and_then(Value::as_array) else {
        return;
    };
    let kept: Vec<Value> = types
        .iter()
        .filter(|kind| kind.as_str() != Some("null"))
        .cloned()
        .collect();
    if kept.len() == types.len() || kept.is_empty() {
        return;
    }
    let replacement = if kept.len() == 1 {
        kept.into_iter().next().unwrap_or(Value::Null)
    } else {
        Value::Array(kept)
    };
    drop(object.insert("type".to_owned(), replacement));
}

/// Unwrap `"anyOf": [branch, {"type": "null"}]` into `branch`, keeping outer keys.
fn unwrap_nullable_any_of(object: &mut Map<String, Value>) {
    let Some(branches) = object.get("anyOf").and_then(Value::as_array) else {
        return;
    };
    let mut non_null = branches.iter().filter(|branch| !is_null_branch(branch));
    let Some(single) = non_null.next() else {
        return;
    };
    if non_null.next().is_some() {
        return;
    }
    let Some(inner) = single.as_object().cloned() else {
        return;
    };
    drop(object.remove("anyOf"));
    for (key, inner_value) in inner {
        if !object.contains_key(&key) {
            drop(object.insert(key, inner_value));
        }
    }
}

/// Whether a branch is exactly `{"type": "null"}`.
fn is_null_branch(value: &Value) -> bool {
    value.as_object().is_some_and(|entry| {
        entry.len() == 1 && entry.get("type").and_then(Value::as_str) == Some("null")
    })
}

/// Remove `"default": null` after nullability has been stripped from optional inputs.
fn drop_null_default(object: &mut Map<String, Value>) {
    if object.get("default").is_some_and(Value::is_null) {
        drop(object.remove("default"));
    }
}

/// Inline simple enum and single-use `$defs`, then retain only still-referenced defs.
fn inline_defs(root: &mut Map<String, Value>) {
    let Some(Value::Object(defs)) = root.remove("$defs") else {
        return;
    };
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    count_refs_map(root, &mut counts);
    for def in defs.values() {
        count_refs(def, &mut counts);
    }
    let mut visiting = BTreeSet::new();
    resolve_map(root, &defs, &counts, &mut visiting);
    let kept = collect_kept_defs(root, &defs, &counts);
    if !kept.is_empty() {
        drop(root.insert("$defs".to_owned(), Value::Object(kept)));
    }
}

/// Count `#/$defs/<name>` references inside a schema value.
fn count_refs(value: &Value, counts: &mut BTreeMap<String, usize>) {
    if let Some(object) = value.as_object() {
        count_refs_map(object, counts);
        return;
    }
    if let Some(items) = value.as_array() {
        for item in items {
            count_refs(item, counts);
        }
    }
}

/// Count `#/$defs/<name>` references inside an object map.
fn count_refs_map(object: &Map<String, Value>, counts: &mut BTreeMap<String, usize>) {
    if let Some(name) = ref_name(object) {
        let entry = counts.entry(name.to_owned()).or_insert(0);
        *entry = entry.saturating_add(1);
    }
    for (key, child) in object {
        if key != "$defs" {
            count_refs(child, counts);
        }
    }
}

/// Extract `<name>` from `"$ref": "#/$defs/<name>"`.
fn ref_name(object: &Map<String, Value>) -> Option<&str> {
    object
        .get("$ref")
        .and_then(Value::as_str)
        .and_then(|reference| reference.strip_prefix(DEFS_PREFIX))
}

/// Whether a `$defs` entry is a plain enum without object properties.
fn is_simple_enum(value: &Value) -> bool {
    value
        .as_object()
        .is_some_and(|object| object.contains_key("enum") && !object.contains_key("properties"))
}

/// Whether a `$defs` entry should be inlined at its reference sites.
fn should_inline(name: &str, target: &Value, counts: &BTreeMap<String, usize>) -> bool {
    is_simple_enum(target) || counts.get(name).copied().unwrap_or(0) <= 1
}

/// Resolve inlinable `$ref`s across a value tree, guarding against cycles.
fn resolve_value(
    value: &mut Value,
    defs: &Map<String, Value>,
    counts: &BTreeMap<String, usize>,
    is_items: bool,
    visiting: &mut BTreeSet<String>,
) {
    if let Some(object) = value.as_object_mut() {
        if !try_inline_object(object, defs, counts, is_items, visiting) {
            resolve_map(object, defs, counts, visiting);
        }
        return;
    }
    if let Some(items) = value.as_array_mut() {
        for item in items {
            resolve_value(item, defs, counts, false, visiting);
        }
    }
}

/// Resolve inlinable `$ref`s in every entry of an object map.
fn resolve_map(
    object: &mut Map<String, Value>,
    defs: &Map<String, Value>,
    counts: &BTreeMap<String, usize>,
    visiting: &mut BTreeSet<String>,
) {
    for (key, child) in object.iter_mut() {
        let child_is_items = key == "items";
        resolve_value(child, defs, counts, child_is_items, visiting);
    }
}

/// Replace an object carrying an inlinable `$ref` with the resolved target.
fn try_inline_object(
    object: &mut Map<String, Value>,
    defs: &Map<String, Value>,
    counts: &BTreeMap<String, usize>,
    is_items: bool,
    visiting: &mut BTreeSet<String>,
) -> bool {
    let Some(name) = ref_name(object).map(str::to_owned) else {
        return false;
    };
    let Some(target) = defs.get(&name) else {
        return false;
    };
    if !should_inline(&name, target, counts) || visiting.contains(&name) {
        return false;
    }
    let mut resolved = target.clone();
    let _inserted: bool = visiting.insert(name.clone());
    resolve_value(&mut resolved, defs, counts, false, visiting);
    let _removed: bool = visiting.remove(&name);
    let Value::Object(mut merged) = resolved else {
        return false;
    };
    if is_items || object.contains_key("description") {
        drop(merged.remove("description"));
    }
    drop(object.remove("$ref"));
    resolve_map(object, defs, counts, visiting);
    for (key, outer_value) in core::mem::take(object) {
        drop(merged.insert(key, outer_value));
    }
    *object = merged;
    true
}

/// Collect the transitive closure of `$defs` still referenced after inlining.
fn collect_kept_defs(
    root: &Map<String, Value>,
    defs: &Map<String, Value>,
    counts: &BTreeMap<String, usize>,
) -> Map<String, Value> {
    let mut initial = BTreeMap::new();
    count_refs_map(root, &mut initial);
    let mut queue: Vec<String> = initial.into_keys().collect();
    let mut kept = Map::new();
    while let Some(name) = queue.pop() {
        if kept.contains_key(&name) {
            continue;
        }
        let Some(target) = defs.get(&name) else {
            continue;
        };
        let mut resolved = target.clone();
        let mut visiting = BTreeSet::from([name.clone()]);
        resolve_value(&mut resolved, defs, counts, false, &mut visiting);
        if let Some(def_object) = resolved.as_object_mut() {
            drop(def_object.remove("description"));
        }
        let mut nested = BTreeMap::new();
        count_refs(&resolved, &mut nested);
        queue.extend(nested.into_keys().filter(|dep| !kept.contains_key(dep)));
        drop(kept.insert(name, resolved));
    }
    kept
}
