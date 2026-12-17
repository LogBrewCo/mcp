//! Catalog decoding and the operation and schema contracts it must satisfy.

use alloc::collections::{BTreeMap, BTreeSet};

use jsonschema::error::ValidationErrorKind;
use serde_json::Value;

use super::{Entry, FieldProblem, Operation, SCHEMA_BYTES};
use crate::{
    Failure,
    error::Kind,
    json as strict_json,
    upstream::{READ_SCOPE, WRITE_SCOPE},
};

/// Compile validated operation contracts into a deterministic lookup.
///
/// # Errors
/// Rejects duplicate identifiers, invalid metadata or schemas that cannot be compiled.
pub(super) fn compile_entries(
    operations: Vec<Operation>,
) -> Result<BTreeMap<String, Entry>, Failure> {
    let mut entries = BTreeMap::new();
    for operation in operations {
        validate_operation(&operation)?;
        let entry = Entry {
            input: compile(&operation.input_schema)?,
            output: compile(&operation.output_schema)?,
            operation,
            toolset_index: 0,
        };
        if entries.insert(entry.operation.id.clone(), entry).is_some() {
            return Err(Kind::Configuration.into());
        }
    }
    Ok(entries)
}

/// Decode catalog records while preserving already parsed schema values.
///
/// # Errors
/// Rejects unsupported versions, missing or extra fields, invalid metadata
/// types and operation counts outside the catalog limit.
pub(super) fn decode_operations(document: &Value) -> Result<Vec<Operation>, Failure> {
    let catalog_fields = document.as_object().ok_or(Kind::Configuration)?;
    if catalog_fields.len() != 2
        || catalog_fields.get("format_version").and_then(Value::as_u64) != Some(1)
    {
        return Err(Kind::Configuration.into());
    }
    let operations = catalog_fields
        .get("operations")
        .and_then(Value::as_array)
        .filter(|operations| (1..=256).contains(&operations.len()))
        .ok_or(Kind::Configuration)?;
    operations
        .iter()
        .map(|value| {
            let fields = value.as_object().ok_or(Kind::Configuration)?;
            if fields.len() != 4 {
                return Err(Kind::Configuration.into());
            }
            // Keep schemas as already-decoded values: deserializing them again
            // can reinterpret ordinary property names as serializer records.
            Ok(Operation {
                id: fields
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or(Kind::Configuration)?
                    .to_owned(),
                info: serde_json::from_value(
                    fields.get("info").ok_or(Kind::Configuration)?.clone(),
                )
                .map_err(Failure::redact(Kind::Configuration))?,
                input_schema: fields
                    .get("input_schema")
                    .ok_or(Kind::Configuration)?
                    .clone(),
                output_schema: fields
                    .get("output_schema")
                    .ok_or(Kind::Configuration)?
                    .clone(),
            })
        })
        .collect()
}

/// Read an optional string without changing its contents.
///
/// # Errors
/// Rejects a supplied value that is not a string.
pub(super) fn optional_text(value: Option<&Value>) -> Result<&str, Failure> {
    value.map_or(Ok(""), |value| {
        value.as_str().ok_or_else(|| Kind::InvalidInput.into())
    })
}

/// Check exact JSON and its declared schema within the supplied byte limit.
///
/// # Errors
/// Rejects encoding errors, invalid or out-of-budget JSON and schema violations.
pub(super) fn validate(
    schema: &jsonschema::Validator,
    value: &Value,
    limit: usize,
) -> Result<(), Failure> {
    let bytes = serde_json::to_vec(value).map_err(Failure::redact(Kind::InvalidInput))?;
    drop(strict_json::object(&bytes, limit)?);
    if !schema.is_valid(value) {
        return Err(Kind::InvalidInput.into());
    }
    Ok(())
}

/// Most field problems one error names.
const FIELD_PROBLEMS: usize = 8;

/// Discovery order of operation identifiers: families by name, each newest
/// version first, with whether the identifier is its family's newest version.
/// A family is the identifier without its `.vN` suffix.
pub(super) fn discovery_order<'ids>(
    ids: impl Iterator<Item = &'ids String>,
) -> Vec<(String, bool)> {
    let family = |id: &'ids str| {
        id.rsplit_once(".v")
            .and_then(|(family, version)| Some((family, version.parse::<u64>().ok()?)))
            .unwrap_or((id, 0))
    };
    let mut ordered: Vec<(&str, u64, &String)> = ids
        .map(|id| {
            let (name, version) = family(id);
            (name, version, id)
        })
        .collect();
    ordered.sort_by(|left, right| {
        left.0
            .cmp(right.0)
            .then(right.1.cmp(&left.1))
            .then(left.2.cmp(right.2))
    });
    let mut previous = None;
    ordered
        .into_iter()
        .map(|(name, _, id)| {
            let newest = previous != Some(name);
            previous = Some(name);
            (id.clone(), newest)
        })
        .collect()
}

/// Longest tool name. Clients prefix MCP tool names, such as `mcp__logbrew__`,
/// and many models accept function names of at most 64 characters.
const TOOL_NAME_CHARS: usize = 40;

/// The tool name of an operation's family: the family with `_` for each `.`,
/// such as `issues_list` for `issues.list.v8`.
pub(super) fn tool_name(id: &str) -> String {
    id.rsplit_once(".v")
        .map_or(id, |split| split.0)
        .replace('.', "_")
}

/// One tool per family, in discovery order: its [`tool_name`] and newest
/// operation. A family has at least 2 parts, so no name is `search` or
/// `execute`.
///
/// # Errors
/// Rejects a name longer than [`TOOL_NAME_CHARS`] or one that two families share.
pub(super) fn tool_names(order: &[(String, bool)]) -> Result<Vec<(String, String)>, Failure> {
    let mut names = BTreeSet::new();
    order
        .iter()
        .filter(|entry| entry.1)
        .map(|entry| {
            let name = tool_name(&entry.0);
            if name.len() > TOOL_NAME_CHARS || !names.insert(name.clone()) {
                return Err(Kind::Configuration.into());
            }
            Ok((name, entry.0.clone()))
        })
        .collect()
}

/// Direct legacy aliases sharing the canonical target tool's input schema.
const DIRECT_TOOL_ALIASES: [(&str, &str); 3] = [
    ("projects_test_event_send", "projects_send_test_event"),
    ("issues_similar_events", "issues_preview_filter"),
    ("analytics_segments_compare", "analytics_compare_segments"),
];

/// Superseded legacy tools kept callable when their own operation stays in
/// the catalog, hidden from `tools/list` once their replacement is present.
const SUPERSEDED_TOOLS: [(&str, &str); 9] = [
    ("issues_resolve", "issues_update"),
    ("issues_reopen", "issues_update"),
    ("issues_set_priority", "issues_update"),
    ("issues_assign", "issues_update"),
    ("issues_unassign", "issues_update"),
    ("issues_owners", "issues_get_owners"),
    ("issues_ownership", "issues_get_owners"),
    ("metrics_list", "metrics_query"),
    ("metrics_series", "metrics_query"),
];

/// Canonical target tool name when `name` is a direct legacy alias sharing the
/// target operation's input schema.
pub(super) fn resolve_tool_alias(name: &str) -> Option<&'static str> {
    DIRECT_TOOL_ALIASES
        .iter()
        .find(|&&(alias, _)| alias == name)
        .map(|&(_, target)| target)
}

/// Canonical replacement tool name that hides `name` from `tools/list` when
/// present in the loaded catalog.
pub(super) fn superseded_tool(name: &str) -> Option<&'static str> {
    DIRECT_TOOL_ALIASES
        .iter()
        .chain(&SUPERSEDED_TOOLS)
        .find(|&&(alias, _)| alias == name)
        .map(|&(_, target)| target)
}

/// The fields of `value` that fail `schema`, at most [`FIELD_PROBLEMS`].
///
/// Fields come in field order. A field whose path has a segment outside 1 to
/// 64 ASCII letters, digits, `_`, `-` and `.` is left out, so no arbitrary
/// input text returns to the caller.
pub(super) fn problems(schema: &jsonschema::Validator, value: &Value) -> Vec<FieldProblem> {
    let mut found = BTreeSet::new();
    for error in schema.iter_errors(value) {
        let parts = error.into_parts();
        let at = parts.instance_path.as_str();
        let (names, problem) = field_names(parts.kind);
        let safe_at = at.split('/').skip(1).all(safe_segment);
        found.extend(
            names
                .into_iter()
                .filter(|name| safe_at && name.as_deref().is_none_or(safe_segment))
                .map(|name| FieldProblem {
                    field: name.map_or_else(|| at.to_owned(), |name| format!("{at}/{name}")),
                    problem,
                }),
        );
        if found.len() >= FIELD_PROBLEMS {
            break;
        }
    }
    found.into_iter().take(FIELD_PROBLEMS).collect()
}

/// The property names one validation error is about, or `None` for the value
/// at its location, and the problem to report.
fn field_names(kind: ValidationErrorKind) -> (Vec<Option<String>>, &'static str) {
    if let ValidationErrorKind::AdditionalProperties { unexpected }
    | ValidationErrorKind::UnevaluatedProperties { unexpected } = kind
    {
        (unexpected.into_iter().map(Some).collect(), "unknown_field")
    } else if let ValidationErrorKind::Required { property } = kind {
        (vec![property.as_str().map(str::to_owned)], "missing")
    } else if matches!(kind, ValidationErrorKind::Type { kind: _ }) {
        (vec![None], "wrong_type")
    } else {
        (vec![None], "invalid_value")
    }
}

fn safe_segment(segment: &str) -> bool {
    (1..=64).contains(&segment.len())
        && segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

/// Compile a bounded schema with format assertions and no external retrieval.
///
/// # Errors
/// Rejects encoding or JSON limits, unsupported dialects and invalid schemas,
/// including references that require external retrieval.
fn compile(value: &Value) -> Result<jsonschema::Validator, Failure> {
    let bytes = serde_json::to_vec(value).map_err(Failure::redact(Kind::Configuration))?;
    drop(strict_json::object(&bytes, SCHEMA_BYTES).map_err(Failure::redact(Kind::Configuration))?);
    validate_dialects(value, jsonschema::Draft::Draft202012)?;
    jsonschema::options()
        .with_retriever(DenyRetrieval)
        .should_validate_formats(true)
        .build(value)
        .map_err(Failure::redact(Kind::Configuration))
}

/// Check dialects recursively at schema locations.
///
/// # Errors
/// Rejects an unknown dialect at this location or any schema subresource.
fn validate_dialects(value: &Value, inherited: jsonschema::Draft) -> Result<(), Failure> {
    let draft = inherited.detect(value);
    if draft == jsonschema::Draft::Unknown {
        return Err(Kind::Configuration.into());
    }
    // Visit schema locations, not examples, constants or instance property names.
    for schema in draft.subresources_of(value) {
        validate_dialects(schema, draft)?;
    }
    Ok(())
}

struct DenyRetrieval;

impl jsonschema::Retrieve for DenyRetrieval {
    fn retrieve(
        &self,
        _uri: &jsonschema::Uri<String>,
    ) -> Result<Value, Box<dyn core::error::Error + Send + Sync>> {
        Err(Box::new(Failure::from(Kind::Configuration)))
    }
}

/// Check the identifier and public discovery metadata.
///
/// # Errors
/// Rejects invalid text, a permission other than `read` or `write`, safety
/// that does not match the permission, a write operation without a title and
/// write hints, invalid stability values and documentation URLs outside the
/// accepted HTTPS contract.
fn validate_operation(operation: &Operation) -> Result<(), Failure> {
    let info = &operation.info;
    let write = info.permission == WRITE_SCOPE;
    let effects_match = if write {
        info.safety == "write"
            && info.title.is_some()
            && info.hints.is_some_and(|hints| !hints.read_only_hint)
    } else {
        info.permission == READ_SCOPE
            && info.safety == "read_only"
            && info
                .hints
                .is_none_or(|hints| hints.read_only_hint && !hints.destructive_hint)
    };
    if !effects_match
        || info
            .title
            .as_deref()
            .is_some_and(|title| !valid_text(title) || title.len() > 64)
    {
        return Err(Kind::Configuration.into());
    }
    if !valid_id(&operation.id)
        || [
            &info.summary,
            &info.permission,
            &info.documentation,
            &info.stability,
            &info.cost,
            &info.safety,
        ]
        .iter()
        .any(|text| !valid_text(text))
        || !matches!(
            info.stability.as_str(),
            "experimental" | "stable" | "deprecated"
        )
    {
        return Err(Kind::Configuration.into());
    }
    let mut url =
        url::Url::parse(&info.documentation).map_err(Failure::redact(Kind::Configuration))?;
    url.set_fragment(None);
    drop(crate::upstream::canonical_https(url.as_str())?);
    Ok(())
}

fn valid_text(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 1024
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

fn valid_id(value: &str) -> bool {
    let parts: Vec<&str> = value.split('.').collect();
    if value.len() > 128 || parts.len() < 3 {
        return false;
    }
    let Some(version) = parts.last().and_then(|part| part.strip_prefix('v')) else {
        return false;
    };
    !version.starts_with('0')
        && !version.is_empty()
        && version.bytes().all(|byte| byte.is_ascii_digit())
        && parts
            .iter()
            .take(parts.len().saturating_sub(1))
            .all(|part| {
                part.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
                    && part.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'
                    })
            })
}
