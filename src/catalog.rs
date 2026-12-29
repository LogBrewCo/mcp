//! Immutable, verified operation discovery and declared JSON Schema contracts.

use alloc::{collections::BTreeMap, sync::Arc};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::{
    Failure, INPUT_BYTES, OUTPUT_BYTES, error::Kind, json as strict_json, upstream::WRITE_SCOPE,
};

mod contracts;

use contracts::{
    compile_entries, decode_operations, discovery_order, optional_text, problems,
    resolve_tool_alias, superseded_tool, tool_name, tool_names, validate,
};

const CATALOG_BYTES: usize = 8 << 20;
const SCHEMA_BYTES: usize = 256 << 10;

/// Public operation semantics, independent of the caller's authorization.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OperationInfo {
    /// Public operation purpose.
    pub summary: String,
    /// Required delegated scope, not a grant of access: `read`, or `write`
    /// for an operation that changes data.
    pub permission: String,
    /// Public documentation URL.
    pub documentation: String,
    /// Experimental, stable, or deprecated status.
    pub stability: String,
    /// Public cost description.
    pub cost: String,
    /// Operation semantics: `read_only`, or `write` with the `write` permission.
    pub safety: String,
    /// Human-readable title. Required for write operations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Behavior hints with MCP tool annotation names. Required for write operations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hints: Option<OperationHints>,
}

/// Behavior hints for one operation, named like MCP tool annotations.
#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct OperationHints {
    /// The operation changes nothing.
    pub read_only_hint: bool,
    /// The operation may delete or overwrite data.
    pub destructive_hint: bool,
    /// Repeating the operation with the same input has no further effect.
    pub idempotent_hint: bool,
}

/// One versioned operation and its self-contained schemas.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Operation {
    /// Stable versioned operation identifier.
    pub id: String,
    /// Public semantics and requirements.
    pub info: OperationInfo,
    /// Object-rooted input schema.
    pub input_schema: Value,
    /// Object-rooted output schema.
    pub output_schema: Value,
}

/// One input field that fails its operation's contract, named for the caller that sent it.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct FieldProblem {
    /// JSON Pointer to the field inside the operation input.
    pub field: String,
    /// `unknown_field`, `missing`, `wrong_type` or `invalid_value`.
    pub problem: &'static str,
}

/// What `search` returns for one operation.
#[derive(Serialize)]
struct Contract<'operation> {
    id: &'operation str,
    info: &'operation OperationInfo,
    input_schema: &'operation Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    output_schema: Option<&'operation Value>,
}

struct Entry {
    operation: Operation,
    input: jsonschema::Validator,
    output: jsonschema::Validator,
    toolset_index: u8,
}

/// Compact bitset of canonical catalog toolset indices (at most 256 operations).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ToolsetFilter([u64; 4]);

impl ToolsetFilter {
    /// Record one toolset index in the filter.
    pub(crate) fn insert(&mut self, index: u8) {
        let word = usize::from(index.wrapping_shr(6));
        let bit = 1_u64.wrapping_shl(u32::from(index & 63));
        if let Some(slot) = self.0.get_mut(word) {
            *slot |= bit;
        }
    }

    /// Whether the filter includes the toolset index.
    #[must_use]
    pub(crate) fn contains(self, index: u8) -> bool {
        let word = usize::from(index.wrapping_shr(6));
        let bit = 1_u64.wrapping_shl(u32::from(index & 63));
        self.0.get(word).is_some_and(|slot| (slot & bit) != 0)
    }
}

/// Request-scoped URL filter restricting read-only mode and active toolsets.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct OperationFilter {
    pub(crate) read_only: bool,
    pub(crate) toolsets: Option<ToolsetFilter>,
}

impl OperationFilter {
    pub(crate) const NONE: Self = Self {
        read_only: false,
        toolsets: None,
    };
}

/// Catalog definitions and compiled validators cannot change while serving.
pub struct Catalog {
    entries: BTreeMap<String, Entry>,
    /// Discovery order: families by name, each newest version first, with
    /// whether the operation is its family's newest version.
    order: Vec<(String, bool)>,
    /// One tool per family in discovery order: its name and newest operation.
    tools: Vec<(String, String)>,
    /// Canonical sorted toolset names (first `.`-delimited segment of each operation ID).
    toolsets: Vec<String>,
    digest: String,
}

impl Catalog {
    /// Check artifact integrity and compile bounded schemas without file or HTTP loading.
    /// Schemas default to 2020-12. Declared drafts 4, 6, 7, 2019-09 and 2020-12
    /// use their own semantics; unsupported declarations are rejected.
    ///
    /// # Errors
    /// Rejects an invalid digest, artifact, metadata, or schema.
    pub fn load(bytes: &[u8], expected: &[u8; 32]) -> Result<Arc<Self>, Failure> {
        if bytes.len() > CATALOG_BYTES || Sha256::digest(bytes).as_slice() != expected {
            return Err(Kind::Configuration.into());
        }
        let value = strict_json::object(bytes, CATALOG_BYTES)
            .map_err(Failure::redact(Kind::Configuration))?;
        let mut entries = compile_entries(decode_operations(&value)?)?;
        let mut toolsets: Vec<String> = entries
            .keys()
            .filter_map(|id| id.split('.').next().map(str::to_owned))
            .collect();
        toolsets.sort();
        toolsets.dedup();
        for (id, entry) in &mut entries {
            let prefix = id.split('.').next().ok_or(Kind::Configuration)?;
            let position = toolsets
                .binary_search_by(|name| name.as_str().cmp(prefix))
                .ok()
                .ok_or(Kind::Configuration)?;
            entry.toolset_index =
                u8::try_from(position).map_err(Failure::redact(Kind::Configuration))?;
        }
        let definitions: Vec<&Operation> = entries.values().map(|entry| &entry.operation).collect();
        let encoded = serde_json::to_vec(&json!({"operations":definitions,"format_version":1_u32}))
            .map_err(Failure::redact(Kind::Configuration))?;
        let mut digest = String::with_capacity(64);
        for byte in Sha256::digest(encoded) {
            use core::fmt::Write as _;
            write!(digest, "{byte:02x}").map_err(Failure::redact(Kind::Configuration))?;
        }
        let order = discovery_order(entries.keys());
        let tools = tool_names(&order)?;
        Ok(Arc::new(Self {
            entries,
            order,
            tools,
            toolsets,
            digest,
        }))
    }

    /// Definition digest, distinct from artifact integrity and telemetry freshness.
    #[must_use]
    pub fn provenance(&self) -> Value {
        json!({"definition_sha256":self.digest})
    }

    /// Whether the catalog has the operation.
    pub(crate) fn contains(&self, id: &str) -> bool {
        self.entries.contains_key(id)
    }

    pub(crate) fn operation_ids(&self) -> impl ExactSizeIterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }

    /// Each operation family's newest version, in discovery order.
    pub(crate) fn newest_ids(&self) -> impl Iterator<Item = &str> {
        self.order
            .iter()
            .filter(|entry| entry.1)
            .map(|entry| entry.0.as_str())
    }

    pub(crate) fn definition_digest(&self) -> &str {
        &self.digest
    }

    /// Operation record for an exact identifier, if present in the catalog.
    pub(crate) fn operation(&self, id: &str) -> Option<&Operation> {
        self.entries.get(id).map(|entry| &entry.operation)
    }

    /// Canonical sorted toolset names in the catalog.
    pub(crate) fn toolsets(&self) -> &[String] {
        &self.toolsets
    }

    /// Canonical toolset index for an exact toolset group name, if present in the catalog.
    pub(crate) fn toolset_index(&self, name: &str) -> Option<u8> {
        let position = self
            .toolsets
            .binary_search_by(|group| group.as_str().cmp(name))
            .ok()?;
        u8::try_from(position).ok()
    }

    /// Toolset index of an exact operation identifier, if present in the catalog.
    pub(crate) fn operation_toolset_index(&self, id: &str) -> Option<u8> {
        self.entries.get(id).map(|entry| entry.toolset_index)
    }

    /// Whether an operation belongs to the requested toolset filter (or any toolset when omitted).
    pub(crate) fn allows_toolset(&self, id: &str, toolsets: Option<ToolsetFilter>) -> bool {
        let Some(toolsets) = toolsets else {
            return true;
        };
        self.entries
            .get(id)
            .is_some_and(|entry| toolsets.contains(entry.toolset_index))
    }

    /// Enforce request-scoped toolset and read-only filters before validation or execution.
    ///
    /// # Errors
    /// Rejects malformed or unknown operations, operations outside the requested toolsets,
    /// and write operations on a read-only URL.
    pub(crate) fn check_filter(&self, id: &str, filter: OperationFilter) -> Result<(), Failure> {
        let entry = self.selected(id)?;
        if filter
            .toolsets
            .is_some_and(|toolsets| !toolsets.contains(entry.toolset_index))
        {
            return Err(Kind::UnknownOperation.into());
        }
        if filter.read_only && entry.operation.info.permission == WRITE_SCOPE {
            return Err(Kind::PermissionDenied.into());
        }
        Ok(())
    }

    /// Each listed tool name with the newest operation of its family, in
    /// discovery order, omitting legacy tools superseded by a canonical
    /// replacement present in the catalog.
    pub fn tools(&self) -> impl Iterator<Item = (&str, &Operation)> {
        self.tools.iter().filter_map(|tool| {
            if superseded_tool(&tool.0).is_some_and(|target| {
                target != tool.0 && self.direct_tool_operation(target).is_some()
            }) {
                return None;
            }
            self.entries
                .get(&tool.1)
                .map(|entry| (tool.0.as_str(), &entry.operation))
        })
    }

    /// The operation that a tool name runs, resolving direct legacy aliases
    /// without allocating.
    pub(crate) fn tool_operation(&self, name: &str) -> Option<&str> {
        self.direct_tool_operation(name).or_else(|| {
            resolve_tool_alias(name).and_then(|target| self.direct_tool_operation(target))
        })
    }

    fn direct_tool_operation(&self, name: &str) -> Option<&str> {
        self.tools
            .iter()
            .find(|tool| tool.0 == name)
            .map(|tool| tool.1.as_str())
    }

    /// Whether any operation writes, and whether any may delete or overwrite data.
    pub(crate) fn effects(&self) -> (bool, bool) {
        self.entries
            .values()
            .filter_map(|entry| entry.operation.info.hints)
            .fold((false, false), |(writes, destroys), hints| {
                (
                    writes || !hints.read_only_hint,
                    destroys || hints.destructive_hint,
                )
            })
    }

    /// Return one exact definition or a small deterministic discovery page.
    /// A page lists the operations whose ID or tool name holds every query word
    /// before those that match only through their summary, each group in
    /// discovery order. It hides older versions unless `all_versions` is true or
    /// a query word names a version, such as `v5`. A definition carries its
    /// output schema only when `output_schema` is true.
    ///
    /// # Errors
    /// Rejects invalid search arguments, a cursor that is not a match of the same
    /// search, or unknown selected operations.
    pub fn search(&self, arguments: &Value) -> Result<Value, Failure> {
        self.search_filtered(arguments, OperationFilter::NONE)
    }

    /// Filtered variant of [`Self::search`] scoped by URL toolsets and read-only mode.
    ///
    /// # Errors
    /// Rejects invalid search arguments, a cursor outside the filtered matches,
    /// or unknown or filtered-out selected operations.
    pub(crate) fn search_filtered(
        &self,
        arguments: &Value,
        filter: OperationFilter,
    ) -> Result<Value, Failure> {
        let fields = arguments.as_object().ok_or(Kind::InvalidInput)?;
        if fields.contains_key("operation") {
            return self.contract(fields, filter);
        }
        if fields
            .keys()
            .any(|key| !matches!(key.as_str(), "query" | "after" | "limit" | "all_versions"))
        {
            return Err(Kind::InvalidInput.into());
        }
        let query = optional_text(fields.get("query"))?;
        let all_versions = match fields.get("all_versions") {
            None => false,
            Some(value) => value.as_bool().ok_or(Kind::InvalidInput)?,
        };
        let after = optional_text(fields.get("after"))?;
        let limit = fields.get("limit").map_or(Ok(10), |value| {
            strict_json::unsigned_integer(value).ok_or(Kind::InvalidInput)
        })?;
        if query.chars().take(257).count() > 256 || !(1..=10).contains(&limit) {
            return Err(Kind::InvalidInput.into());
        }
        let words: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
        let every_version = all_versions || words.iter().any(|word| names_version(word));
        let mut ranked: Vec<(Relevance, &Operation)> = self
            .order
            .iter()
            .filter(|entry| every_version || entry.1)
            .filter_map(|entry| {
                let entry = self.entries.get(&entry.0)?;
                if !entry_allowed(entry, filter) {
                    return None;
                }
                let operation = &entry.operation;
                Some((relevance(&words, operation)?, operation))
            })
            .collect();
        ranked.sort_by_key(|ranking| ranking.0);
        let start = if after.is_empty() {
            0
        } else {
            ranked
                .iter()
                .position(|ranking| ranking.1.id == after)
                .ok_or(Kind::InvalidInput)?
                .saturating_add(1)
        };
        let mut matches = ranked.into_iter().skip(start);
        let operations: Vec<Value> = matches
            .by_ref()
            .take(usize::try_from(limit).map_err(Failure::redact(Kind::InvalidInput))?)
            .map(|ranking| json!({"id":ranking.1.id,"info":ranking.1.info}))
            .collect();
        let cursor = if matches.next().is_some() {
            operations
                .last()
                .and_then(|value| value.get("id"))
                .and_then(Value::as_str)
                .unwrap_or_default()
        } else {
            ""
        };
        Ok(json!({"operations":operations,"next_cursor":cursor}))
    }

    /// One operation's identifier, information and input schema, with its
    /// output schema only when `output_schema` is true.
    ///
    /// # Errors
    /// Rejects other fields, a non-boolean `output_schema`, or an unknown or
    /// filtered-out operation.
    fn contract(
        &self,
        fields: &serde_json::Map<String, Value>,
        filter: OperationFilter,
    ) -> Result<Value, Failure> {
        if fields
            .keys()
            .any(|key| !matches!(key.as_str(), "operation" | "output_schema"))
        {
            return Err(Kind::InvalidInput.into());
        }
        let id = fields
            .get("operation")
            .and_then(Value::as_str)
            .ok_or(Kind::InvalidInput)?;
        let with_output = fields
            .get("output_schema")
            .map_or(Some(false), Value::as_bool)
            .ok_or(Kind::InvalidInput)?;
        let entry = self.selected(id)?;
        if !entry_allowed(entry, filter) {
            return Err(Kind::UnknownOperation.into());
        }
        let operation = &entry.operation;
        serde_json::to_value(Contract {
            id: &operation.id,
            info: &operation.info,
            input_schema: &operation.input_schema,
            output_schema: with_output.then_some(&operation.output_schema),
        })
        .map_err(Failure::redact(Kind::Unavailable))
    }

    /// Whether a known operation needs the `write` scope.
    pub(crate) fn needs_write(&self, id: &str) -> bool {
        self.entries
            .get(id)
            .is_some_and(|entry| entry.operation.info.permission == WRITE_SCOPE)
    }

    /// Validate the operation before any upstream request.
    ///
    /// # Errors
    /// Rejects unknown operations or input outside the declared contract and budget.
    pub fn input(&self, id: &str, value: &Value) -> Result<(), Failure> {
        let entry = self.selected(id)?;
        validate(&entry.input, value, INPUT_BYTES).map_err(Failure::redact(Kind::InvalidInput))
    }

    /// Name the input fields of execute `arguments` that fail the selected
    /// operation's input contract, at most 8. Empty for an unknown operation or
    /// input that meets its contract.
    #[must_use]
    pub fn input_problems(&self, arguments: &Value) -> Vec<FieldProblem> {
        let entry = arguments
            .get("operation")
            .and_then(Value::as_str)
            .and_then(|id| self.entries.get(id));
        entry
            .zip(arguments.get("input"))
            .map_or_else(Vec::new, |(entry, input)| problems(&entry.input, input))
    }

    /// Validate output before returning evidence to the caller.
    ///
    /// # Errors
    /// Rejects invalid identifiers, absent operations or invalid, oversized output.
    pub fn output(&self, id: &str, value: &Value) -> Result<(), Failure> {
        let entry = self.selected(id)?;
        validate(&entry.output, value, OUTPUT_BYTES).map_err(Failure::redact(Kind::InvalidOutput))
    }

    /// Select an exact identifier after checking the caller's string contract.
    ///
    /// # Errors
    /// Rejects identifiers outside the tool schema or absent from the catalog.
    fn selected(&self, id: &str) -> Result<&Entry, Failure> {
        if id.is_empty() || id.chars().take(129).count() > 128 {
            return Err(Kind::InvalidInput.into());
        }
        self.entries
            .get(id)
            .ok_or_else(|| Kind::UnknownOperation.into())
    }
}

/// Whether a catalog entry is visible under the active URL filter.
fn entry_allowed(entry: &Entry, filter: OperationFilter) -> bool {
    if filter.read_only && entry.operation.info.permission == WRITE_SCOPE {
        return false;
    }
    filter
        .toolsets
        .is_none_or(|toolsets| toolsets.contains(entry.toolset_index))
}

/// How an operation matches every search word, best first.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Relevance {
    /// Each word is in the operation ID or tool name, such as `issues list`
    /// for `issues.list.v8`.
    Name,
    /// A word is only in the summary, such as `issues` in a summary that
    /// mentions linked issues.
    Summary,
}

/// How an operation matches every lowercase search word, ignoring case, or
/// `None` when a word is in neither its ID, tool name, nor summary.
fn relevance(words: &[String], operation: &Operation) -> Option<Relevance> {
    let name = format!("{} {}", operation.id, tool_name(&operation.id)).to_lowercase();
    let summary = operation.info.summary.to_lowercase();
    if words.iter().all(|word| name.contains(word)) {
        Some(Relevance::Name)
    } else if words
        .iter()
        .all(|word| name.contains(word) || summary.contains(word))
    {
        Some(Relevance::Summary)
    } else {
        None
    }
}

/// Whether a query word names an operation version, such as `v5` or `issues.list.v5`.
fn names_version(word: &str) -> bool {
    let last = word.rsplit('.').next().unwrap_or(word);
    last.strip_prefix('v').is_some_and(|digits| {
        !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
    })
}
