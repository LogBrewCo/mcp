//! Each operation is its own tool and runs like `execute` with that operation.

use alloc::collections::{BTreeMap, BTreeSet};
use core::sync::atomic::Ordering;

use axum::http::StatusCode;
use serde_json::{Map, Value, json};

use super::http::{Fixture, TOKEN};
use crate::checks::{ensure, ensure_eq};

type TestResult<T> = Result<T, Box<dyn core::error::Error + Send + Sync>>;

/// The tool that each newest operation of the shipped catalog must have, by
/// family name: its name, description, input schema, title and annotations.
///
/// # Errors
/// Returns a decoding error, or an error for an identifier without a version.
fn expected_tools(catalog: &Value) -> TestResult<Vec<(Value, Value)>> {
    let mut newest: BTreeMap<&str, (u64, &Value)> = BTreeMap::new();
    for operation in catalog
        .get("operations")
        .and_then(Value::as_array)
        .ok_or("operations")?
    {
        let id = operation.get("id").and_then(Value::as_str).ok_or("id")?;
        let (family, version) = id.rsplit_once(".v").ok_or("version")?;
        let version: u64 = version.parse()?;
        if newest.get(family).is_none_or(|current| current.0 < version) {
            let _previous: Option<(u64, &Value)> = newest.insert(family, (version, operation));
        }
    }
    newest
        .into_iter()
        .map(|(family, (_, operation))| {
            let info = operation.get("info").ok_or("info")?;
            let mut annotations = Map::new();
            let mut tool = Map::new();
            for (field, value) in [
                (
                    "readOnlyHint",
                    json!(info.get("permission") == Some(&json!("read"))),
                ),
                (
                    "destructiveHint",
                    info.pointer("/hints/destructiveHint")
                        .cloned()
                        .unwrap_or(json!(false)),
                ),
                (
                    "idempotentHint",
                    info.pointer("/hints/idempotentHint")
                        .cloned()
                        .unwrap_or(json!(true)),
                ),
                ("openWorldHint", json!(false)),
            ] {
                drop(annotations.insert(field.to_owned(), value));
            }
            if let Some(title) = info.get("title") {
                drop(annotations.insert("title".to_owned(), title.clone()));
                drop(tool.insert("title".to_owned(), title.clone()));
            }
            for (field, value) in [
                ("name", json!(family.replace('.', "_"))),
                (
                    "description",
                    info.get("summary").cloned().unwrap_or_default(),
                ),
                ("annotations", Value::Object(annotations)),
            ] {
                drop(tool.insert(field.to_owned(), value));
            }
            Ok((
                Value::Object(tool),
                operation.get("input_schema").cloned().unwrap_or_default(),
            ))
        })
        .collect()
}

#[tokio::test]
/// # Errors
///
/// Returns a catalog, fixture, request, schema or JSON error.
///
/// Fails if the tool list for a token with `read` and `write` differs from the
/// newest operation of each catalog family, a read-only token's tool list
/// differs from the exact read-only subset of the full list, a tool's
/// description, title, hints, or advertised input parameter keys differ from
/// its catalog entry, a listed operation tool repeats the shared
/// `outputSchema`, the upfront tools or their app bindings change, a write tool
/// advertises either, any tool input schema fails Draft 2020-12 compilation or
/// uses top-level combinators, any parameter lacks a description or keeps
/// `"default": null`, the instructions and the descriptions of always-loaded
/// tools exceed 4,096 characters, or the upfront definitions or full and
/// read-only tool lists exceed their budgets.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn tool_list_has_one_tool_per_newest_catalog_operation() -> TestResult<()> {
    let bytes = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/catalog/operations.json"
    ))?;
    let catalog: Value = serde_json::from_slice(&bytes)?;
    let expected = expected_tools(&catalog)?;
    let fixture = Fixture::with_catalog(bytes).await?;
    fixture.grant("read write")?;
    let (status, reply) = fixture.request("tools/list", json!({}), TOKEN).await?;
    ensure_eq!(status, StatusCode::OK);
    let result = reply.get("result").ok_or("result")?;
    let tools = result
        .get("tools")
        .and_then(Value::as_array)
        .ok_or("tools")?;
    ensure!(tools.iter().all(|tool| tool.get("outputSchema").is_none()));
    let listed: Vec<Value> = tools
        .iter()
        .map(|tool| {
            let fields: Map<String, Value> = tool
                .as_object()
                .into_iter()
                .flatten()
                .filter(|&(field, _)| field != "inputSchema" && field != "_meta")
                .map(|(field, value)| (field.clone(), value.clone()))
                .collect();
            Value::Object(fields)
        })
        .collect();
    let expected_fields: Vec<Value> = expected.iter().map(|entry| entry.0.clone()).collect();
    ensure_eq!(listed, expected_fields);
    for (tool, entry) in tools.iter().zip(&expected) {
        let listed_schema = tool.get("inputSchema").ok_or("inputSchema")?;
        ensure_eq!(
            top_property_names(listed_schema),
            top_property_names(&entry.1)
        );
        ensure_eq!(required_names(listed_schema), required_names(&entry.1));
    }
    assert_listed_texts(&fixture, tools)?;
    assert_tool_metadata(&fixture, tools).await?;
    assert_tool_schemas_and_budgets(&fixture, result, tools).await
}

/// Top-level property names of a JSON Schema object.
fn top_property_names(schema: &Value) -> BTreeSet<&str> {
    schema
        .get("properties")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .map(|(name, _)| name.as_str())
        .collect()
}

/// Top-level required field names of a JSON Schema object.
fn required_names(schema: &Value) -> BTreeSet<&str> {
    schema
        .get("required")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

#[tokio::test]
/// # Errors
///
/// Returns a fixture, request or JSON error.
///
/// Fails if an operation tool answers differently from `execute` with the
/// same operation and input, valid or invalid, or an operation identifier or
/// another unknown name runs as a tool.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn operation_tool_answers_like_execute() -> TestResult<()> {
    let fixture = Fixture::new().await?;
    for input in [
        json!({}),
        json!({"context":{}}),
        json!({"context":"text"}),
        json!({"unknown":1_i32}),
    ] {
        let (status, tool) = fixture
            .request(
                "tools/call",
                json!({"name":"logs_read","arguments":input}),
                TOKEN,
            )
            .await?;
        ensure_eq!(status, StatusCode::OK);
        let (_, execute) = fixture
            .request(
                "tools/call",
                json!({"name":"execute","arguments":{"operation":"logs.read.v1","input":input}}),
                TOKEN,
            )
            .await?;
        ensure_eq!(
            (&input, tool.get("result")),
            (&input, execute.get("result"))
        );
    }
    let (_, without_arguments) = fixture
        .request("tools/call", json!({"name":"logs_read"}), TOKEN)
        .await?;
    ensure_eq!(
        without_arguments.pointer("/result/structuredContent/data/count"),
        Some(&json!(3_i32))
    );
    let calls = fixture.state().calls().load(Ordering::SeqCst);
    for name in ["logs.read.v1", "logs_read_v1", "logs", "Logs_read"] {
        let (status, reply) = fixture
            .request("tools/call", json!({"name":name,"arguments":{}}), TOKEN)
            .await?;
        ensure_eq!(status, StatusCode::OK);
        ensure_eq!(
            (name, reply.pointer("/error/code")),
            (name, Some(&json!(-32_602_i32)))
        );
    }
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), calls);
    Ok(())
}

/// # Errors
///
/// Fails if a listed tool's description or a shared error message names the
/// unlisted `search` or `execute` tool, or names a tool that the list does not
/// have.
fn assert_listed_texts(fixture: &Fixture, tools: &[Value]) -> TestResult<()> {
    let listed: Vec<&str> = tools
        .iter()
        .filter_map(|tool| tool.get("name").and_then(Value::as_str))
        .collect();
    let execute = fixture.compatibility_tool("execute")?;
    let messages = execute
        .pointer("/outputSchema/$defs/error/oneOf")
        .and_then(Value::as_array)
        .ok_or("error messages")?;
    ensure_eq!(messages.len(), 9);
    let mut texts: Vec<Option<&Value>> = messages
        .iter()
        .map(|error| error.pointer("/properties/message/const"))
        .collect();
    texts.extend(tools.iter().map(|tool| tool.get("description")));
    for text in texts {
        let text = text.and_then(Value::as_str).ok_or("text")?;
        let words: Vec<&str> = text
            .split(|letter: char| !letter.is_ascii_alphanumeric() && letter != '_')
            .collect();
        ensure!(
            !words
                .iter()
                .any(|word| ["search", "execute"].contains(word)),
            "{text}"
        );
        let lowered = text.to_ascii_lowercase();
        ensure!(
            !lowered.contains("drop-off")
                && !words.iter().any(|word| word.eq_ignore_ascii_case("drop")),
            "avoid SQL DROP heuristic false positive in tool text: {text}"
        );
        let mut mentioned = words.windows(2).filter_map(|pair| match *pair {
            [word, "tool"] if word.contains('_') => Some(word),
            _ => None,
        });
        ensure!(mentioned.all(|word| listed.contains(&word)), "{text}");
    }
    let denied = messages
        .iter()
        .find(|error| error.pointer("/properties/code/const") == Some(&json!("permission_denied")))
        .and_then(|error| error.pointer("/properties/message/const"))
        .and_then(Value::as_str)
        .ok_or("permission_denied message")?;
    ensure!(denied.contains("the projects_list tool"), "{denied}");
    Ok(())
}

/// Collect property paths in a JSON Schema that lack a non-empty `description`
/// or still carry `"default": null` after nullability compaction.
fn check_parameter_hygiene(
    tool: &str,
    schema: &Value,
    prefix: &str,
    missing: &mut Vec<String>,
    null_defaults: &mut Vec<String>,
) {
    let Some(object) = schema.as_object() else {
        return;
    };
    collect_property_gaps(tool, object, prefix, missing, null_defaults);
    if let Some(items) = object.get("items") {
        let next = format!("{prefix}[]");
        check_parameter_hygiene(tool, items, &next, missing, null_defaults);
    }
    collect_combinator_gaps(tool, object, prefix, missing, null_defaults);
    collect_def_gaps(tool, object, missing, null_defaults);
}

/// Record undocumented entries or `null` defaults under a schema object's `properties`.
fn collect_property_gaps(
    tool: &str,
    object: &Map<String, Value>,
    prefix: &str,
    missing: &mut Vec<String>,
    null_defaults: &mut Vec<String>,
) {
    let Some(properties) = object.get("properties").and_then(Value::as_object) else {
        return;
    };
    for (name, property) in properties {
        let path = if prefix.is_empty() {
            format!("{tool}.{name}")
        } else {
            format!("{prefix}.{name}")
        };
        let described = property
            .get("description")
            .and_then(Value::as_str)
            .is_some_and(|text| !text.trim().is_empty());
        if !described {
            missing.push(path.clone());
        }
        if property.get("default").is_some_and(Value::is_null) {
            null_defaults.push(path.clone());
        }
        check_parameter_hygiene(tool, property, &path, missing, null_defaults);
    }
}

/// Recurse into `oneOf`, `anyOf`, and `allOf` subschemas.
fn collect_combinator_gaps(
    tool: &str,
    object: &Map<String, Value>,
    prefix: &str,
    missing: &mut Vec<String>,
    null_defaults: &mut Vec<String>,
) {
    for keyword in ["oneOf", "anyOf", "allOf"] {
        let Some(branches) = object.get(keyword).and_then(Value::as_array) else {
            continue;
        };
        for branch in branches {
            check_parameter_hygiene(tool, branch, prefix, missing, null_defaults);
        }
    }
}

/// Recurse into `$defs` entries.
fn collect_def_gaps(
    tool: &str,
    object: &Map<String, Value>,
    missing: &mut Vec<String>,
    null_defaults: &mut Vec<String>,
) {
    let Some(defs) = object.get("$defs").and_then(Value::as_object) else {
        return;
    };
    for (name, def) in defs {
        let next = format!("{tool}.$defs.{name}");
        check_parameter_hygiene(tool, def, &next, missing, null_defaults);
    }
}

/// Check the complete set of upfront tools and MCP Apps bindings.
///
/// # Errors
/// Fails for missing or extra metadata, a write tool with metadata, or a
/// mismatch between the bound URIs and `resources/list`.
async fn assert_tool_metadata(fixture: &Fixture, tools: &[Value]) -> TestResult<()> {
    let (res_status, res_reply) = fixture.request("resources/list", json!({}), TOKEN).await?;
    ensure_eq!(res_status, StatusCode::OK);
    let listed_uris: BTreeSet<&str> = res_reply
        .pointer("/result/resources")
        .and_then(Value::as_array)
        .ok_or("resources")?
        .iter()
        .filter_map(|item| item.get("uri").and_then(Value::as_str))
        .collect();
    let mut metadata = Map::new();
    let mut upfront = Vec::new();
    let mut bound_uris = BTreeSet::new();
    for tool in tools {
        let Some(meta) = tool.get("_meta") else {
            continue;
        };
        let name = tool.get("name").and_then(Value::as_str).ok_or("name")?;
        ensure_eq!(
            tool.pointer("/annotations/readOnlyHint"),
            Some(&json!(true))
        );
        drop(metadata.insert(name.to_owned(), meta.clone()));
        if meta.get("anthropic/alwaysLoad") == Some(&Value::Bool(true)) {
            upfront.push(tool);
        }
        if let Some(uri) = meta.pointer("/ui/resourceUri").and_then(Value::as_str) {
            let _inserted: bool = bound_uris.insert(uri);
        }
    }
    ensure_eq!(
        Value::Object(metadata),
        json!({
            "projects_list": {
                "anthropic/alwaysLoad": true,
                "ui": {"resourceUri": "ui://logbrew/setup-verify"}
            },
            "issues_investigate": {
                "anthropic/alwaysLoad": true,
                "ui": {"resourceUri": "ui://logbrew/issue-detail"}
            },
            "issues_list": {"anthropic/alwaysLoad": true},
            "logs_list": {"anthropic/alwaysLoad": true},
            "traces_investigate": {"ui": {"resourceUri": "ui://logbrew/trace-waterfall"}},
            "analytics_overview": {"ui": {"resourceUri": "ui://logbrew/analytics-summary"}},
            "analytics_funnel": {"ui": {"resourceUri": "ui://logbrew/analytics-summary"}},
            "projects_sample_data": {"ui": {"resourceUri": "ui://logbrew/setup-verify"}}
        })
    );
    ensure_eq!(bound_uris, listed_uris);
    assert_upfront_budget(fixture, &upfront).await
}

/// Measure the instructions and tool definitions a client can load upfront.
///
/// # Errors
/// Fails if discovery omits instructions or the text or token estimate exceeds its budget.
async fn assert_upfront_budget(fixture: &Fixture, upfront: &[&Value]) -> TestResult<()> {
    // Claude Code limits each field separately. Keep their combined text within one limit.
    const MAX_UPFRONT_CHARS: usize = 4_096;
    const MAX_UPFRONT_TOKENS: usize = 10_000;

    let (status, discovery) = fixture.request("server/discover", json!({}), TOKEN).await?;
    ensure_eq!(status, StatusCode::OK);
    let instructions = discovery
        .pointer("/result/instructions")
        .and_then(Value::as_str)
        .ok_or("server instructions")?;
    let upfront_chars: usize = upfront
        .iter()
        .filter_map(|tool| tool.get("description").and_then(Value::as_str))
        .chain([instructions])
        .map(|text| text.chars().count())
        .sum();
    ensure!(
        upfront_chars <= MAX_UPFRONT_CHARS,
        "instructions and always-loaded descriptions total {upfront_chars} chars (limit {MAX_UPFRONT_CHARS})"
    );
    let upfront_bytes = serde_json::to_vec(upfront)?
        .len()
        .saturating_add(instructions.len());
    let estimated_tokens = upfront_bytes.div_ceil(4);
    ensure!(
        estimated_tokens < MAX_UPFRONT_TOKENS,
        "upfront tools and instructions total about {estimated_tokens} tokens at 4 bytes per token"
    );
    Ok(())
}

/// Assert that one tool's `inputSchema` is a plain object with no top-level
/// combinators.
///
/// # Errors
/// Returns an error if `inputSchema` is absent, not an object schema, or uses a
/// top-level combinator keyword.
fn assert_no_top_level_combinators(tool: &Value) -> TestResult<()> {
    let schema = tool
        .get("inputSchema")
        .and_then(Value::as_object)
        .ok_or("inputSchema object")?;
    ensure_eq!(schema.get("type"), Some(&json!("object")));
    let combinators: Vec<_> = ["oneOf", "anyOf", "allOf", "not", "if", "enum", "const"]
        .into_iter()
        .filter(|keyword| schema.contains_key(*keyword))
        .collect();
    ensure!(combinators.is_empty(), "top-level {combinators:?}");
    Ok(())
}

/// Check parameter hygiene, top-level combinators, Draft 2020-12 compilation,
/// and serialized tool sizes.
///
/// # Errors
/// Returns a schema, request, JSON, or assertion error if a check fails.
async fn assert_tool_schemas_and_budgets(
    fixture: &Fixture,
    result: &Value,
    tools: &[Value],
) -> TestResult<()> {
    const MAX_LIST_BYTES: usize = 42_000;
    const MAX_TOOL_BYTES: usize = 4_800;
    const MAX_CORE_BYTES: usize = 35_000;
    const MAX_READ_ONLY_BYTES: usize = 33_000;

    let mut missing = Vec::new();
    let mut null_defaults = Vec::new();
    let mut oversized = Vec::new();
    let mut core = Vec::with_capacity(tools.len());
    for tool in tools {
        let name = tool.get("name").and_then(Value::as_str).ok_or("name")?;
        let title = tool
            .get("title")
            .and_then(Value::as_str)
            .filter(|text| !text.trim().is_empty())
            .ok_or_else(|| format!("missing title on {name}"))?;
        let annotation_title = tool
            .pointer("/annotations/title")
            .and_then(Value::as_str)
            .filter(|text| !text.trim().is_empty())
            .ok_or_else(|| format!("missing annotations.title on {name}"))?;
        ensure_eq!(title, annotation_title);
        let tool_bytes = serde_json::to_vec(tool)?.len();
        if tool_bytes > MAX_TOOL_BYTES {
            oversized.push(format!("{name} ({tool_bytes} bytes)"));
        }
        let input_schema = tool.get("inputSchema").ok_or("inputSchema")?;
        assert_no_top_level_combinators(tool)?;
        drop(
            jsonschema::options()
                .with_draft(jsonschema::Draft::Draft202012)
                .build(input_schema)?,
        );
        check_parameter_hygiene(name, input_schema, "", &mut missing, &mut null_defaults);
        core.push(json!({
            "name": name,
            "description": tool.get("description"),
            "inputSchema": input_schema,
        }));
    }
    for name in ["search", "execute"] {
        assert_no_top_level_combinators(&fixture.compatibility_tool(name)?)?;
    }
    let list_bytes = serde_json::to_vec(result)?.len();
    let core_bytes = serde_json::to_vec(&core)?.len();
    ensure!(
        missing.is_empty(),
        "undocumented parameters ({}): {}",
        missing.len(),
        missing.join(", ")
    );
    ensure!(
        null_defaults.is_empty(),
        "null defaults left on non-null parameters ({}): {}",
        null_defaults.len(),
        null_defaults.join(", ")
    );
    ensure!(
        list_bytes <= MAX_LIST_BYTES,
        "tools/list serialized to {list_bytes} bytes (limit {MAX_LIST_BYTES})"
    );
    ensure!(
        oversized.is_empty(),
        "tools over {MAX_TOOL_BYTES} bytes: {}",
        oversized.join(", ")
    );
    ensure!(
        core_bytes <= MAX_CORE_BYTES,
        "tools/list core serialized to {core_bytes} bytes (limit {MAX_CORE_BYTES})"
    );

    fixture.grant("read")?;
    let (read_status, read_reply) = fixture.request("tools/list", json!({}), TOKEN).await?;
    ensure_eq!(read_status, StatusCode::OK);
    let read_result = read_reply.get("result").ok_or("read result")?;
    let read_tools = read_result
        .get("tools")
        .and_then(Value::as_array)
        .ok_or("read tools")?;
    let expected_read_tools: Vec<&Value> = tools
        .iter()
        .filter(|tool| tool.pointer("/annotations/readOnlyHint") == Some(&json!(true)))
        .collect();
    let actual_read_tools: Vec<&Value> = read_tools.iter().collect();
    ensure!(
        !expected_read_tools.is_empty() && expected_read_tools.len() < tools.len(),
        "expected read-only subset ({}) to be non-empty and smaller than full list ({})",
        expected_read_tools.len(),
        tools.len()
    );
    ensure_eq!(actual_read_tools, expected_read_tools);
    ensure!(
        read_tools
            .iter()
            .all(|tool| tool.get("outputSchema").is_none())
    );
    let read_bytes = serde_json::to_vec(read_result)?.len();
    ensure!(
        read_bytes <= MAX_READ_ONLY_BYTES,
        "read-only tools/list serialized to {read_bytes} bytes (limit {MAX_READ_ONLY_BYTES})"
    );
    fixture.grant("read write")?;
    let (full_status, full_reply) = fixture.request("tools/list", json!({}), TOKEN).await?;
    ensure_eq!(full_status, StatusCode::OK);
    ensure_eq!(full_reply.get("result"), Some(result));
    Ok(())
}

/// Synthetic catalog combining direct aliases, a superseded legacy operation,
/// and the internal-only activity operation.
///
/// # Errors
/// Returns a JSON serialization error for the synthetic catalog.
fn alias_catalog() -> TestResult<Vec<u8>> {
    let read_op = |id: &str, required: &str, header: &str| {
        json!({
            "id": id,
            "info": {
                "summary": "Synthetic read operation",
                "permission": "read",
                "documentation": "https://docs.example/operations",
                "stability": "stable",
                "cost": "one read",
                "safety": "read_only"
            },
            "input_schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [required],
                "properties": {
                    required: {
                        "type": "string",
                        "description": "Required identifier.",
                        "x-mcp-header": header
                    }
                }
            },
            "output_schema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["count"],
                "properties": {"count": {"type": "integer"}}
            }
        })
    };
    let write_op = |id: &str, title: &str, required: &[&str], destructive: bool| {
        let mut properties = Map::new();
        for &field in required {
            drop(properties.insert(
                field.to_owned(),
                json!({"type": "string", "description": "Required field."}),
            ));
        }
        if destructive {
            drop(properties.insert(
                "confirmation".to_owned(),
                json!({"type": "string", "minLength": 1_u32, "description": "Confirmation token."}),
            ));
        }
        json!({
            "id": id,
            "info": {
                "summary": "Synthetic write operation",
                "permission": "write",
                "documentation": "https://docs.example/operations",
                "stability": "stable",
                "cost": "one write",
                "safety": "write",
                "title": title,
                "hints": {
                    "readOnlyHint": false,
                    "destructiveHint": destructive,
                    "idempotentHint": false
                }
            },
            "input_schema": {
                "type": "object",
                "additionalProperties": false,
                "required": required,
                "properties": properties
            },
            "output_schema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["count"],
                "properties": {"count": {"type": "integer"}}
            }
        })
    };
    Ok(serde_json::to_vec(&json!({
        "format_version": 1_i32,
        "operations": [
            read_op("issues.preview_filter.v1", "issue_id", "Issue-Id"),
            write_op("projects.send_test_event.v1", "Send Test Event", &["project_id"], true),
            write_op("issues.update.v1", "Update an Issue", &["issue_id", "status"], false),
            write_op("issues.resolve.v1", "Resolve an Issue", &["issue_id"], false),
            read_op("projects.activity.v1", "project_id", "Project-Id"),
        ]
    }))?)
}

/// Tool names returned by `tools/list` for the currently granted scope.
///
/// # Errors
/// Returns a request or response decoding error.
async fn listed_tool_names(fixture: &Fixture) -> TestResult<Vec<String>> {
    let (status, reply) = fixture.request("tools/list", json!({}), TOKEN).await?;
    ensure_eq!(status, StatusCode::OK);
    Ok(reply
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .ok_or("tools")?
        .iter()
        .filter_map(|tool| tool.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect())
}

#[tokio::test]
/// # Errors
///
/// Returns a fixture, request, or JSON error.
///
/// Fails if an aliased, superseded, or internal-only tool appears in
/// `tools/list` for read-only or read-write scopes, if calling an alias skips
/// input schema validation or write-scope enforcement or routes to the wrong
/// target operation, or if `projects.activity.v1` becomes callable via
/// `tools/call`.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn unlisted_aliases_stay_hidden_while_routing_with_validation_and_scope() -> TestResult<()> {
    let fixture = Fixture::with_catalog(alias_catalog()?).await?;

    fixture.grant("read write")?;
    ensure_eq!(
        listed_tool_names(&fixture).await?,
        vec![
            "issues_preview_filter".to_owned(),
            "issues_update".to_owned(),
            "projects_send_test_event".to_owned(),
        ]
    );

    fixture.grant("read")?;
    ensure_eq!(
        listed_tool_names(&fixture).await?,
        vec!["issues_preview_filter".to_owned()]
    );

    let (invalid_read_status, invalid_read) = fixture
        .request(
            "tools/call",
            json!({"name": "issues_similar_events", "arguments": {"unexpected": 1_i32}}),
            TOKEN,
        )
        .await?;
    ensure_eq!(invalid_read_status, StatusCode::OK);
    ensure_eq!(
        invalid_read.pointer("/result/structuredContent/error/code"),
        Some(&json!("invalid_input"))
    );
    ensure_eq!(
        invalid_read.pointer("/result/structuredContent/error/fields"),
        Some(&json!([
            {"field": "/issue_id", "problem": "missing"},
            {"field": "/unexpected", "problem": "unknown_field"},
        ]))
    );
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);

    let (header_status, header_reply) = fixture
        .request_with_headers(
            "tools/call",
            json!({"name": "issues_similar_events", "arguments": {"issue_id": "issue-1"}}),
            TOKEN,
            &[("Mcp-Param-Issue-Id", "aXNzdWUtMQ")],
        )
        .await?;
    ensure_eq!(header_status, StatusCode::BAD_REQUEST);
    ensure_eq!(
        header_reply.pointer("/error/code"),
        Some(&json!(-32_020_i32))
    );
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);

    let (read_status, read_reply) = fixture
        .request(
            "tools/call",
            json!({"name": "issues_similar_events", "arguments": {"issue_id": "issue-1"}}),
            TOKEN,
        )
        .await?;
    ensure_eq!(read_status, StatusCode::OK);
    ensure_eq!(
        read_reply.pointer("/result/structuredContent/data/count"),
        Some(&json!(3_i32))
    );

    for (name, arguments) in [
        ("projects_test_event_send", json!({"project_id": "proj-1"})),
        ("issues_resolve", json!({"issue_id": "issue-1"})),
    ] {
        let (denied_status, denied) = fixture
            .request(
                "tools/call",
                json!({"name": name, "arguments": arguments}),
                TOKEN,
            )
            .await?;
        ensure_eq!(denied_status, StatusCode::FORBIDDEN);
        ensure_eq!(denied.get("error"), Some(&json!("insufficient_scope")));
    }
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 1);

    fixture.grant("read write")?;
    let (invalid_write_status, invalid_write) = fixture
        .request(
            "tools/call",
            json!({"name": "projects_test_event_send", "arguments": {"confirmation": 1_i32}}),
            TOKEN,
        )
        .await?;
    ensure_eq!(invalid_write_status, StatusCode::OK);
    ensure_eq!(
        invalid_write.pointer("/result/structuredContent/error/code"),
        Some(&json!("invalid_input"))
    );
    ensure_eq!(
        invalid_write.pointer("/result/structuredContent/error/fields"),
        Some(&json!([
            {"field": "/confirmation", "problem": "wrong_type"},
            {"field": "/project_id", "problem": "missing"},
        ]))
    );
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 1);

    let (write_status, write_reply) = fixture
        .request(
            "tools/call",
            json!({"name": "projects_test_event_send", "arguments": {"project_id": "proj-1", "confirmation": "confirm-1"}}),
            TOKEN,
        )
        .await?;
    ensure_eq!(write_status, StatusCode::OK);
    ensure_eq!(
        write_reply.pointer("/result/structuredContent/data/count"),
        Some(&json!(3_i32))
    );

    let (superseded_status, superseded_reply) = fixture
        .request(
            "tools/call",
            json!({"name": "issues_resolve", "arguments": {"issue_id": "issue-1"}}),
            TOKEN,
        )
        .await?;
    ensure_eq!(superseded_status, StatusCode::OK);
    ensure_eq!(
        superseded_reply.pointer("/result/structuredContent/data/count"),
        Some(&json!(3_i32))
    );

    for blocked in ["projects_activity", "projects.activity.v1"] {
        let (blocked_status, blocked_reply) = fixture
            .request_with_headers(
                "tools/call",
                json!({"name": blocked, "arguments": {"project_id": "proj-1"}}),
                TOKEN,
                &[("Mcp-Param-Project-Id", "cHJvai0x")],
            )
            .await?;
        ensure_eq!(blocked_status, StatusCode::OK);
        ensure_eq!(
            (blocked, blocked_reply.pointer("/error/code")),
            (blocked, Some(&json!(-32_602_i32)))
        );
    }

    ensure_eq!(
        fixture.state().requests(),
        vec![
            json!({"operation": "issues.preview_filter.v1", "input": {"issue_id": "issue-1"}}),
            json!({"operation": "projects.send_test_event.v1", "input": {"project_id": "proj-1", "confirmation": "confirm-1"}}),
            json!({"operation": "issues.resolve.v1", "input": {"issue_id": "issue-1"}}),
        ]
    );
    Ok(())
}
