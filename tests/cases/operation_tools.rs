//! Each operation is its own tool and runs like `execute` with that operation.

use alloc::collections::BTreeMap;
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
fn expected_tools(catalog: &Value) -> TestResult<Vec<Value>> {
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
                ("openWorldHint", json!(false)),
            ] {
                drop(annotations.insert(field.to_owned(), value));
            }
            if let Some(idempotent) = info.pointer("/hints/idempotentHint") {
                drop(annotations.insert("idempotentHint".to_owned(), idempotent.clone()));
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
                (
                    "inputSchema",
                    operation.get("input_schema").cloned().unwrap_or_default(),
                ),
                ("annotations", Value::Object(annotations)),
            ] {
                drop(tool.insert(field.to_owned(), value));
            }
            Ok(Value::Object(tool))
        })
        .collect()
}

#[tokio::test]
/// # Errors
///
/// Returns a catalog, fixture, request or JSON error.
///
/// Fails if the tool list for a token with `read` and `write` differs from the
/// newest operation of each catalog family, a tool's description, input
/// schema, title or hints differ from its catalog entry, or a tool has no
/// output schema.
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
    let tools = reply
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .ok_or("tools")?;
    ensure!(tools.iter().all(|tool| tool.get("outputSchema").is_some()));
    let listed: Vec<Value> = tools
        .iter()
        .map(|tool| {
            let fields: Map<String, Value> = tool
                .as_object()
                .into_iter()
                .flatten()
                .filter(|&(field, _)| field != "outputSchema")
                .map(|(field, value)| (field.clone(), value.clone()))
                .collect();
            Value::Object(fields)
        })
        .collect();
    ensure_eq!(listed, expected);
    Ok(())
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

#[tokio::test]
/// # Errors
///
/// Returns a catalog, fixture, request or JSON error.
///
/// Fails if a listed tool's description or an error message in its output
/// schema names the unlisted `search` or `execute` tool, or names a tool that
/// the list does not have.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn listed_texts_name_only_listed_tools() -> TestResult<()> {
    let bytes = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/catalog/operations.json"
    ))?;
    let fixture = Fixture::with_catalog(bytes).await?;
    fixture.grant("read write")?;
    let (status, reply) = fixture.request("tools/list", json!({}), TOKEN).await?;
    ensure_eq!(status, StatusCode::OK);
    let tools = reply
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .ok_or("tools")?;
    let listed: Vec<&str> = tools
        .iter()
        .filter_map(|tool| tool.get("name").and_then(Value::as_str))
        .collect();
    let mut texts = Vec::new();
    for tool in tools {
        let messages = tool
            .pointer("/outputSchema/$defs/error/oneOf")
            .and_then(Value::as_array)
            .ok_or("error messages")?;
        ensure_eq!(messages.len(), 9);
        texts.extend(
            messages
                .iter()
                .map(|error| error.pointer("/properties/message/const"))
                .chain([tool.get("description")]),
        );
    }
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
        let mut mentioned = words.windows(2).filter_map(|pair| match *pair {
            [word, "tool"] if word.contains('_') => Some(word),
            _ => None,
        });
        ensure!(mentioned.all(|word| listed.contains(&word)), "{text}");
    }
    let denied = tools
        .first()
        .and_then(|tool| tool.pointer("/outputSchema/$defs/error/oneOf"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|error| error.pointer("/properties/code/const") == Some(&json!("permission_denied")))
        .and_then(|error| error.pointer("/properties/message/const"))
        .and_then(Value::as_str)
        .ok_or("permission_denied message")?;
    ensure!(denied.contains("the projects_list tool"), "{denied}");
    Ok(())
}
