//! Method errors preserve request IDs without returning rejected method values.

use core::sync::atomic::Ordering;
use std::{io, net::TcpListener};

use axum::{
    body::{Body, to_bytes},
    http::{HeaderValue, Request, StatusCode, Version},
};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use super::{
    http::{Fixture, TOKEN, request_message},
    runtime::Running,
};
use crate::checks::{ensure, ensure_eq};

type TestResult<T> = Result<T, Box<dyn core::error::Error + Send + Sync>>;

const PRIVATE_METHOD: &str = "SYNTHETIC_PRIVATE_METHOD";

fn malformed() -> Vec<(&'static str, Value)> {
    vec![
        (
            "tools/call",
            json!({"name":"execute","arguments":"SYNTHETIC_PRIVATE_ARGUMENTS"}),
        ),
        (
            "tools/call",
            json!({"name":"execute","arguments":["SYNTHETIC_PRIVATE_ARGUMENTS"]}),
        ),
        ("tools/list", json!({"cursor":["SYNTHETIC_PRIVATE_CURSOR"]})),
        (
            "tools/list",
            json!({"cursor":{"SYNTHETIC_PRIVATE_CURSOR":true}}),
        ),
        ("tools/list", json!({"cursor":"SYNTHETIC_PRIVATE_CURSOR"})),
        ("tools/list", json!({"cursor":""})),
        ("tools/list", json!({"cursor":null})),
        ("tools/list", json!({"cursor":true})),
        ("tools/list", json!({"cursor":1})),
    ]
}

/// # Errors
///
/// Returns a request, body-read or JSON error, or an error if the fixture message is not an object.
async fn packet(method: &str, params: Value, id: &Value) -> TestResult<Request<Body>> {
    let mut request = request_message(0, method, params, TOKEN)?;
    let bytes = to_bytes(core::mem::take(request.body_mut()), 4096).await?;
    let mut value: Value = serde_json::from_slice(&bytes)?;
    drop(
        value
            .as_object_mut()
            .ok_or_else(|| io::Error::other("invalid fixture message"))?
            .insert("id".to_owned(), id.clone()),
    );
    *request.body_mut() = Body::from(serde_json::to_vec(&value)?);
    Ok(request)
}

/// # Errors
///
/// Returns a request, body-read or JSON error, or an error if request metadata is absent.
async fn incomplete_metadata_packet(field: &str, id: &Value) -> TestResult<Request<Body>> {
    let request = packet("tools/list", json!({}), id).await?;
    let (parts, body) = request.into_parts();
    let mut value: Value = serde_json::from_slice(&to_bytes(body, 4096).await?)?;
    drop(
        value
            .pointer_mut("/params/_meta")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| io::Error::other("missing request metadata"))?
            .remove(field),
    );
    Ok(Request::from_parts(
        parts,
        Body::from(serde_json::to_vec(&value)?),
    ))
}

/// # Errors
///
/// Returns a JSON error if the response body is invalid.
///
/// Fails if error status, exact ID, code, privacy or omitted result and data fields change.
fn assert_error(
    status: StatusCode,
    expected: StatusCode,
    bytes: &[u8],
    id: &Value,
    code: i32,
) -> TestResult<()> {
    ensure_eq!(status, expected);
    ensure!(!String::from_utf8_lossy(bytes).contains("SYNTHETIC_PRIVATE_"));
    let error: Value = serde_json::from_slice(bytes)?;
    ensure_eq!(error.get("id"), Some(id));
    ensure_eq!(error.pointer("/error/code"), Some(&json!(code)));
    ensure!(error.get("result").is_none());
    ensure!(error.pointer("/error/data").is_none());
    Ok(())
}

#[tokio::test]
/// # Errors
///
/// Returns a fixture, request, router, body-read or error-contract failure.
///
/// Fails if unknown-method errors disclose rejected values, lose exact IDs or start execution.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn unknown_method_errors_do_not_echo_the_method_and_preserve_exact_ids() -> TestResult<()> {
    let fixture = Fixture::new().await?;
    for id in [
        json!(1_i32),
        json!("opaque-request"),
        serde_json::from_str("184467440737095516160")?,
    ] {
        let response = fixture
            .router()
            .clone()
            .oneshot(packet(PRIVATE_METHOD, json!({}), &id).await?)
            .await?;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 4096).await?;
        assert_error(status, StatusCode::NOT_FOUND, &bytes, &id, -32601)?;
    }
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
/// # Errors
///
/// Returns a fixture, request, router, body-read or error-contract failure.
///
/// Fails if malformed parameters change their private error contract or start execution.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn invalid_method_parameters_stay_in_band_without_execution() -> TestResult<()> {
    let fixture = Fixture::new().await?;
    for (method, params) in malformed() {
        let response = fixture
            .router()
            .clone()
            .oneshot(packet(method, params, &json!(1_i32)).await?)
            .await?;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 4096).await?;
        assert_error(status, StatusCode::OK, &bytes, &json!(1_i32), -32602)?;
    }
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
/// # Errors
///
/// Returns a fixture, request, router, body-read, JSON or inventory error.
///
/// Fails if omitted cursors or discovery extensions are rejected, private fields
/// are echoed, cache hints permit reuse or sharing, response IDs or tool inventory
/// change, or execution starts.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn absent_cursor_and_discovery_extensions_remain_valid() -> TestResult<()> {
    let fixture = Fixture::new().await?;
    for (method, params) in [
        ("tools/list", json!({})),
        (
            "server/discover",
            json!({"SYNTHETIC_PRIVATE_FIELD":"SYNTHETIC_PRIVATE_VALUE"}),
        ),
    ] {
        let response = fixture
            .router()
            .clone()
            .oneshot(packet(method, params, &json!(1_i32)).await?)
            .await?;
        ensure_eq!(response.status(), StatusCode::OK);
        ensure_eq!(
            response.headers().get("Cache-Control").expect("no-store"),
            "no-store"
        );
        let bytes = to_bytes(response.into_body(), 0x8000).await?;
        ensure!(!String::from_utf8_lossy(&bytes).contains("SYNTHETIC_PRIVATE_"));
        let result: Value = serde_json::from_slice(&bytes)?;
        ensure_eq!(result.get("id"), Some(&json!(1_i32)));
        ensure!(result.get("error").is_none());
        ensure_eq!(
            result.pointer("/result/resultType"),
            Some(&json!("complete"))
        );
        ensure_eq!(result.pointer("/result/ttlMs"), Some(&json!(0_u64)));
        ensure_eq!(
            result.pointer("/result/cacheScope"),
            Some(&json!("private"))
        );
        assert_inventory(method, &result)?;
    }
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
/// # Errors
///
/// Returns a catalog, fixture, request, HTTP or JSON error.
///
/// Fails if a catalog with write operations leaves execute read-only, or
/// changes search's read-only annotations.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn write_operations_make_execute_a_destructive_tool() -> TestResult<()> {
    let operation = |id: &str, destructive: bool| {
        json!({"id":id,"info":{"summary":"Change one issue","permission":"write",
            "documentation":"https://docs.example/issues","stability":"stable",
            "cost":"one write","safety":"write","title":"Change an Issue",
            "hints":{"readOnlyHint":false,"destructiveHint":destructive,"idempotentHint":true}},
            "input_schema":{"type":"object"},"output_schema":{"type":"object"}})
    };
    for (destructive, operations) in [
        (false, vec![operation("issues.resolve.v1", false)]),
        (
            true,
            vec![
                operation("issues.resolve.v1", false),
                operation("projects.delete.v1", true),
            ],
        ),
    ] {
        let artifact = serde_json::to_vec(&json!({"format_version":1_u8,"operations":operations}))?;
        let fixture = Fixture::with_catalog(artifact).await?;
        let response = fixture
            .router()
            .clone()
            .oneshot(packet("tools/list", json!({}), &json!(1_i32)).await?)
            .await?;
        let result: Value = serde_json::from_slice(&to_bytes(response.into_body(), 0x8000).await?)?;
        ensure_eq!(
            result.pointer("/result/tools/0/annotations"),
            Some(
                &json!({"title":"Search LogBrew Operations","readOnlyHint":true,
                "destructiveHint":false,"openWorldHint":false})
            )
        );
        ensure_eq!(
            result.pointer("/result/tools/1/annotations"),
            Some(
                &json!({"title":"Run a LogBrew Operation","readOnlyHint":false,
                "destructiveHint":destructive,"idempotentHint":false,"openWorldHint":false})
            )
        );
    }
    Ok(())
}

/// Each shipped write operation and the words that name it in execute's description.
const WRITE_WORDS: [(&str, &str); 12] = [
    ("issues.resolve.v1", "resolve"),
    ("issues.reopen.v1", "reopen"),
    ("issues.archive.v1", "archive"),
    ("issues.set_priority.v1", "prioritize"),
    ("issues.assign.v1", "assign issues"),
    ("issues.unassign.v1", "assign issues"),
    ("projects.create.v1", "create projects"),
    ("projects.keys.create.v1", "or keys"),
    ("projects.keys.revoke.v1", "revoke keys"),
    ("projects.test_event.send.v1", "send a test event"),
    ("projects.sample_data.load.v1", "load or remove sample data"),
    (
        "projects.sample_data.remove.v1",
        "load or remove sample data",
    ),
];

#[tokio::test]
/// # Errors
///
/// Returns a catalog, fixture, request or JSON error.
///
/// Fails if a tool argument has no description, if search's description does not
/// list exactly the newest version of each shipped operation, or if execute's
/// description leaves out a shipped write operation, its confirmation or its
/// retry rule.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn tool_descriptions_cover_every_argument_and_shipped_write() -> TestResult<()> {
    let bytes = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/catalog/operations.json"
    ))?;
    let catalog: Value = serde_json::from_slice(&bytes)?;
    let fixture = Fixture::with_catalog(bytes).await?;
    let (_, result) = fixture.request("tools/list", json!({}), TOKEN).await?;
    let text = |pointer: &str| {
        result
            .pointer(pointer)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let arguments: Vec<(&String, &Value)> = result
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .ok_or_else(|| io::Error::other("missing tool inventory"))?
        .iter()
        .filter_map(|tool| {
            tool.pointer("/inputSchema/properties")
                .and_then(Value::as_object)
        })
        .flatten()
        .collect();
    ensure_eq!(arguments.len(), 8);
    let undescribed: Vec<&String> = arguments
        .into_iter()
        .filter(|&(_, schema)| {
            schema
                .get("description")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
        })
        .map(|(name, _)| name)
        .collect();
    ensure!(undescribed.is_empty(), "{undescribed:?}");
    let search = text("/result/tools/0/description");
    ensure!(search.contains("call it before execute to get an operation's exact name"));
    ensure!(search.contains("Skip it when this conversation already holds both."));
    ensure!(search.contains("lists write operations even when this connection cannot run"));
    let listed = search
        .rsplit_once("Operations, newest version of each: ")
        .and_then(|(_, list)| list.strip_suffix('.'))
        .ok_or_else(|| io::Error::other("missing operation list"))?;
    let mut newest = alloc::collections::BTreeMap::new();
    for id in catalog
        .get("operations")
        .and_then(Value::as_array)
        .ok_or_else(|| io::Error::other("missing operations"))?
        .iter()
        .filter_map(|operation| operation.get("id").and_then(Value::as_str))
    {
        let (family, version) = id
            .rsplit_once(".v")
            .and_then(|(family, version)| Some((family, version.parse::<u64>().ok()?)))
            .ok_or_else(|| io::Error::other(format!("unversioned {id}")))?;
        let entry = newest.entry(family).or_insert((version, id));
        *entry = (*entry).max((version, id));
    }
    let expected: Vec<&str> = newest.into_values().map(|(_, id)| id).collect();
    ensure_eq!(listed.split(", ").collect::<Vec<_>>(), expected);
    ensure!(text("/result/tools/0/inputSchema/properties/limit/description").contains("1 to 10"));
    let execute = text("/result/tools/1/description");
    ensure!(
        execute.starts_with("Run one LogBrew operation that search returned, and return its data.\nWhen: call search first")
    );
    let writes: Vec<&str> = catalog
        .get("operations")
        .and_then(Value::as_array)
        .ok_or_else(|| io::Error::other("missing operations"))?
        .iter()
        .filter(|operation| operation.pointer("/info/permission") == Some(&json!("write")))
        .filter_map(|operation| operation.get("id").and_then(Value::as_str))
        .collect();
    ensure_eq!(writes, WRITE_WORDS.map(|(id, _)| id));
    for (id, words) in WRITE_WORDS {
        ensure!(execute.contains(words), "{id}");
    }
    for rule in [
        "need the write scope, which a project read key never has",
        "archiving, key revocation and sample-data removal change nothing until a second call",
        "A create repeats safely only with the same idempotency_key",
        "each test event call sends a new event",
        "a message that says how to fix the call",
        "reads only the projects approved for it",
        "leave project_id out to read all of them",
        "ask the user to reconnect LogBrew and allow changes",
    ] {
        ensure!(execute.contains(rule), "{rule}");
    }
    Ok(())
}

/// # Errors
///
/// Returns an error if the tools/list inventory is absent or is not an array.
///
/// Fails if the inventory differs from the ordered search and execute tools.
fn assert_inventory(method: &str, result: &Value) -> TestResult<()> {
    if method == "tools/list" {
        let tools = result
            .pointer("/result/tools")
            .and_then(Value::as_array)
            .ok_or_else(|| io::Error::other("missing tool inventory"))?;
        ensure_eq!(tools.len(), 2);
        ensure_eq!(
            tools.first().and_then(|tool| tool.get("name")),
            Some(&json!("search"))
        );
        ensure_eq!(
            tools.get(1).and_then(|tool| tool.get("name")),
            Some(&json!("execute"))
        );
        for (tool, title) in tools
            .iter()
            .zip(["Search LogBrew Operations", "Run a LogBrew Operation"])
        {
            ensure_eq!(tool.get("title"), Some(&json!(title)));
            ensure_eq!(
                tool.get("annotations"),
                Some(
                    &json!({"title":title,"readOnlyHint":true,"destructiveHint":false,
                    "openWorldHint":false})
                )
            );
        }
    }
    Ok(())
}

/// # Errors
///
/// Returns a listener, fixture, runtime, request, HTTP, JSON or drain error.
///
/// # Panics
///
/// Panics if method errors change HTTP version, cache or private error contracts,
/// start execution, or prevent a subsequent valid execution.
async fn wire(http2: bool) -> TestResult<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let authority = format!("localhost:{}", address.port());
    let fixture = Fixture::for_resource(format!("https://{authority}/mcp")).await?;
    let mut running = Running::at(listener, fixture.router().clone(), &authority).await?;
    let (client, version) = if http2 {
        (running.http2_client()?, Version::HTTP_2)
    } else {
        (running.http1_client(), Version::HTTP_11)
    };
    let id: Value = serde_json::from_str("184467440737095516160")?;
    let mut cases = vec![(
        PRIVATE_METHOD,
        json!({}),
        -32_601_i32,
        StatusCode::NOT_FOUND,
    )];
    cases.extend(
        malformed()
            .into_iter()
            .map(|(method, params)| (method, params, -32_602_i32, StatusCode::OK)),
    );
    for (method, params, code, expected) in cases {
        let request = packet(method, params, &id).await?;
        let response = send(&client, &running, &authority, request).await?;
        assert_eq!(response.version(), version);
        assert_eq!(
            response.headers().get("Cache-Control"),
            Some(&HeaderValue::from_static("no-store"))
        );
        let status = response.status();
        let bytes = response.bytes().await?;
        assert_error(status, expected, &bytes, &id, code)?;
        assert_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
    }
    for field in [
        "io.modelcontextprotocol/protocolVersion",
        "io.modelcontextprotocol/clientCapabilities",
    ] {
        let request = incomplete_metadata_packet(field, &id).await?;
        let response = send(&client, &running, &authority, request).await?;
        assert_eq!(response.version(), version);
        let status = response.status();
        let bytes = response.bytes().await?;
        assert_error(status, StatusCode::BAD_REQUEST, &bytes, &id, -32602)?;
        assert_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
    }
    let request = packet(
        "tools/call",
        json!({"name":"execute","arguments":{"operation":"logs.read.v1","input":{}}}),
        &json!(1_i32),
    )
    .await?;
    let response = send(&client, &running, &authority, request).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.version(), version);
    let result: Value = response.json().await?;
    assert_eq!(
        result.pointer("/result/structuredContent/data/count"),
        Some(&json!(3_i32))
    );
    assert_eq!(fixture.state().calls().load(Ordering::SeqCst), 1);
    running.stop().cancel();
    running.wait().await
}

/// # Errors
///
/// Returns an authority-header, body-read or HTTP request error.
async fn send(
    client: &reqwest::Client,
    running: &Running,
    authority: &str,
    request: Request<Body>,
) -> TestResult<reqwest::Response> {
    let (mut parts, body) = request.into_parts();
    drop(
        parts
            .headers
            .insert("Host", HeaderValue::from_str(authority)?),
    );
    Ok(client
        .post(format!(
            "https://localhost:{}/mcp",
            running.address().port()
        ))
        .headers(parts.headers)
        .body(to_bytes(body, 4096).await?)
        .send()
        .await?)
}

#[tokio::test]
/// # Errors
///
/// Returns a TLS HTTP/1 fixture, exchange, response-contract or drain error.
///
/// # Panics
///
/// Panics if HTTP/1 method-error privacy, ID correlation or execution recovery fails.
async fn tls_http1_method_errors_are_private_and_execution_recovers() -> TestResult<()> {
    wire(false).await
}

#[tokio::test]
/// # Errors
///
/// Returns a TLS HTTP/2 fixture, exchange, response-contract or drain error.
///
/// # Panics
///
/// Panics if HTTP/2 method-error privacy, ID correlation or execution recovery fails.
async fn tls_http2_method_errors_are_private_and_execution_recovers() -> TestResult<()> {
    wire(true).await
}
