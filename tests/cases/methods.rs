//! Method errors preserve request IDs without returning rejected method values.

use core::sync::atomic::Ordering;
use std::io;

use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use super::http::{Fixture, TOKEN, request_message};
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
        ("tools/call", json!({"name":"execute","arguments":null})),
        (
            "tools/call",
            json!({"name":["SYNTHETIC_PRIVATE_NAME"],"arguments":{}}),
        ),
        (
            "tools/call",
            json!({"arguments":{"secret":"SYNTHETIC_PRIVATE_VALUE"}}),
        ),
        (
            "tools/call",
            json!({"name":"execute","inputResponses":"SYNTHETIC_PRIVATE_RESPONSES"}),
        ),
        (
            "tools/call",
            json!({"name":"execute","inputResponses":null}),
        ),
        (
            "tools/call",
            json!({"name":"execute","requestState":["SYNTHETIC_PRIVATE_STATE"]}),
        ),
        ("tools/call", json!({"name":"execute","requestState":null})),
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
    let large_id: Value = serde_json::from_str("184467440737095516160")?;
    let response = fixture
        .router()
        .clone()
        .oneshot(
            packet(
                "tools/call",
                json!({"name":"execute","arguments":"SYNTHETIC_PRIVATE_LARGE_ID"}),
                &large_id,
            )
            .await?,
        )
        .await?;
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 4096).await?;
    assert_error(status, StatusCode::OK, &bytes, &large_id, -32602)?;
    for (version, payload, expected) in [
        (
            "2026-07-28",
            json!({"jsonrpc":"2.0","id":2_i32,"method":"tools/call","params":"SYNTHETIC_PRIVATE_PARAMS"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "2026-07-28",
            json!({"jsonrpc":"2.0","id":2_i32,"method":"tools/call","params":{"name":"execute","_meta":"SYNTHETIC_PRIVATE_META"}}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "2025-11-25",
            json!({"jsonrpc":"2.0","id":2_i32,"method":"tools/call","params":{"name":"execute","arguments":"SYNTHETIC_PRIVATE_LEGACY"}}),
            StatusCode::OK,
        ),
    ] {
        let request = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("Host", "resource.example")
            .header("Authorization", format!("Bearer {TOKEN}"))
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .header("MCP-Protocol-Version", version)
            .header("Mcp-Method", "tools/call")
            .header("Mcp-Name", "execute")
            .body(Body::from(payload.to_string()))?;
        let response = fixture.router().clone().oneshot(request).await?;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 4096).await?;
        assert_error(status, expected, &bytes, &json!(2_i32), -32602)?;
    }
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
/// # Errors
///
/// Returns a fixture, request, router, body-read or error-contract failure.
///
/// Fails if malformed `initialize` requests return `-32601` instead of `-32602`,
/// echo private parameters, or if valid `initialize` handshakes regress.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn malformed_initialize_returns_invalid_params_without_breaking_valid_handshake()
-> TestResult<()> {
    let fixture = Fixture::new().await?;
    let post = |token: Option<&str>, payload: &Value| -> TestResult<Request<Body>> {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("Host", "resource.example")
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream");
        if let Some(token) = token {
            builder = builder.header("Authorization", format!("Bearer {token}"));
        }
        Ok(builder.body(Body::from(payload.to_string()))?)
    };

    for (id, payload) in [
        (
            json!(6_i32),
            json!({"jsonrpc":"2.0","id":6_i32,"method":"initialize"}),
        ),
        (
            json!(7_i32),
            json!({"jsonrpc":"2.0","id":7_i32,"method":"initialize","params":{}}),
        ),
        (
            json!(8_i32),
            json!({
                "jsonrpc": "2.0",
                "id": 8_i32,
                "method": "initialize",
                "params": {
                    "protocolVersion": 123_i32,
                    "capabilities": {},
                    "clientInfo": {"name": "SYNTHETIC_PRIVATE_CLIENT", "version": "1"}
                }
            }),
        ),
        (
            json!(9_i32),
            json!({
                "jsonrpc": "2.0",
                "id": 9_i32,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": "SYNTHETIC_PRIVATE_CLIENT"
                }
            }),
        ),
    ] {
        for token in [None, Some(TOKEN)] {
            let response = fixture
                .router()
                .clone()
                .oneshot(post(token, &payload)?)
                .await?;
            let status = response.status();
            let bytes = to_bytes(response.into_body(), 4096).await?;
            assert_error(status, StatusCode::OK, &bytes, &id, -32_602_i32)?;
        }
    }

    for version in ["2025-06-18", "2025-11-25"] {
        let valid = json!({
            "jsonrpc": "2.0",
            "id": 10_i32,
            "method": "initialize",
            "params": {
                "protocolVersion": version,
                "capabilities": {},
                "clientInfo": {"name": "synthetic-client", "version": "1"}
            }
        });
        let response = fixture
            .router()
            .clone()
            .oneshot(post(None, &valid)?)
            .await?;
        ensure_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 0x8000).await?;
        let reply: Value = serde_json::from_slice(&bytes)?;
        ensure_eq!(reply.get("id"), Some(&json!(10_i32)));
        ensure!(reply.get("error").is_none());
        ensure_eq!(
            reply.pointer("/result/protocolVersion"),
            Some(&json!(version))
        );
        ensure!(reply.pointer("/result/capabilities/tools").is_some());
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
    ensure_eq!(fixture.state().verifies().load(Ordering::SeqCst), 2);
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
/// # Errors
///
/// Returns a catalog, fixture, request, HTTP or JSON error.
///
/// Fails if a catalog with write operations leaves execute read-only, changes
/// search's read-only annotations, or stops listing only the newest version of
/// each operation family in search's description.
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
    for (destructive, operations, expected_newest) in [
        (
            false,
            vec![operation("issues.resolve.v1", false)],
            "issues.resolve.v1",
        ),
        (
            true,
            vec![
                operation("issues.resolve.v1", false),
                operation("issues.resolve.v2", false),
                operation("projects.delete.v1", true),
            ],
            "issues.resolve.v2, projects.delete.v1",
        ),
    ] {
        let artifact = serde_json::to_vec(&json!({"format_version":1_u8,"operations":operations}))?;
        let fixture = Fixture::with_catalog(artifact).await?;
        let search = fixture.compatibility_tool("search")?;
        ensure_eq!(
            search.get("annotations"),
            Some(
                &json!({"title":"Search LogBrew Operations","readOnlyHint":true,
                "destructiveHint":false,"idempotentHint":true,"openWorldHint":false})
            )
        );
        let listed = search
            .get("description")
            .and_then(Value::as_str)
            .and_then(|text| text.rsplit_once("Operations, newest version of each: "))
            .and_then(|(_, list)| list.strip_suffix('.'));
        ensure_eq!(listed, Some(expected_newest));
        ensure_eq!(
            fixture.compatibility_tool("execute")?.get("annotations"),
            Some(
                &json!({"title":"Run a LogBrew Operation","readOnlyHint":false,
                "destructiveHint":destructive,"idempotentHint":false,"openWorldHint":false})
            )
        );
    }
    Ok(())
}

/// # Errors
///
/// Returns an error if the tools/list inventory is absent or is not an array.
///
/// Fails if the inventory differs from the one read tool of the fixture operation.
fn assert_inventory(method: &str, result: &Value) -> TestResult<()> {
    if method == "tools/list" {
        let tools = result
            .pointer("/result/tools")
            .and_then(Value::as_array)
            .ok_or_else(|| io::Error::other("missing tool inventory"))?;
        ensure_eq!(tools.len(), 1);
        let tool = tools
            .first()
            .ok_or_else(|| io::Error::other("missing tool"))?;
        ensure_eq!(tool.get("name"), Some(&json!("logs_read")));
        ensure_eq!(
            tool.get("annotations"),
            Some(
                &json!({"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false})
            )
        );
    } else {
        ensure_eq!(
            result.pointer("/result/supportedVersions"),
            Some(&json!(["2026-07-28", "2025-11-25", "2025-06-18"]))
        );
        ensure_eq!(
            result.pointer("/result/capabilities"),
            Some(
                &json!({"extensions":{"io.modelcontextprotocol/skills":{}},"prompts":{},"resources":{},"tools":{}})
            )
        );
    }
    Ok(())
}
