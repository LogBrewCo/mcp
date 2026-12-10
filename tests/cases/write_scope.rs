//! Operations that change data run only with the separately granted `write` scope.

use core::sync::atomic::Ordering;

use axum::{body::to_bytes, http::StatusCode};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use super::http::{Fixture, TOKEN, request_message};

type TestResult<T> = Result<T, Box<dyn core::error::Error + Send + Sync>>;

const METADATA: &str = "https://resource.example/.well-known/oauth-protected-resource/mcp";
const WRITE_CHALLENGE: &str = "Bearer error=\"insufficient_scope\", scope=\"read write\", \
     resource_metadata=\"https://resource.example/.well-known/oauth-protected-resource/mcp\", \
     error_description=\"This operation needs the write scope.\"";

/// One `read` and one `write` operation with the same synthetic contract.
///
/// # Errors
/// Returns a JSON serialization error for the synthetic catalog.
fn catalog() -> TestResult<Vec<u8>> {
    let operation = |id: &str, info: Value| {
        let mut operation = json!({"id":id,"info":{"summary":"Synthetic operation",
            "permission":"read","documentation":"https://docs.example/operations",
            "stability":"stable","cost":"one request","safety":"read_only"},
        "input_schema":{"type":"object","additionalProperties":false},
        "output_schema":{"type":"object","additionalProperties":false,"required":["count"],
            "properties":{"count":{"type":"integer"}}}});
        if let (Some(target), Some(changes)) = (
            operation.get_mut("info").and_then(Value::as_object_mut),
            info.as_object(),
        ) {
            target.extend(changes.clone());
        }
        operation
    };
    Ok(serde_json::to_vec(
        &json!({"format_version":1_i32,"operations":[
            operation("logs.read.v1", json!({})),
            operation("issues.update.v1", json!({"permission":"write","safety":"write",
                "title":"Update an Issue","hints":{"readOnlyHint":false,
                "destructiveHint":false,"idempotentHint":true}})),
        ]}),
    )?)
}

fn execute(operation: &str) -> Value {
    json!({"name":"execute","arguments":{"operation":operation,"input":{}}})
}

#[tokio::test]
/// # Panics
///
/// Panics if a token without `write` runs a write operation, reaches the API,
/// gets a challenge other than the MCP runtime insufficient-scope form, or
/// loses its read access or operation discovery.
async fn write_operations_need_the_write_scope_and_reads_do_not() {
    let fixture = Fixture::with_catalog(catalog().expect("catalog"))
        .await
        .expect("fixture");
    for scope in ["read", "read extra:scope", "read WRITE", "read writer"] {
        fixture.grant(scope).expect("grant");
        let calls = fixture.state().calls().load(Ordering::SeqCst);
        let response = fixture
            .router()
            .clone()
            .oneshot(
                request_message(1, "tools/call", execute("issues.update.v1"), TOKEN)
                    .expect("request"),
            )
            .await
            .expect("scope challenge");
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{scope}");
        let challenges: Vec<_> = response
            .headers()
            .get_all("WWW-Authenticate")
            .iter()
            .collect();
        assert_eq!(challenges, [WRITE_CHALLENGE]);
        assert_eq!(
            response.headers().get("Cache-Control").expect("cache"),
            "no-store"
        );
        assert_eq!(
            response
                .headers()
                .get("Content-Type")
                .expect("content type"),
            "application/json"
        );
        let body = to_bytes(response.into_body(), 1024).await.expect("body");
        let parsed: Value = serde_json::from_slice(&body).expect("JSON denial");
        assert_eq!(parsed.get("error"), Some(&json!("insufficient_scope")));
        assert!(
            parsed
                .get("message")
                .and_then(Value::as_str)
                .is_some_and(|text| !text.is_empty())
        );
        assert!(
            parsed
                .get("next")
                .and_then(Value::as_str)
                .is_some_and(|text| !text.is_empty())
        );
        assert_eq!(fixture.state().calls().load(Ordering::SeqCst), calls);
        let (read_status, read) = fixture
            .request("tools/call", execute("logs.read.v1"), TOKEN)
            .await
            .expect("read execution");
        assert_eq!(read_status, StatusCode::OK);
        assert_eq!(
            read.pointer("/result/structuredContent/data/count"),
            Some(&json!(3_i32))
        );
        let (search_status, contract) = fixture
            .request(
                "tools/call",
                json!({"name":"search","arguments":{"operation":"issues.update.v1"}}),
                TOKEN,
            )
            .await
            .expect("write discovery");
        assert_eq!(search_status, StatusCode::OK);
        assert_eq!(
            contract.pointer("/result/structuredContent/data/info/permission"),
            Some(&json!("write"))
        );
    }
    assert_eq!(fixture.state().calls().load(Ordering::SeqCst), 4);
    assert_eq!(fixture.state().verifies().load(Ordering::SeqCst), 12);
}

#[tokio::test]
/// # Panics
///
/// Panics if a token with `read` and `write` cannot run both operations, or a
/// token with `write` but not `read` is accepted.
async fn read_and_write_grant_runs_both_operations_and_write_alone_is_refused() {
    let fixture = Fixture::with_catalog(catalog().expect("catalog"))
        .await
        .expect("fixture");
    for (scope, operation) in [
        ("read write", "issues.update.v1"),
        ("read write", "logs.read.v1"),
        ("write read", "issues.update.v1"),
        ("extra:scope write read", "issues.update.v1"),
    ] {
        fixture.grant(scope).expect("grant");
        let (status, result) = fixture
            .request("tools/call", execute(operation), TOKEN)
            .await
            .expect("execution");
        assert_eq!(status, StatusCode::OK, "{scope} {operation}");
        assert_eq!(
            result.pointer("/result/structuredContent/data/count"),
            Some(&json!(3_i32))
        );
    }
    assert_eq!(fixture.state().calls().load(Ordering::SeqCst), 4);
    fixture.grant("write").expect("grant");
    let response = fixture
        .router()
        .clone()
        .oneshot(
            request_message(1, "tools/call", execute("issues.update.v1"), TOKEN).expect("request"),
        )
        .await
        .expect("read scope challenge");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response
            .headers()
            .get("WWW-Authenticate")
            .expect("challenge"),
        format!(
            "Bearer resource_metadata=\"{METADATA}\", scope=\"read write\", error=\"insufficient_scope\""
        )
        .as_str()
    );
    assert_eq!(fixture.state().calls().load(Ordering::SeqCst), 4);
}

#[tokio::test]
/// # Panics
///
/// Panics if a write operation's own tool runs, or reaches the API, without
/// the `write` scope, or is refused differently from `execute` with that
/// operation, or does not run with `read` and `write`.
async fn write_operation_tool_is_refused_like_execute_without_the_write_scope() {
    let fixture = Fixture::with_catalog(catalog().expect("catalog"))
        .await
        .expect("fixture");
    fixture.grant("read").expect("grant");
    let mut refusals = Vec::new();
    for call in [
        execute("issues.update.v1"),
        json!({"name":"issues_update","arguments":{}}),
    ] {
        let response = fixture
            .router()
            .clone()
            .oneshot(request_message(1, "tools/call", call, TOKEN).expect("request"))
            .await
            .expect("scope challenge");
        let status = response.status();
        let challenges: Vec<_> = response
            .headers()
            .get_all("WWW-Authenticate")
            .iter()
            .cloned()
            .collect();
        let body = to_bytes(response.into_body(), 1024).await.expect("body");
        refusals.push((status, challenges, body));
    }
    assert_eq!(refusals.first(), refusals.get(1));
    let refusal = refusals.first().expect("refusal");
    assert_eq!(refusal.0, StatusCode::FORBIDDEN);
    assert_eq!(refusal.1.as_slice(), [WRITE_CHALLENGE]);
    let parsed: Value = serde_json::from_slice(&refusal.2).expect("JSON denial");
    assert_eq!(parsed.get("error"), Some(&json!("insufficient_scope")));
    assert!(
        parsed
            .get("message")
            .and_then(Value::as_str)
            .is_some_and(|text| !text.is_empty())
    );
    assert!(
        parsed
            .get("next")
            .and_then(Value::as_str)
            .is_some_and(|text| !text.is_empty())
    );
    assert_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
    fixture.grant("read write").expect("grant");
    let (write_status, result) = fixture
        .request(
            "tools/call",
            json!({"name":"issues_update","arguments":{}}),
            TOKEN,
        )
        .await
        .expect("write tool");
    assert_eq!(write_status, StatusCode::OK);
    assert_eq!(
        result.pointer("/result/structuredContent/data/count"),
        Some(&json!(3_i32))
    );
    assert_eq!(fixture.state().calls().load(Ordering::SeqCst), 1);
}

/// The tool names that `tools/list` returns for the granted token.
///
/// # Errors
/// Returns a request, router or response error.
async fn listed(fixture: &Fixture) -> TestResult<Vec<String>> {
    let (status, list) = fixture.request("tools/list", json!({}), TOKEN).await?;
    if status != StatusCode::OK {
        return Err(format!("{status}: {list}").into());
    }
    Ok(list
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .ok_or("tool list")?
        .iter()
        .filter_map(|tool| tool.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect())
}

#[tokio::test]
/// # Panics
///
/// Panics if a token without `write` is offered a tool that changes data, or a
/// token with `write` does not see every tool.
async fn tool_list_offers_write_tools_only_to_tokens_that_can_run_them() {
    let fixture = Fixture::with_catalog(catalog().expect("catalog"))
        .await
        .expect("fixture");
    fixture.grant("read").expect("grant");
    assert_eq!(listed(&fixture).await.expect("read list"), ["logs_read"]);
    fixture.grant("read write").expect("grant");
    let all = ["issues_update", "logs_read"];
    assert_eq!(listed(&fixture).await.expect("write list"), all);
    assert_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
}
