//! Protocol fixtures prove HTTP contracts, not compatibility with real clients.

extern crate alloc;

#[path = "cases/admission.rs"]
mod admission;
#[path = "cases/apps.rs"]
mod apps;
#[path = "cases/authority.rs"]
mod authority;
#[path = "cases/authority_wire.rs"]
mod authority_wire;
#[path = "cases/authorization.rs"]
mod authorization;
#[path = "cases/bearer.rs"]
mod bearer;
#[path = "support/checks.rs"]
mod checks;
#[path = "cases/clients.rs"]
mod clients;
#[path = "support/count.rs"]
mod count;
#[path = "cases/crawlers.rs"]
mod crawlers;
#[path = "cases/events.rs"]
mod events;
#[path = "cases/headers.rs"]
mod headers;
#[path = "support/hpack.rs"]
mod hpack;
#[path = "support/http.rs"]
mod http;
#[path = "cases/http2.rs"]
mod http2;
#[path = "cases/http2_stalls.rs"]
mod http2_stalls;
#[path = "cases/identifiers.rs"]
mod identifiers;
#[path = "cases/legacy.rs"]
mod legacy;
#[path = "cases/lifecycle.rs"]
mod lifecycle;
#[path = "cases/methods.rs"]
mod methods;
#[path = "cases/microsoft.rs"]
mod microsoft;
#[path = "cases/notifications.rs"]
mod notifications;
#[path = "cases/operation_contract.rs"]
mod operation_contract;
#[path = "cases/operation_tools.rs"]
mod operation_tools;
#[path = "support/peer.rs"]
mod peer;
#[path = "cases/prompts.rs"]
mod prompts;
#[path = "cases/public_catalog.rs"]
mod public_catalog;
#[path = "support/race.rs"]
mod race;
#[path = "support/raw_upstream.rs"]
mod raw_upstream;
#[path = "cases/request_encoding.rs"]
mod request_encoding;
#[path = "cases/request_json.rs"]
mod request_json;
#[path = "cases/resources.rs"]
mod resources;
#[path = "support/runtime.rs"]
mod runtime;
#[path = "cases/scope_grants.rs"]
mod scope_grants;
#[path = "cases/scopes.rs"]
mod scopes;
#[path = "cases/search_contract.rs"]
mod search_contract;
#[path = "cases/skills.rs"]
mod skills;
#[path = "cases/telemetry.rs"]
mod telemetry;
#[path = "cases/telemetry_export.rs"]
mod telemetry_export;
#[path = "cases/traceparent.rs"]
mod traceparent;
#[path = "cases/transport.rs"]
mod transport;
#[path = "cases/upstream_encoding.rs"]
mod upstream_encoding;
#[path = "cases/upstream_trailers.rs"]
mod upstream_trailers;
#[path = "cases/upstream_transport.rs"]
mod upstream_transport;
#[path = "cases/url_filters.rs"]
mod url_filters;
#[path = "cases/write_scope.rs"]
mod write_scope;

use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use axum::http::{HeaderMap, StatusCode, header};
use logbrew_mcp::error::Kind;
use serde_json::{Value, json};

use crate::checks::ensure;
use http::{Fixture, TOKEN};

type TestResult<T> = Result<T, Box<dyn core::error::Error + Send + Sync>>;

#[tokio::test]
/// # Panics
///
/// Panics if setup, reply construction or execution fails, content forms
/// disagree, or exact output limits and execution counts change.
async fn maximum_output_survives_both_content_forms_and_one_more_byte_is_rejected() {
    let fixture = Fixture::new().await.expect("fixture");
    let empty = json!({"blob":"","count":3_i32}).to_string();
    let arguments = json!({"name":"execute","arguments":{"operation":"logs.read.v1","input":{}}});
    for size in [logbrew_mcp::OUTPUT_BYTES, logbrew_mcp::OUTPUT_BYTES + 1] {
        let blob = "x".repeat(size - empty.len());
        let body = json!({"blob":blob,"count":3_i32}).to_string();
        assert_eq!(body.len(), size);
        fixture
            .reply(StatusCode::OK, body, HeaderMap::new())
            .expect("bounded reply");
        let (status, response) = fixture
            .request("tools/call", arguments.clone(), TOKEN)
            .await
            .expect("execution");
        assert_eq!(status, StatusCode::OK);
        let content = response
            .pointer("/result/structuredContent")
            .expect("structured result");
        let text = response
            .pointer("/result/content/0/text")
            .and_then(Value::as_str)
            .expect("text result");
        assert_eq!(
            &logbrew_mcp::json::object(text.as_bytes(), logbrew_mcp::ENVELOPE_BYTES)
                .expect("bounded text"),
            content
        );
        http::assert_output_budget(content, size).expect("output budget");
    }
    assert_eq!(fixture.state().calls().load(Ordering::SeqCst), 2);
}

#[tokio::test]
/// # Panics
///
/// Panics if setup or execution fails, invalid output has the wrong error, or
/// rejected data or the private marker is returned.
async fn invalid_upstream_json_and_output_contracts_return_no_rejected_data() {
    let fixture = Fixture::new().await.expect("fixture");
    for body in [
        "{\"count\":\"SYNTHETIC_PRIVATE_MARKER\"}",
        "{\"count\":3,\"count\":4,\"marker\":\"SYNTHETIC_PRIVATE_MARKER\"}",
    ] {
        fixture
            .reply(StatusCode::OK, body.to_owned(), HeaderMap::new())
            .expect("invalid reply");
        let (_, response) = fixture
            .request(
                "tools/call",
                json!({"name":"execute",
            "arguments":{"operation":"logs.read.v1","input":{}}}),
                TOKEN,
            )
            .await
            .expect("execution");
        assert_eq!(
            response.pointer("/result/structuredContent/error/code"),
            Some(&json!("invalid_output"))
        );
        assert_eq!(
            response.pointer("/result/structuredContent/data"),
            Some(&Value::Null)
        );
        assert!(!response.to_string().contains("SYNTHETIC_PRIVATE_MARKER"));
    }
}

#[tokio::test]
/// # Panics
///
/// Panics if setup or execution fails, error and retry metadata changes, an
/// operation is retried, or the upstream private marker is returned.
async fn upstream_errors_have_stable_retry_advice_and_are_not_retried() {
    let fixture = Fixture::new().await.expect("fixture");
    for (status, delay, code, expected) in [
        (
            StatusCode::TOO_MANY_REQUESTS,
            "0",
            "throttled",
            json!(0_i32),
        ),
        (
            StatusCode::TOO_MANY_REQUESTS,
            "2",
            "throttled",
            json!(2_000_i32),
        ),
        (
            StatusCode::TOO_MANY_REQUESTS,
            "invalid",
            "throttled",
            Value::Null,
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "2147483648",
            "unavailable",
            Value::Null,
        ),
        (StatusCode::FORBIDDEN, "2", "permission_denied", Value::Null),
    ] {
        let before = fixture.state().calls().load(Ordering::SeqCst);
        let mut headers = HeaderMap::new();
        drop(headers.insert(header::RETRY_AFTER, delay.parse().expect("retry header")));
        fixture
            .reply(status, "SYNTHETIC_PRIVATE_MARKER".to_owned(), headers)
            .expect("error reply");
        let (_, response) = fixture
            .request(
                "tools/call",
                json!({"name":"execute",
            "arguments":{"operation":"logs.read.v1","input":{}}}),
                TOKEN,
            )
            .await
            .expect("execution");
        assert_eq!(
            response.pointer("/result/structuredContent/error/code"),
            Some(&json!(code))
        );
        assert_eq!(
            response.pointer("/result/structuredContent/error/retry_after_ms"),
            Some(&expected)
        );
        let message = response
            .pointer("/result/structuredContent/error/message")
            .and_then(Value::as_str)
            .unwrap_or_default();
        assert!(!message.is_empty(), "{code} has no recovery text");
        assert!(
            code != "permission_denied" || message.contains("Call the projects_list tool"),
            "{message}"
        );
        assert!(!response.to_string().contains("SYNTHETIC_PRIVATE_MARKER"));
        assert_eq!(fixture.state().calls().load(Ordering::SeqCst), before + 1);
    }
}

#[tokio::test]
/// # Panics
///
/// Panics if setup or inventory fails, a compatibility or listed operation tool
/// lacks a valid output contract, or the shared contract accepts inconsistent
/// or unbounded metadata.
async fn advertised_output_contract_rejects_inconsistent_or_unbounded_metadata() {
    let fixture = Fixture::new().await.expect("fixture");
    let (_, response) = fixture
        .request("tools/list", json!({}), TOKEN)
        .await
        .expect("inventory");
    let tools = response
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .expect("tools");
    assert!(!tools.is_empty());
    for tool in tools {
        let schema = tool.get("outputSchema").expect("operation outputSchema");
        let validator = jsonschema::validator_for(schema).expect("valid outputSchema");
        let provenance = json!({"definition_sha256":"a".repeat(64)});
        assert!(validator.is_valid(&json!({"data":{},"error":null,"provenance":provenance})));
        assert!(
            validator
                .is_valid(&json!({"data":null,"error":{"code":"invalid_input"},"provenance":null}))
        );
        assert!(!validator.is_valid(&json!({"data":"invalid","error":null,"provenance":null})));
        assert!(!validator.is_valid(&json!({"data":{}})));
    }
    for name in ["search", "execute"] {
        let tool = fixture
            .compatibility_tool(name)
            .expect("compatibility tool");
        assert_output_contract(&tool).expect("output contract");
    }
}

/// # Errors
///
/// Returns an error if the output schema is missing or cannot be compiled.
///
/// Fails if the schema rejects valid envelopes or accepts inconsistent data,
/// provenance, errors or retry metadata.
fn assert_output_contract(tool: &Value) -> TestResult<()> {
    let schema = tool.get("outputSchema").ok_or("output contract")?;
    let validator = jsonschema::validator_for(schema)?;
    let provenance = json!({"definition_sha256":"a".repeat(64)});
    ensure!(validator.is_valid(&json!({"data":{},"error":null,"provenance":provenance})));
    let error = json!({"code":"invalid_input","next_action":"review_input_contract",
        "message":Kind::InvalidInput.message(),"retry_after_ms":null});
    ensure!(validator.is_valid(&json!({"data":null,"error":error,"provenance":null})));
    let named = |fields: Value| {
        json!({"data":null,"provenance":null,"error":{"code":"invalid_input",
            "next_action":"review_input_contract","message":Kind::InvalidInput.message(),
            "retry_after_ms":null,"fields":fields}})
    };
    ensure!(validator.is_valid(&named(json!([
        {"field":"/project_id","problem":"unknown_field"}
    ]))));
    for fields in [json!([]), json!([{"field":"/a","problem":"misspelled"}])] {
        ensure!(!validator.is_valid(&named(fields)));
    }
    for invalid in [
        json!({"data":{},"error":error,"provenance":provenance}),
        json!({"data":null,"error":null,"provenance":provenance}),
        json!({"data":{},"error":null,"provenance":{"definition_sha256":"bad"}}),
        json!({"data":null,"error":{"code":"invalid_input","next_action":"retry","retry_after_ms":-1_i32},"provenance":null}),
        json!({"data":null,"error":{"code":"invalid_input","next_action":"review_input_contract","retry_after_ms":null},"provenance":null}),
    ] {
        ensure!(!validator.is_valid(&invalid));
    }
    Ok(())
}

#[tokio::test]
/// # Panics
///
/// Panics if setup fails, execution does not reach the backend, disconnection
/// fails to cancel upstream work, or the operation runs more than once.
async fn disconnect_cancels_pending_upstream_execution_without_retrying_it() {
    let fixture = Arc::new(Fixture::new().await.expect("fixture"));
    fixture.state().pause().store(true, Ordering::SeqCst);
    let running_fixture = Arc::clone(&fixture);
    let request = tokio::spawn(async move {
        running_fixture
            .request(
                "tools/call",
                json!({"name":"execute",
            "arguments":{"operation":"logs.read.v1","input":{}}}),
                TOKEN,
            )
            .await
    });
    runtime::wait_executions(&fixture, 1, core::time::Duration::from_secs(2))
        .await
        .expect("execution reached backend");
    request.abort();
    assert!(
        request
            .await
            .expect_err("request disconnected")
            .is_cancelled()
    );
    runtime::wait_executions(&fixture, 0, core::time::Duration::from_secs(2))
        .await
        .expect("upstream request cancelled");
    assert_eq!(fixture.state().calls().load(Ordering::SeqCst), 1);
}

#[tokio::test]
/// # Panics
///
/// Panics if fixture or header setup fails, execution fails, or oversized
/// upstream headers are accepted or returned to the caller.
async fn oversized_upstream_headers_are_rejected_on_success_and_error_statuses() {
    let fixture = Fixture::new().await.expect("fixture");
    for status in [StatusCode::OK, StatusCode::FORBIDDEN] {
        let mut headers = HeaderMap::new();
        drop(headers.insert(
            "x-synthetic-large",
            "x".repeat(17 << 10).parse().expect("oversized header"),
        ));
        fixture
            .reply(status, "{\"count\":3}".to_owned(), headers)
            .expect("header reply");
        let (_, response) = fixture
            .request(
                "tools/call",
                json!({"name":"execute",
            "arguments":{"operation":"logs.read.v1","input":{}}}),
                TOKEN,
            )
            .await
            .expect("execution");
        assert_eq!(
            response.pointer("/result/structuredContent/error/code"),
            Some(&json!("unavailable"))
        );
        assert_eq!(
            response.pointer("/result/structuredContent/data"),
            Some(&Value::Null)
        );
        assert!(!response.to_string().contains("x-synthetic-large"));
    }
}
