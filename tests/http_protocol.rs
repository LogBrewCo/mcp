//! Protocol fixtures prove HTTP contracts, not compatibility with real clients.

extern crate alloc;

#[path = "cases/admission.rs"]
mod admission;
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
#[path = "cases/telemetry.rs"]
mod telemetry;
#[path = "cases/telemetry_export.rs"]
mod telemetry_export;
#[path = "cases/transport.rs"]
mod transport;
#[path = "cases/upstream_encoding.rs"]
mod upstream_encoding;
#[path = "cases/upstream_trailers.rs"]
mod upstream_trailers;
#[path = "cases/upstream_transport.rs"]
mod upstream_transport;
#[path = "cases/write_scope.rs"]
mod write_scope;

use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use axum::{
    body::{Body, to_bytes},
    http::{HeaderMap, Request, StatusCode, header},
};
use logbrew_mcp::error::Kind;
use serde_json::{Value, json};
use tower::ServiceExt as _;

use crate::checks::{ensure, ensure_eq};
use http::{Fixture, RESOURCE, TOKEN};

type TestResult<T> = Result<T, Box<dyn core::error::Error + Send + Sync>>;

#[tokio::test]
/// # Panics
///
/// Panics if fixture setup or discovery fails, the advertised versions,
/// capabilities or completion state change, or the tool inventory changes.
async fn discovery_and_tool_inventory_are_self_contained() {
    let fixture = Fixture::new().await.expect("fixture");
    let (discovery_status, discovery_response) = fixture
        .request("server/discover", json!({}), TOKEN)
        .await
        .expect("discovery");
    assert_eq!(discovery_status, StatusCode::OK);
    assert_eq!(
        discovery_response.pointer("/result/supportedVersions"),
        Some(&json!(["2026-07-28", "2025-11-25", "2025-06-18"]))
    );
    assert_eq!(
        discovery_response.pointer("/result/capabilities"),
        Some(&json!({"tools":{}}))
    );
    assert_eq!(
        discovery_response.pointer("/result/resultType"),
        Some(&json!("complete"))
    );
    let (status, response) = fixture
        .request("tools/list", json!({}), TOKEN)
        .await
        .expect("inventory");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response.pointer("/result/ttlMs"), Some(&json!(0_i32)));
    assert_eq!(
        response.pointer("/result/cacheScope"),
        Some(&json!("private"))
    );
    assert_eq!(
        response.pointer("/result/resultType"),
        Some(&json!("complete"))
    );
    let tools = response
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .expect("tool inventory");
    let names: Vec<_> = tools
        .iter()
        .filter_map(|tool| tool.get("name").and_then(Value::as_str))
        .collect();
    assert_eq!(names, ["logs_read"]);
    assert_eq!(fixture.state().verifies().load(Ordering::SeqCst), 2);
}

#[tokio::test]
/// # Panics
///
/// Panics if setup or execution fails, content forms disagree, or revocation
/// does not reject the next request without another execution.
async fn execution_carries_verified_identity_and_rechecks_revocation() {
    let fixture = Fixture::new().await.expect("fixture");
    let arguments = json!({"name":"execute","arguments":{"operation":"logs.read.v1","input":{}}});
    let (status, response) = fixture
        .request("tools/call", arguments.clone(), TOKEN)
        .await
        .expect("execution");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        response.pointer("/result/structuredContent/data/count"),
        Some(&json!(3_i32))
    );
    assert_eq!(
        response.pointer("/result/structuredContent/error"),
        Some(&Value::Null)
    );
    let text = response
        .pointer("/result/content/0/text")
        .and_then(Value::as_str)
        .expect("text content");
    assert_eq!(
        serde_json::from_str::<Value>(text).expect("structured text"),
        response
            .pointer("/result/structuredContent")
            .expect("structured content")
            .clone()
    );
    fixture.state().active().store(false, Ordering::SeqCst);
    let (revoked_status, _) = fixture
        .request("tools/call", arguments, TOKEN)
        .await
        .expect("revocation");
    assert_eq!(revoked_status, StatusCode::UNAUTHORIZED);
    assert_eq!(fixture.state().calls().load(Ordering::SeqCst), 1);
}

#[tokio::test]
/// # Panics
///
/// Panics if setup or a request fails, invalid operations or inputs reach
/// execution, error classification changes, or the private marker is returned.
async fn invalid_operations_and_inputs_never_reach_execution() {
    let fixture = Fixture::new().await.expect("fixture");
    for (operation, input, expected) in [
        ("unknown.read.v1", json!({}), "unknown_operation"),
        (
            "logs.read.v1",
            json!({"token":"SYNTHETIC_PRIVATE_MARKER"}),
            "invalid_input",
        ),
    ] {
        let (status, response) = fixture
            .request(
                "tools/call",
                json!({"name":"execute",
            "arguments":{"operation":operation,"input":input}}),
                TOKEN,
            )
            .await
            .expect("invalid operation");
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            response.pointer("/result/structuredContent/error/code"),
            Some(&json!(expected))
        );
        assert_eq!(
            response.pointer("/result/structuredContent/data"),
            Some(&Value::Null)
        );
        assert!(!response.to_string().contains("SYNTHETIC_PRIVATE_MARKER"));
    }
    assert_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
}

#[tokio::test]
/// # Panics
///
/// Panics if setup or request construction fails, host, origin or credential
/// rejection changes, or a rejected request starts upstream work.
async fn host_origin_and_credential_boundaries_reject_before_introspection() {
    let fixture = Fixture::new().await.expect("fixture");
    for (host, origins, authorization, expected) in [
        ("foreign.example", vec![], vec![], StatusCode::FORBIDDEN),
        (
            "resource.example",
            vec!["https://foreign.example"],
            vec![],
            StatusCode::FORBIDDEN,
        ),
        (
            "resource.example",
            vec!["null"],
            vec![],
            StatusCode::FORBIDDEN,
        ),
        (
            "resource.example",
            vec!["https://resource.example", "https://resource.example"],
            vec![],
            StatusCode::FORBIDDEN,
        ),
        ("resource.example", vec![], vec![], StatusCode::UNAUTHORIZED),
        (
            "resource.example",
            vec![],
            vec!["Bearer synthetic", "Bearer synthetic"],
            StatusCode::BAD_REQUEST,
        ),
        (
            "resource.example",
            vec![],
            vec!["Bearer synthetic,other"],
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let request = boundary_request(host, &origins, &authorization).expect("request");
        let response = fixture
            .router()
            .clone()
            .oneshot(request)
            .await
            .expect("boundary response");
        assert_auth_boundary(&response, expected).expect("boundary response");
    }
    let request = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("Host", "resource.example")
        .header("Sec-Fetch-Site", "cross-site")
        .header("Authorization", format!("Bearer {TOKEN}"))
        .body(Body::from("{}"))
        .expect("cross-site request");
    let response = fixture
        .router()
        .clone()
        .oneshot(request)
        .await
        .expect("cross-site response");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(fixture.state().verifies().load(Ordering::SeqCst), 0);
    assert_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
}

#[tokio::test]
/// # Panics
///
/// Panics if setup or metadata requests fail, the public metadata contract or
/// supported method changes, or metadata starts credential introspection.
async fn metadata_is_public_and_has_an_explicit_read_only_method() {
    let fixture = Fixture::new().await.expect("fixture");
    for (method, path, expected) in [
        (
            "GET",
            "/.well-known/oauth-protected-resource/mcp",
            StatusCode::OK,
        ),
        (
            "POST",
            "/.well-known/oauth-protected-resource/mcp",
            StatusCode::METHOD_NOT_ALLOWED,
        ),
        (
            "GET",
            "/.well-known/oauth-protected-resource/mcp?private=synthetic",
            StatusCode::METHOD_NOT_ALLOWED,
        ),
    ] {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("Host", "resource.example")
            .body(Body::empty())
            .expect("metadata request");
        let response = fixture
            .router()
            .clone()
            .oneshot(request)
            .await
            .expect("metadata response");
        assert_resource_metadata(response, expected)
            .await
            .expect("metadata response");
    }
    assert_eq!(fixture.state().verifies().load(Ordering::SeqCst), 0);
}

#[tokio::test]
/// # Panics
///
/// Panics if setup or execution fails, ordinary object keys lose their meaning,
/// or the request does not execute exactly once.
async fn operation_object_keys_keep_their_meaning_through_the_sdk() {
    let fixture = Fixture::new().await.expect("fixture");
    let arguments = json!({"name":"execute","arguments":{"operation":"logs.read.v1","input":{
        "context":{"$serde_json::private::Number":"123","context":"preserved"}}}});
    let (status, response) = fixture
        .request("tools/call", arguments, TOKEN)
        .await
        .expect("operation request");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        response.pointer("/result/structuredContent/data/count"),
        Some(&json!(3_i32))
    );
    assert_eq!(fixture.state().calls().load(Ordering::SeqCst), 1);
}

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
/// Panics if setup or inventory fails, a tool has no output contract, or its
/// contract accepts inconsistent or unbounded metadata.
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
    for tool in tools {
        assert_output_contract(tool).expect("output contract");
    }
}

/// # Errors
///
/// Returns the request builder error for an invalid supplied host, origin or
/// authorization header.
fn boundary_request(
    host: &str,
    origins: &[&str],
    authorization: &[&str],
) -> TestResult<Request<Body>> {
    let mut request = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("Host", host);
    for origin in origins {
        request = request.header("Origin", *origin);
    }
    for value in authorization {
        request = request.header("Authorization", *value);
    }
    Ok(request.body(Body::from("{}"))?)
}

/// # Errors
///
/// Returns an error if the cache policy or required authentication challenge is
/// missing, or the challenge is not valid header text.
///
/// Fails if the status, cache policy or resource metadata challenge differs
/// from the expected authentication rejection.
fn assert_auth_boundary(
    response: &axum::response::Response,
    expected: StatusCode,
) -> TestResult<()> {
    ensure_eq!(response.status(), expected);
    ensure_eq!(
        response
            .headers()
            .get("Cache-Control")
            .ok_or("cache policy")?,
        "no-store"
    );
    if expected == StatusCode::UNAUTHORIZED {
        ensure!(
            response
                .headers()
                .get("WWW-Authenticate")
                .ok_or("metadata challenge")?
                .to_str()?
                .contains("/.well-known/oauth-protected-resource/mcp")
        );
    }
    Ok(())
}

/// # Errors
///
/// Returns a body-read, size-limit or JSON error while reading successful
/// resource metadata.
///
/// # Panics
///
/// Panics if the status, resource identifier or bearer method differs from the
/// expected metadata contract.
async fn assert_resource_metadata(
    response: axum::response::Response,
    expected: StatusCode,
) -> TestResult<()> {
    assert_eq!(response.status(), expected);
    if expected == StatusCode::OK {
        let bytes = to_bytes(response.into_body(), 4096).await?;
        let metadata: Value = serde_json::from_slice(&bytes)?;
        assert_eq!(metadata.get("resource"), Some(&json!(RESOURCE)));
        assert_eq!(
            metadata.get("bearer_methods_supported"),
            Some(&json!(["header"]))
        );
    }
    Ok(())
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
