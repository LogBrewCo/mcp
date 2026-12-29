//! Without a token, a client sees the public tool catalog. Every tool call
//! still needs a verified OAuth token.

use core::sync::atomic::Ordering;

use axum::{
    body::{Body, to_bytes},
    http::{HeaderValue, Request, StatusCode, header},
};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use super::http::{Fixture, TOKEN, request_message};
use crate::checks::{ensure, ensure_eq};

type TestResult<T> = Result<T, Box<dyn core::error::Error + Send + Sync>>;

const CHALLENGE: &str = "Bearer resource_metadata=\"https://resource.example/.well-known/oauth-protected-resource/mcp\", scope=\"read write\"";

struct AnonymousReply {
    status: StatusCode,
    challenge: Option<HeaderValue>,
    content_type: Option<HeaderValue>,
    cache_control: Option<HeaderValue>,
    body: Value,
}

/// Send one request without the `Authorization` field.
///
/// # Errors
/// Returns a request construction, router or bounded response-body read error.
async fn anonymous(fixture: &Fixture, mut request: Request<Body>) -> TestResult<AnonymousReply> {
    drop(request.headers_mut().remove(header::AUTHORIZATION));
    let response = fixture.router().clone().oneshot(request).await?;
    let status = response.status();
    let challenge = response.headers().get(header::WWW_AUTHENTICATE).cloned();
    let content_type = response.headers().get(header::CONTENT_TYPE).cloned();
    let cache_control = response.headers().get(header::CACHE_CONTROL).cloned();
    let bytes = to_bytes(response.into_body(), 5 << 20).await?;
    Ok(AnonymousReply {
        status,
        challenge,
        content_type,
        cache_control,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    })
}

#[tokio::test]
/// # Errors
///
/// Returns an error if a client without a token cannot discover the server or
/// list the same tools as a client signed in with `read` and `write`, or if
/// either request starts introspection or an API call.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn anonymous_clients_discover_and_list_the_signed_in_catalog() -> TestResult<()> {
    let fixture = Fixture::new().await?;
    fixture.grant("read write")?;
    let (signed_in, listed) = fixture.request("tools/list", json!({}), TOKEN).await?;
    ensure_eq!(signed_in, StatusCode::OK);
    let verifies = fixture.state().verifies().load(Ordering::SeqCst);
    let reply = anonymous(
        &fixture,
        request_message(1, "tools/list", json!({}), TOKEN)?,
    )
    .await?;
    ensure!(
        reply.status == StatusCode::OK,
        "{}: {}",
        reply.status,
        reply.body
    );
    ensure!(reply.challenge.is_none());
    ensure_eq!(
        reply.cache_control.as_ref().map(HeaderValue::as_bytes),
        Some(b"no-store".as_slice())
    );
    ensure!(
        reply
            .body
            .pointer("/result/tools")
            .and_then(Value::as_array)
            .is_some_and(|items| !items.is_empty())
    );
    ensure_eq!(reply.body.get("result"), listed.get("result"));
    let discovery = anonymous(
        &fixture,
        request_message(2, "server/discover", json!({}), TOKEN)?,
    )
    .await?;
    ensure!(
        discovery.status == StatusCode::OK,
        "{}: {}",
        discovery.status,
        discovery.body
    );
    ensure_eq!(
        discovery.cache_control.as_ref().map(HeaderValue::as_bytes),
        Some(b"no-store".as_slice())
    );
    ensure_eq!(
        discovery.body.pointer("/result/capabilities"),
        Some(
            &json!({"extensions":{"io.modelcontextprotocol/skills":{}},"prompts":{},"resources":{},"tools":{}})
        )
    );
    ensure_eq!(fixture.state().verifies().load(Ordering::SeqCst), verifies);
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
/// # Errors
///
/// Returns an error if a protected request or non-POST request without a token
/// gets anything but the OAuth challenge, or if one of them starts
/// introspection or an API call.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn anonymous_tool_calls_and_other_requests_get_the_oauth_challenge() -> TestResult<()> {
    let fixture = Fixture::new().await?;
    let (_, listed) = fixture.request("tools/list", json!({}), TOKEN).await?;
    let verifies = fixture.state().verifies().load(Ordering::SeqCst);
    let mut names: Vec<String> = listed
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .map_or_default(|items| {
            items
                .iter()
                .filter_map(|tool| tool.get("name").and_then(Value::as_str))
                .map(str::to_owned)
                .collect()
        });
    ensure!(!names.is_empty());
    names.extend(["search".to_owned(), "execute".to_owned()]);
    let mut requests = Vec::new();
    for name in &names {
        requests.push(request_message(
            3,
            "tools/call",
            json!({"name":name,"arguments":{"operation":"logs.read.v1","input":{}}}),
            TOKEN,
        )?);
    }
    for method in [
        "notifications/cancelled",
        "events/poll",
        "events/subscribe",
        "events/unsubscribe",
        "events/stream",
    ] {
        requests.push(request_message(4, method, json!({}), TOKEN)?);
    }
    for method in ["GET", "DELETE"] {
        requests.push(
            Request::builder()
                .method(method)
                .uri("/mcp")
                .header("Host", "resource.example")
                .header("Accept", "application/json, text/event-stream")
                .body(Body::empty())?,
        );
    }
    for request in requests {
        let label = format!(
            "{} {:?}",
            request.method(),
            request.headers().get("Mcp-Name")
        );
        let reply = anonymous(&fixture, request).await?;
        ensure!(
            reply.status == StatusCode::UNAUTHORIZED,
            "{label}: {}",
            reply.status
        );
        ensure!(
            reply.challenge.as_ref().map(HeaderValue::as_bytes) == Some(CHALLENGE.as_bytes()),
            "{label}: {:?}",
            reply.challenge
        );
        ensure_eq!(
            reply.content_type.as_ref().map(HeaderValue::as_bytes),
            Some(b"application/json".as_slice())
        );
        ensure_eq!(
            reply.cache_control.as_ref().map(HeaderValue::as_bytes),
            Some(b"no-store".as_slice())
        );
        ensure_eq!(reply.body.get("error"), Some(&json!("unauthorized")));
        ensure!(
            has_text(&reply.body, "message") && has_text(&reply.body, "next"),
            "{label}: {}",
            reply.body
        );
    }
    ensure_eq!(fixture.state().verifies().load(Ordering::SeqCst), verifies);
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
/// # Errors
///
/// Returns an error if unauthenticated JSON-RPC syntax errors, invalid request
/// objects, unknown methods, `ping`, or `prompts/list` fail to return compliant
/// JSON-RPC 2.0 responses or trigger introspection/API calls.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn anonymous_jsonrpc_errors_ping_and_prompts_follow_protocol() -> TestResult<()> {
    let fixture = Fixture::new().await?;
    let post_raw = |body: &'static str| -> Result<Request<Body>, axum::http::Error> {
        Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("Host", "resource.example")
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .body(Body::from(body))
    };

    for (body, expected_code, expected_id) in [
        ("not json", -32_700_i32, Value::Null),
        ("{invalid json", -32_700_i32, Value::Null),
        ("{}", -32_600_i32, Value::Null),
        ("[]", -32_600_i32, Value::Null),
        (r#"{"jsonrpc":"2.0","id":2}"#, -32_600_i32, json!(2_i32)),
        (
            r#"{"jsonrpc":"1.0","id":3,"method":"tools/call"}"#,
            -32_600_i32,
            json!(3_i32),
        ),
    ] {
        let reply = anonymous(&fixture, post_raw(body)?).await?;
        ensure_eq!(reply.status, StatusCode::BAD_REQUEST);
        ensure!(reply.challenge.is_none());
        ensure_eq!(reply.body.get("jsonrpc"), Some(&json!("2.0")));
        ensure_eq!(reply.body.get("id"), Some(&expected_id));
        ensure_eq!(
            reply.body.pointer("/error/code"),
            Some(&json!(expected_code))
        );
        ensure!(reply.body.get("result").is_none());
    }

    let unknown_v2 = anonymous(
        &fixture,
        request_message(4, "SYNTHETIC_PRIVATE_METHOD", json!({}), TOKEN)?,
    )
    .await?;
    ensure_eq!(unknown_v2.status, StatusCode::NOT_FOUND);
    ensure!(unknown_v2.challenge.is_none());
    ensure_eq!(unknown_v2.body.get("id"), Some(&json!(4_u32)));
    ensure_eq!(
        unknown_v2.body.pointer("/error/code"),
        Some(&json!(-32_601_i32))
    );
    ensure!(!unknown_v2.body.to_string().contains("SYNTHETIC_PRIVATE_"));

    let unknown_bare = anonymous(
        &fixture,
        post_raw(r#"{"jsonrpc":"2.0","id":5,"method":"nonexistent/method"}"#)?,
    )
    .await?;
    ensure_eq!(unknown_bare.status, StatusCode::OK);
    ensure!(unknown_bare.challenge.is_none());
    ensure_eq!(unknown_bare.body.get("id"), Some(&json!(5_u32)));
    ensure_eq!(
        unknown_bare.body.pointer("/error/code"),
        Some(&json!(-32_601_i32))
    );

    let ping = anonymous(
        &fixture,
        post_raw(r#"{"jsonrpc":"2.0","id":6,"method":"ping","params":{}}"#)?,
    )
    .await?;
    ensure_eq!(ping.status, StatusCode::OK);
    ensure!(ping.challenge.is_none());
    ensure_eq!(ping.body.get("id"), Some(&json!(6_u32)));
    ensure_eq!(ping.body.get("result"), Some(&json!({})));

    let prompts = anonymous(
        &fixture,
        request_message(7, "prompts/list", json!({}), TOKEN)?,
    )
    .await?;
    ensure_eq!(prompts.status, StatusCode::OK);
    ensure!(prompts.challenge.is_none());
    ensure!(
        prompts
            .body
            .pointer("/result/prompts")
            .and_then(Value::as_array)
            .is_some_and(|items| !items.is_empty())
    );

    ensure_eq!(fixture.state().verifies().load(Ordering::SeqCst), 0);
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
    Ok(())
}

/// Build one POST request to the supplied URI with optional bearer token and
/// legacy or current protocol headers.
///
/// # Errors
/// Returns an HTTP request construction error.
fn auth_probe_request(
    uri: &str,
    method: &str,
    token: Option<&str>,
    protocol_version: Option<&str>,
    body: &Value,
) -> Result<Request<Body>, axum::http::Error> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("Host", "resource.example")
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream");
    if let Some(version) = protocol_version {
        builder = builder.header("MCP-Protocol-Version", version);
    }
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, token);
    }
    builder.body(Body::from(body.to_string()))
}

/// Assert every unauthenticated `/mcp?auth=required` request gets the RFC 9728 challenge.
///
/// # Errors
/// Returns a request or assertion error.
async fn assert_auth_required_challenges(fixture: &Fixture, initialize: &Value) -> TestResult<()> {
    let initialized = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
    let mut requests = vec![
        auth_probe_request("/mcp?auth=required", "POST", None, None, initialize)?,
        auth_probe_request(
            "/mcp?auth=required",
            "POST",
            None,
            Some("2025-11-25"),
            &initialized,
        )?,
        Request::builder()
            .method("GET")
            .uri("/mcp?auth=required")
            .header("Host", "resource.example")
            .header("Accept", "application/json, text/event-stream")
            .body(Body::empty())?,
    ];
    for (method, params) in [
        ("server/discover", json!({})),
        ("tools/list", json!({})),
        ("resources/list", json!({})),
        ("resources/templates/list", json!({})),
        ("resources/read", json!({"uri":"ui://logbrew/issue-detail"})),
        ("prompts/list", json!({})),
        (
            "prompts/get",
            json!({"name":"investigate_slow_trace","arguments":{"trace_id":"trc_1"}}),
        ),
        ("skills/list", json!({})),
        (
            "skills/get",
            json!({"uri":"skill://debug-production/SKILL.md"}),
        ),
        (
            "tools/call",
            json!({"name":"execute","arguments":{"operation":"logs.read.v1","input":{}}}),
        ),
    ] {
        let mut request = request_message(2, method, params, TOKEN)?;
        *request.uri_mut() = "/mcp?auth=required".parse()?;
        requests.push(request);
    }
    for request in requests {
        let reply = anonymous(fixture, request).await?;
        ensure_eq!(reply.status, StatusCode::UNAUTHORIZED);
        ensure_eq!(
            reply.challenge.as_ref().map(HeaderValue::as_bytes),
            Some(CHALLENGE.as_bytes())
        );
        ensure_eq!(
            reply.content_type.as_ref().map(HeaderValue::as_bytes),
            Some(b"application/json".as_slice())
        );
        ensure_eq!(
            reply.cache_control.as_ref().map(HeaderValue::as_bytes),
            Some(b"no-store".as_slice())
        );
        ensure_eq!(reply.body.get("error"), Some(&json!("unauthorized")));
        ensure!(has_text(&reply.body, "message") && has_text(&reply.body, "next"));
    }
    ensure_eq!(fixture.state().verifies().load(Ordering::SeqCst), 0);
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
    Ok(())
}

/// Assert authenticated `initialize`, notification, and tool call work on `/mcp?auth=required`.
///
/// # Errors
/// Returns a request, router, body-read, JSON, or assertion error.
async fn assert_auth_required_bearer_flow(fixture: &Fixture, initialize: &Value) -> TestResult<()> {
    let bearer = format!("Bearer {TOKEN}");
    let init_resp = fixture
        .router()
        .clone()
        .oneshot(auth_probe_request(
            "/mcp?auth=required",
            "POST",
            Some(&bearer),
            None,
            initialize,
        )?)
        .await?;
    ensure_eq!(init_resp.status(), StatusCode::OK);
    let init_bytes = to_bytes(init_resp.into_body(), 16 << 10).await?;
    let init_json: Value = serde_json::from_slice(&init_bytes)?;
    ensure_eq!(
        init_json.pointer("/result/protocolVersion"),
        Some(&json!("2025-11-25"))
    );
    let initialized = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
    let notify_resp = fixture
        .router()
        .clone()
        .oneshot(auth_probe_request(
            "/mcp?auth=required",
            "POST",
            Some(&bearer),
            Some("2025-11-25"),
            &initialized,
        )?)
        .await?;
    ensure_eq!(notify_resp.status(), StatusCode::ACCEPTED);
    let mut call_req = request_message(
        3,
        "tools/call",
        json!({"name":"execute","arguments":{"operation":"logs.read.v1","input":{}}}),
        TOKEN,
    )?;
    *call_req.uri_mut() = "/mcp?auth=required".parse()?;
    let call_resp = fixture.router().clone().oneshot(call_req).await?;
    ensure_eq!(call_resp.status(), StatusCode::OK);
    let call_bytes = to_bytes(call_resp.into_body(), 16 << 10).await?;
    let call_json: Value = serde_json::from_slice(&call_bytes)?;
    ensure_eq!(
        call_json.pointer("/result/structuredContent/data/count"),
        Some(&json!(3_i32))
    );
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
/// # Errors
///
/// Returns an error if `/mcp?auth=required` permits any unauthenticated method,
/// alters the RFC 9728 OAuth challenge, fails valid bearer requests, or accepts
/// unsupported query parameters.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn auth_required_query_challenges_every_unauthenticated_method_and_accepts_bearer_tokens()
-> TestResult<()> {
    let fixture = Fixture::new().await?;
    let initialize = json!({"jsonrpc":"2.0","id":1_u32,"method":"initialize","params":{
        "protocolVersion":"2025-11-25","capabilities":{},
        "clientInfo":{"name":"synthetic-probe","version":"1"}}});
    assert_auth_required_challenges(&fixture, &initialize).await?;

    let metadata_response = fixture
        .router()
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/.well-known/oauth-protected-resource/mcp")
                .header("Host", "resource.example")
                .body(Body::empty())?,
        )
        .await?;
    ensure_eq!(metadata_response.status(), StatusCode::OK);
    let metadata_bytes = to_bytes(metadata_response.into_body(), 16 << 10).await?;
    let metadata: Value = serde_json::from_slice(&metadata_bytes)?;
    ensure_eq!(
        metadata.get("resource"),
        Some(&json!("https://resource.example/mcp"))
    );

    for uri in [
        "/mcp?",
        "/mcp?auth=optional",
        "/mcp?auth=required&extra=1",
        "/mcp?AUTH=required",
    ] {
        let reply = anonymous(
            &fixture,
            auth_probe_request(uri, "POST", None, None, &initialize)?,
        )
        .await?;
        ensure!(
            reply.status == StatusCode::BAD_REQUEST,
            "{uri}: {}",
            reply.status
        );
        ensure_eq!(reply.body.get("error"), Some(&json!("invalid_request")));
    }

    let malformed = fixture
        .router()
        .clone()
        .oneshot(auth_probe_request(
            "/mcp?auth=required",
            "POST",
            Some("Bearer bad token"),
            None,
            &initialize,
        )?)
        .await?;
    ensure_eq!(malformed.status(), StatusCode::BAD_REQUEST);

    fixture.state().active().store(false, Ordering::SeqCst);
    let rejected = fixture
        .router()
        .clone()
        .oneshot(auth_probe_request(
            "/mcp?auth=required",
            "POST",
            Some(&format!("Bearer {TOKEN}")),
            None,
            &initialize,
        )?)
        .await?;
    ensure_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
    ensure!(
        rejected
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.contains("error=\"invalid_token\""))
    );
    fixture.state().active().store(true, Ordering::SeqCst);

    assert_auth_required_bearer_flow(&fixture, &initialize).await
}

#[tokio::test]
/// # Errors
///
/// Returns an error if `Accept: application/json` fails on unauthenticated
/// discovery requests, bypasses auth on `tools/call`, allows incompatible
/// `Accept: text/html`, or weakens `GET` SSE `Accept` negotiation.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn anonymous_discovery_accepts_json_only_accept_header_and_rejects_incompatible_media()
-> TestResult<()> {
    let fixture = Fixture::new().await?;
    let initialize = json!({"jsonrpc":"2.0","id":1_u32,"method":"initialize","params":{
        "protocolVersion":"2025-11-25","capabilities":{},
        "clientInfo":{"name":"synthetic-probe","version":"1"}}});
    let init_req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("Host", "resource.example")
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .body(Body::from(initialize.to_string()))?;
    let init_reply = anonymous(&fixture, init_req).await?;
    ensure_eq!(init_reply.status, StatusCode::OK);
    ensure!(init_reply.challenge.is_none());
    ensure_eq!(
        init_reply.body.pointer("/result/protocolVersion"),
        Some(&json!("2025-11-25"))
    );

    for (method, pointer) in [
        ("tools/list", "/result/tools"),
        ("resources/list", "/result/resources"),
        ("prompts/list", "/result/prompts"),
        ("server/discover", "/result/capabilities"),
        ("skills/list", "/result/skills"),
    ] {
        let mut request = request_message(2, method, json!({}), TOKEN)?;
        drop(
            request
                .headers_mut()
                .insert(header::ACCEPT, HeaderValue::from_static("application/json")),
        );
        let reply = anonymous(&fixture, request).await?;
        ensure_eq!((method, reply.status), (method, StatusCode::OK));
        ensure!(reply.challenge.is_none(), "{method}");
        ensure!(reply.body.pointer(pointer).is_some(), "{method}");
    }

    let mut protected = request_message(
        3,
        "tools/call",
        json!({"name":"execute","arguments":{"operation":"logs.read.v1","input":{}}}),
        TOKEN,
    )?;
    drop(
        protected
            .headers_mut()
            .insert(header::ACCEPT, HeaderValue::from_static("application/json")),
    );
    let protected_reply = anonymous(&fixture, protected).await?;
    ensure_eq!(protected_reply.status, StatusCode::UNAUTHORIZED);
    ensure_eq!(
        protected_reply
            .challenge
            .as_ref()
            .map(HeaderValue::as_bytes),
        Some(CHALLENGE.as_bytes())
    );

    let html_req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("Host", "resource.example")
        .header("Content-Type", "application/json")
        .header("Accept", "text/html")
        .body(Body::from(initialize.to_string()))?;
    let html_reply = anonymous(&fixture, html_req).await?;
    ensure_eq!(html_reply.status, StatusCode::UNAUTHORIZED);

    let authed_html = fixture
        .router()
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("Host", "resource.example")
                .header("Authorization", format!("Bearer {TOKEN}"))
                .header("Content-Type", "application/json")
                .header("Accept", "text/html")
                .body(Body::from(initialize.to_string()))?,
        )
        .await?;
    ensure_eq!(authed_html.status(), StatusCode::NOT_ACCEPTABLE);

    let get_json = fixture
        .router()
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/mcp")
                .header("Host", "resource.example")
                .header("Authorization", format!("Bearer {TOKEN}"))
                .header("Accept", "application/json")
                .body(Body::empty())?,
        )
        .await?;
    ensure_eq!(get_json.status(), StatusCode::METHOD_NOT_ALLOWED);
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
    Ok(())
}

fn has_text(value: &Value, key: &str) -> bool {
    value
        .get(key)
        .and_then(Value::as_str)
        .is_some_and(|text| !text.is_empty())
}
