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
        Some(&json!({"resources":{},"tools":{}}))
    );
    ensure_eq!(fixture.state().verifies().load(Ordering::SeqCst), verifies);
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
/// # Errors
///
/// Returns an error if a tool call, another method, a non-POST request or a
/// malformed body without a token gets anything but the OAuth challenge, or
/// if one of them starts introspection or an API call.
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
        "ping",
        "prompts/list",
        "SYNTHETIC_PRIVATE_METHOD",
    ] {
        requests.push(request_message(4, method, json!({}), TOKEN)?);
    }
    for body in ["{}", "[]", "not json"] {
        requests.push(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("Host", "resource.example")
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .body(Body::from(body))?,
        );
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

fn has_text(value: &Value, key: &str) -> bool {
    value
        .get(key)
        .and_then(Value::as_str)
        .is_some_and(|text| !text.is_empty())
}
