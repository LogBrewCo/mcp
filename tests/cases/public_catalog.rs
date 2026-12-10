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

/// Send one request without the `Authorization` field.
///
/// # Errors
/// Returns a request construction, router or bounded response-body read error.
async fn anonymous(
    fixture: &Fixture,
    mut request: Request<Body>,
) -> TestResult<(StatusCode, Option<HeaderValue>, Value)> {
    drop(request.headers_mut().remove(header::AUTHORIZATION));
    let response = fixture.router().clone().oneshot(request).await?;
    let status = response.status();
    let challenge = response.headers().get(header::WWW_AUTHENTICATE).cloned();
    let bytes = to_bytes(response.into_body(), 5 << 20).await?;
    Ok((
        status,
        challenge,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    ))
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
    let (status, challenge, tools) = anonymous(
        &fixture,
        request_message(1, "tools/list", json!({}), TOKEN)?,
    )
    .await?;
    ensure!(status == StatusCode::OK, "{status}: {tools}");
    ensure!(challenge.is_none());
    ensure!(
        tools
            .pointer("/result/tools")
            .and_then(Value::as_array)
            .is_some_and(|items| !items.is_empty())
    );
    ensure_eq!(tools.get("result"), listed.get("result"));
    let (discover_status, _, discovery) = anonymous(
        &fixture,
        request_message(2, "server/discover", json!({}), TOKEN)?,
    )
    .await?;
    ensure!(
        discover_status == StatusCode::OK,
        "{discover_status}: {discovery}"
    );
    ensure_eq!(
        discovery.pointer("/result/capabilities"),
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
        let (status, challenge, _) = anonymous(&fixture, request).await?;
        ensure!(status == StatusCode::UNAUTHORIZED, "{label}: {status}");
        ensure!(
            challenge.as_ref().map(HeaderValue::as_bytes) == Some(CHALLENGE.as_bytes()),
            "{label}: {challenge:?}"
        );
    }
    ensure_eq!(fixture.state().verifies().load(Ordering::SeqCst), verifies);
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
    Ok(())
}
