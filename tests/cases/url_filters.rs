//! URL toolset and read-only filtering (`?toolsets=...`, `?readonly=true|1`, `/readonly`).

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

/// Multi-toolset synthetic catalog with read and write operations across `issues`,
/// `logs`, and `projects`, sharing a compact `{count}` output contract.
///
/// # Errors
/// Returns a JSON serialization error for the synthetic catalog.
fn multi_toolset_catalog() -> TestResult<Vec<u8>> {
    let read_op = |id: &str, summary: &str| {
        json!({
            "id": id,
            "info": {
                "summary": summary,
                "permission": "read",
                "documentation": "https://docs.example/operations",
                "stability": "stable",
                "cost": "one read",
                "safety": "read_only"
            },
            "input_schema": {"type": "object", "additionalProperties": false},
            "output_schema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["count"],
                "properties": {"count": {"type": "integer"}}
            }
        })
    };
    let write_op = |id: &str, summary: &str, title: &str| {
        json!({
            "id": id,
            "info": {
                "summary": summary,
                "permission": "write",
                "documentation": "https://docs.example/operations",
                "stability": "stable",
                "cost": "one write",
                "safety": "write",
                "title": title,
                "hints": {
                    "readOnlyHint": false,
                    "destructiveHint": false,
                    "idempotentHint": true
                }
            },
            "input_schema": {"type": "object", "additionalProperties": false},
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
            read_op("issues.list.v1", "List issues"),
            write_op("issues.resolve.v1", "Resolve an issue", "Resolve an Issue"),
            read_op("logs.list.v1", "List logs"),
            read_op("projects.list.v1", "List projects"),
            write_op("projects.create.v1", "Create a project", "Create a Project"),
        ]
    }))?)
}

/// Send one MCP JSON-RPC request to a specific URI, with or without a bearer token.
///
/// # Errors
/// Returns a request construction, router, body-read, or JSON error.
async fn send(
    fixture: &Fixture,
    uri: &str,
    method: &str,
    params: Value,
    authenticated: bool,
) -> TestResult<(StatusCode, Value, Vec<u8>, Option<HeaderValue>)> {
    let mut request: Request<Body> = request_message(1, method, params, TOKEN)?;
    *request.uri_mut() = uri.parse()?;
    if !authenticated {
        drop(request.headers_mut().remove(header::AUTHORIZATION));
    }
    let response = fixture.router().clone().oneshot(request).await?;
    let status = response.status();
    let cache_control = response.headers().get(header::CACHE_CONTROL).cloned();
    let bytes = to_bytes(response.into_body(), 5 << 20).await?.to_vec();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Ok((status, body, bytes, cache_control))
}

/// Listed tool names returned by `tools/list` on the given URI.
///
/// # Errors
/// Returns a request or response decoding error.
async fn listed_tools(
    fixture: &Fixture,
    uri: &str,
    authenticated: bool,
) -> TestResult<Vec<String>> {
    let (status, body, _, _) = send(fixture, uri, "tools/list", json!({}), authenticated).await?;
    ensure!(status == StatusCode::OK, "{uri}: {status}: {body}");
    Ok(body
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .ok_or("tools")?
        .iter()
        .filter_map(|tool| tool.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect())
}

/// Operation IDs returned by a single `search` call on the given URI.
///
/// # Errors
/// Returns a request or response decoding error.
async fn search_ids(fixture: &Fixture, uri: &str, arguments: Value) -> TestResult<Vec<String>> {
    let (status, body, _, _) = send(
        fixture,
        uri,
        "tools/call",
        json!({"name": "search", "arguments": arguments}),
        true,
    )
    .await?;
    ensure!(status == StatusCode::OK, "{uri}: {status}: {body}");
    ensure!(
        body.pointer("/result/structuredContent/error") == Some(&Value::Null),
        "{uri}: {body}"
    );
    Ok(body
        .pointer("/result/structuredContent/data/operations")
        .and_then(Value::as_array)
        .ok_or("operations")?
        .iter()
        .filter_map(|op| op.get("id").and_then(Value::as_str).map(str::to_owned))
        .collect())
}

#[tokio::test]
/// # Errors
///
/// Returns a fixture, request, or assertion error if default unfiltered `/mcp`
/// changes behavior, or if `?readonly=true`, `?readonly=1`, or `/mcp/readonly`
/// fail to hide write tools, filter `search`, or block write execution in-band
/// without contacting upstream.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn readonly_query_and_path_block_writes_in_band_while_preserving_default_endpoint()
-> TestResult<()> {
    let fixture = Fixture::with_catalog(multi_toolset_catalog()?).await?;
    fixture.grant("read write")?;

    ensure_eq!(
        listed_tools(&fixture, "/mcp", true).await?,
        vec![
            "issues_list",
            "issues_resolve",
            "logs_list",
            "projects_create",
            "projects_list",
        ]
    );
    let (default_write_status, default_write, _, _) = send(
        &fixture,
        "/mcp",
        "tools/call",
        json!({"name": "execute", "arguments": {"operation": "issues.resolve.v1", "input": {}}}),
        true,
    )
    .await?;
    ensure_eq!(default_write_status, StatusCode::OK);
    ensure_eq!(
        default_write.pointer("/result/structuredContent/data/count"),
        Some(&json!(3_i32))
    );
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 1);

    for uri in ["/mcp?readonly=true", "/mcp?readonly=1", "/mcp/readonly"] {
        for authenticated in [false, true] {
            ensure_eq!(
                (
                    uri,
                    authenticated,
                    listed_tools(&fixture, uri, authenticated).await?
                ),
                (
                    uri,
                    authenticated,
                    vec![
                        "issues_list".to_owned(),
                        "logs_list".to_owned(),
                        "projects_list".to_owned(),
                    ]
                )
            );
        }
        ensure_eq!(
            (uri, search_ids(&fixture, uri, json!({})).await?),
            (
                uri,
                vec![
                    "issues.list.v1".to_owned(),
                    "logs.list.v1".to_owned(),
                    "projects.list.v1".to_owned(),
                ]
            )
        );
        let (contract_status, contract, _, _) = send(
            &fixture,
            uri,
            "tools/call",
            json!({"name": "search", "arguments": {"operation": "issues.resolve.v1"}}),
            true,
        )
        .await?;
        ensure_eq!((uri, contract_status), (uri, StatusCode::OK));
        ensure_eq!(
            (
                uri,
                contract.pointer("/result/structuredContent/error/code")
            ),
            (uri, Some(&json!("unknown_operation")))
        );

        let before = fixture.state().calls().load(Ordering::SeqCst);
        for scope in ["read write", "read"] {
            fixture.grant(scope)?;
            for call in [
                json!({"name": "execute", "arguments": {"operation": "issues.resolve.v1", "input": {}}}),
                json!({"name": "issues_resolve", "arguments": {}}),
            ] {
                let (status, reply, _, _) = send(&fixture, uri, "tools/call", call, true).await?;
                ensure_eq!((uri, scope, status), (uri, scope, StatusCode::OK));
                ensure_eq!(
                    (uri, scope, reply.pointer("/result/isError")),
                    (uri, scope, Some(&json!(true)))
                );
                ensure_eq!(
                    (uri, scope, reply.pointer("/result/structuredContent/data")),
                    (uri, scope, Some(&Value::Null))
                );
                ensure_eq!(
                    (
                        uri,
                        scope,
                        reply.pointer("/result/structuredContent/error/code")
                    ),
                    (uri, scope, Some(&json!("permission_denied")))
                );
            }
        }
        ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), before);

        fixture.grant("read write")?;
        let (read_status, read_reply, _, _) = send(
            &fixture,
            uri,
            "tools/call",
            json!({"name": "execute", "arguments": {"operation": "logs.list.v1", "input": {}}}),
            true,
        )
        .await?;
        ensure_eq!((uri, read_status), (uri, StatusCode::OK));
        ensure_eq!(
            (
                uri,
                read_reply.pointer("/result/structuredContent/data/count")
            ),
            (uri, Some(&json!(3_i32)))
        );
        ensure_eq!(
            Some(fixture.state().calls().load(Ordering::SeqCst)),
            before.checked_add(1)
        );
    }

    let mut unauth_request = request_message(1, "tools/list", json!({}), TOKEN)?;
    *unauth_request.uri_mut() = "/mcp/readonly?auth=required".parse()?;
    drop(unauth_request.headers_mut().remove(header::AUTHORIZATION));
    let unauth_response = fixture.router().clone().oneshot(unauth_request).await?;
    ensure_eq!(unauth_response.status(), StatusCode::UNAUTHORIZED);
    ensure_eq!(
        unauth_response
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .and_then(|value| value.to_str().ok()),
        Some(
            "Bearer resource_metadata=\"https://resource.example/.well-known/oauth-protected-resource/mcp/readonly\", scope=\"read\""
        )
    );
    let unauth_bytes = to_bytes(unauth_response.into_body(), 1024).await?;
    let unauth_body: Value = serde_json::from_slice(&unauth_bytes)?;
    ensure_eq!(unauth_body.get("error"), Some(&json!("unauthorized")));

    let mut query_readonly_unauth = request_message(1, "tools/list", json!({}), TOKEN)?;
    *query_readonly_unauth.uri_mut() = "/mcp?readonly=true&auth=required".parse()?;
    drop(
        query_readonly_unauth
            .headers_mut()
            .remove(header::AUTHORIZATION),
    );
    let query_readonly_response = fixture
        .router()
        .clone()
        .oneshot(query_readonly_unauth)
        .await?;
    ensure_eq!(query_readonly_response.status(), StatusCode::UNAUTHORIZED);
    ensure_eq!(
        query_readonly_response
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .and_then(|value| value.to_str().ok()),
        Some(
            "Bearer resource_metadata=\"https://resource.example/.well-known/oauth-protected-resource/mcp\", scope=\"read write\""
        )
    );
    Ok(())
}

#[tokio::test]
/// # Errors
///
/// Returns a fixture, request, or assertion error if `?toolsets=...` fails to
/// scope `tools/list`, `search`, and `execute` (including URL-encoded commas,
/// combination with `readonly`, and interaction with OAuth `write` scope).
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn toolsets_query_scopes_tools_list_search_and_execute() -> TestResult<()> {
    let fixture = Fixture::with_catalog(multi_toolset_catalog()?).await?;
    fixture.grant("read write")?;

    for uri in ["/mcp?toolsets=issues,logs", "/mcp?toolsets=issues%2Clogs"] {
        ensure_eq!(
            (uri, listed_tools(&fixture, uri, false).await?),
            (
                uri,
                vec![
                    "issues_list".to_owned(),
                    "issues_resolve".to_owned(),
                    "logs_list".to_owned(),
                ]
            )
        );
        ensure_eq!(
            (uri, search_ids(&fixture, uri, json!({})).await?),
            (
                uri,
                vec![
                    "issues.list.v1".to_owned(),
                    "issues.resolve.v1".to_owned(),
                    "logs.list.v1".to_owned(),
                ]
            )
        );
    }

    let uri = "/mcp?toolsets=issues,logs";
    let (excluded_contract_status, excluded_contract, _, _) = send(
        &fixture,
        uri,
        "tools/call",
        json!({"name": "search", "arguments": {"operation": "projects.list.v1"}}),
        true,
    )
    .await?;
    ensure_eq!(excluded_contract_status, StatusCode::OK);
    ensure_eq!(
        excluded_contract.pointer("/result/structuredContent/error/code"),
        Some(&json!("unknown_operation"))
    );

    let (allowed_status, allowed, _, _) = send(
        &fixture,
        uri,
        "tools/call",
        json!({"name": "execute", "arguments": {"operation": "issues.list.v1", "input": {}}}),
        true,
    )
    .await?;
    ensure_eq!(allowed_status, StatusCode::OK);
    ensure_eq!(
        allowed.pointer("/result/structuredContent/data/count"),
        Some(&json!(3_i32))
    );
    let (write_allowed_status, write_allowed, _, _) = send(
        &fixture,
        uri,
        "tools/call",
        json!({"name": "issues_resolve", "arguments": {}}),
        true,
    )
    .await?;
    ensure_eq!(write_allowed_status, StatusCode::OK);
    ensure_eq!(
        write_allowed.pointer("/result/structuredContent/data/count"),
        Some(&json!(3_i32))
    );
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 2);

    for call in [
        json!({"name": "execute", "arguments": {"operation": "projects.list.v1", "input": {}}}),
        json!({"name": "projects_list", "arguments": {}}),
        json!({"name": "projects_create", "arguments": {}}),
    ] {
        let (status, reply, _, _) = send(&fixture, uri, "tools/call", call, true).await?;
        ensure_eq!(status, StatusCode::OK);
        ensure_eq!(reply.pointer("/result/isError"), Some(&json!(true)));
        ensure_eq!(
            reply.pointer("/result/structuredContent/error/code"),
            Some(&json!("unknown_operation"))
        );
    }
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 2);

    fixture.grant("read")?;
    let (outside_write_status, outside_write, _, _) = send(
        &fixture,
        "/mcp?toolsets=logs",
        "tools/call",
        json!({"name": "issues_resolve", "arguments": {}}),
        true,
    )
    .await?;
    ensure_eq!(outside_write_status, StatusCode::OK);
    ensure_eq!(
        outside_write.pointer("/result/structuredContent/error/code"),
        Some(&json!("unknown_operation"))
    );
    let (inside_write_status, inside_write, _, _) = send(
        &fixture,
        "/mcp?toolsets=issues",
        "tools/call",
        json!({"name": "issues_resolve", "arguments": {}}),
        true,
    )
    .await?;
    ensure_eq!(inside_write_status, StatusCode::FORBIDDEN);
    ensure_eq!(
        inside_write.get("error"),
        Some(&json!("insufficient_scope"))
    );
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 2);

    fixture.grant("read write")?;
    for combined in [
        "/mcp?toolsets=issues,logs&readonly=true",
        "/mcp/readonly?toolsets=issues,logs",
    ] {
        ensure_eq!(
            (combined, listed_tools(&fixture, combined, true).await?),
            (
                combined,
                vec!["issues_list".to_owned(), "logs_list".to_owned()]
            )
        );
        let (status, reply, _, _) = send(
            &fixture,
            combined,
            "tools/call",
            json!({"name": "issues_resolve", "arguments": {}}),
            true,
        )
        .await?;
        ensure_eq!((combined, status), (combined, StatusCode::OK));
        ensure_eq!(
            (
                combined,
                reply.pointer("/result/structuredContent/error/code")
            ),
            (combined, Some(&json!("permission_denied")))
        );
    }
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 2);
    Ok(())
}

#[tokio::test]
/// # Errors
///
/// Returns a catalog, fixture, request, or assertion error if shipped catalog
/// toolset names fail to validate, or if invalid toolsets and malformed query
/// strings are accepted, reflect untrusted values, or start upstream work.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn shipped_catalog_toolsets_validate_and_invalid_queries_fail_closed() -> TestResult<()> {
    let bytes = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/catalog/operations.json"
    ))?;
    let fixture = Fixture::with_catalog(bytes).await?;
    fixture.grant("read write")?;

    let all_shipped = "/mcp?toolsets=actions,analytics,issues,logs,metrics,projects,releases,spans,summary,traces";
    ensure_eq!(
        listed_tools(&fixture, all_shipped, true).await?,
        listed_tools(&fixture, "/mcp", true).await?
    );

    let scoped = listed_tools(&fixture, "/mcp?toolsets=issues,logs", true).await?;
    ensure!(!scoped.is_empty());
    ensure!(
        scoped
            .iter()
            .all(|name| name.starts_with("issues_") || name.starts_with("logs_")),
        "unexpected tool in issues,logs scope: {scoped:?}"
    );
    ensure!(scoped.iter().any(|name| name == "issues_list"));
    ensure!(scoped.iter().any(|name| name == "logs_list"));

    let expected_toolsets =
        "actions, analytics, issues, logs, metrics, projects, releases, spans, summary, traces";
    let verifies_before = fixture.state().verifies().load(Ordering::SeqCst);
    let calls_before = fixture.state().calls().load(Ordering::SeqCst);
    for invalid_uri in [
        "/mcp?toolsets=invalid_group",
        "/mcp?toolsets=unknown",
        "/mcp?toolsets=issues,SYNTHETIC_UNKNOWN_TOOLSET",
        "/mcp?toolsets=",
        "/mcp?toolsets=,issues",
        "/mcp?toolsets=issues,",
        "/mcp?toolsets=issues,,logs",
        "/mcp?toolsets=ISSUES",
        "/mcp?toolsets=issues&toolsets=logs",
        "/mcp?readonly=false",
        "/mcp?readonly=0",
        "/mcp?readonly=true&readonly=1",
        "/mcp?auth=required&auth=required",
        "/mcp/readonly?",
        "/mcp/readonly?unexpected=1",
    ] {
        let (status, body, raw, cache_control) =
            send(&fixture, invalid_uri, "tools/list", json!({}), true).await?;
        ensure_eq!(
            (invalid_uri, status),
            (invalid_uri, StatusCode::BAD_REQUEST)
        );
        ensure_eq!(
            (invalid_uri, body.get("error")),
            (invalid_uri, Some(&json!("invalid_request")))
        );
        ensure!(
            body.get("message")
                .and_then(Value::as_str)
                .is_some_and(|text| !text.is_empty()),
            "{invalid_uri}"
        );
        ensure!(
            body.get("next")
                .and_then(Value::as_str)
                .is_some_and(|text| text.contains(expected_toolsets)),
            "{invalid_uri}: {body}"
        );
        ensure_eq!(
            (
                invalid_uri,
                cache_control.as_ref().map(HeaderValue::as_bytes)
            ),
            (invalid_uri, Some(b"no-store".as_slice()))
        );
        ensure!(
            !String::from_utf8_lossy(&raw).contains("SYNTHETIC_UNKNOWN_TOOLSET")
                && !String::from_utf8_lossy(&raw).contains("invalid_group"),
            "{invalid_uri}"
        );
    }
    ensure_eq!(
        fixture.state().verifies().load(Ordering::SeqCst),
        verifies_before
    );
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), calls_before);
    Ok(())
}
