//! Authenticate the normal Linux executable with process-local platform trust.

#[path = "authenticated_backend.rs"]
mod backend;

#[path = "authenticated_cancellation.rs"]
mod cancellation;

#[path = "authenticated_deadline.rs"]
mod deadline;

#[path = "authenticated_multiplexed.rs"]
mod multiplexed;

#[path = "authenticated_sdk.rs"]
mod sdk;

#[path = "authenticated_tenant_backend.rs"]
mod tenant_backend;

#[path = "authenticated_tenants.rs"]
mod tenants;

use core::time::Duration;
use std::{fs, io};

use serde_json::{Value, json};

use super::{Fixture, Process, TestResult};
use crate::checks::{ensure, ensure_eq};

/// # Errors
///
/// Returns a configuration file, JSON or missing-authority-field error.
fn configure(fixture: &Fixture, endpoint: &str) -> TestResult<()> {
    let mut config: Value = serde_json::from_slice(&fs::read(&fixture.config)?)?;
    for (field, suffix) in [
        ("issuer", ""),
        ("introspection_endpoint", "/introspect"),
        ("execution_endpoint", "/execute"),
    ] {
        *config
            .get_mut(field)
            .ok_or_else(|| io::Error::other("missing authority field"))? =
            json!(format!("{endpoint}{suffix}"));
    }
    fs::write(&fixture.config, serde_json::to_vec(&config)?)?;
    Ok(())
}

/// # Errors
///
/// Returns a fixture certificate or HTTP client construction error.
fn client(fixture: &Fixture, http2: bool) -> TestResult<reqwest::Client> {
    client_with_timeout(fixture, http2, Duration::from_secs(3))
}

/// # Errors
///
/// Returns a fixture certificate or HTTP client construction error.
fn client_with_timeout(
    fixture: &Fixture,
    http2: bool,
    request_timeout: Duration,
) -> TestResult<reqwest::Client> {
    let builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(0)
        .timeout(request_timeout)
        .add_root_certificate(reqwest::Certificate::from_pem(
            fixture.certificate.as_bytes(),
        )?);
    Ok(if http2 {
        builder.http2_prior_knowledge()
    } else {
        builder.http1_only()
    }
    .build()?)
}

/// # Errors
///
/// Returns a request, parameters, body-read or response decoding error.
///
/// # Panics
///
/// Panics if response transport, cache policy, session isolation, rejection body
/// or private-field redaction changes.
async fn request(
    http: &reqwest::Client,
    resource: &str,
    method: &str,
    params: Value,
    http2: bool,
) -> TestResult<(reqwest::StatusCode, Value)> {
    request_with_token(http, resource, method, params, http2, backend::TOKEN).await
}

/// # Errors
///
/// Returns a request, parameters, body-read or response decoding error.
///
/// # Panics
///
/// Panics if response transport, cache policy, session isolation, rejection body
/// or private-field redaction changes.
async fn request_with_token(
    http: &reqwest::Client,
    resource: &str,
    method: &str,
    params: Value,
    http2: bool,
    token: &str,
) -> TestResult<(reqwest::StatusCode, Value)> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let response = http
        .post(resource)
        .bearer_auth(token)
        .header("Accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2026-07-28")
        .header("Mcp-Method", method)
        .header("Mcp-Name", name)
        .json(&message(method, params)?)
        .send()
        .await?;
    assert_eq!(
        response.version(),
        if http2 {
            reqwest::Version::HTTP_2
        } else {
            reqwest::Version::HTTP_11
        }
    );
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.bytes().await?;
    Ok((status, decode_response(status, &headers, &bytes)?))
}

/// # Errors
///
/// Returns an error if request parameters are not a JSON object.
fn message(method: &str, mut params: Value) -> TestResult<Value> {
    drop(
        params
            .as_object_mut()
            .ok_or_else(|| io::Error::other("expected parameters"))?
            .insert(
                "_meta".to_owned(),
                json!({
            "io.modelcontextprotocol/protocolVersion":"2026-07-28",
            "io.modelcontextprotocol/clientInfo":{"name":"synthetic","version":"1"},
            "io.modelcontextprotocol/clientCapabilities":{}}),
            ),
    );
    Ok(json!({"jsonrpc":"2.0","id":1_i32,"method":method,"params":params}))
}

/// # Errors
///
/// Returns a JSON parsing error for a response that requires a JSON body.
///
/// Fails if cache policy, session isolation, authentication challenge, rejection
/// body or private-field redaction changes.
fn decode_response(
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
    bytes: &[u8],
) -> TestResult<Value> {
    ensure_eq!(
        headers
            .get("Cache-Control")
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    ensure!(!headers.contains_key("Mcp-Session-Id"));
    if status == reqwest::StatusCode::UNAUTHORIZED {
        ensure!(
            headers
                .get("WWW-Authenticate")
                .and_then(|value| value.to_str().ok())
                .is_some_and(|challenge| challenge.contains("error=\"invalid_token\""))
        );
    }
    let value = if status == reqwest::StatusCode::UNAUTHORIZED {
        ensure_eq!(
            headers
                .get("Content-Type")
                .and_then(|value| value.to_str().ok()),
            Some("application/json")
        );
        let parsed = serde_json::from_slice::<Value>(bytes)?;
        ensure_eq!(parsed.get("error"), Some(&json!("invalid_token")));
        ensure!(
            parsed
                .get("message")
                .and_then(Value::as_str)
                .is_some_and(|text| !text.is_empty())
        );
        ensure!(
            parsed
                .get("next")
                .and_then(Value::as_str)
                .is_some_and(|text| !text.is_empty())
        );
        parsed
    } else if status == reqwest::StatusCode::SERVICE_UNAVAILABLE {
        ensure_eq!(bytes, b"authorization unavailable");
        Value::Null
    } else if status == reqwest::StatusCode::GATEWAY_TIMEOUT {
        ensure_eq!(bytes, b"request deadline exceeded");
        Value::Null
    } else {
        serde_json::from_slice::<Value>(bytes)?
    };
    ensure!(!value.to_string().contains("SYNTHETIC"));
    Ok(value)
}

/// # Errors
///
/// Returns an error if tool result fields are missing or its text has invalid JSON.
///
/// Fails if error status, structured content, text or provenance disagrees with
/// the tool result contract.
fn envelope(reply: &Value, error: Option<&str>) -> TestResult<Value> {
    let result = reply
        .get("result")
        .ok_or_else(|| io::Error::other("missing tool result"))?;
    ensure_eq!(
        result
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        error.is_some()
    );
    let value = result
        .get("structuredContent")
        .ok_or_else(|| io::Error::other("missing structured result"))?;
    ensure_eq!(value.pointer("/error/code").and_then(Value::as_str), error);
    let text = result
        .pointer("/content/0/text")
        .and_then(Value::as_str)
        .ok_or_else(|| io::Error::other("missing text result"))?;
    ensure_eq!(&serde_json::from_str::<Value>(text)?, value);
    ensure!(
        value
            .pointer("/provenance/definition_sha256")
            .and_then(Value::as_str)
            .is_some_and(|digest| digest.len() == 64)
    );
    Ok(value.clone())
}
