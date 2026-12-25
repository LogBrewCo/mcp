//! Scope challenges guide recovery without overriding token or client validation.

use core::{sync::atomic::Ordering, time::Duration};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    body::{Body, to_bytes},
    http::{HeaderMap, Request, StatusCode},
};
use logbrew_mcp::{
    error::Kind,
    telemetry::{Outcome, Stage},
};
use serde_json::{Value, json};
use tokio::time::timeout;
use tower::ServiceExt as _;

use super::{
    http::{Fixture, RESOURCE, TOKEN, request_message},
    raw_upstream::Raw,
};
use crate::checks::{ensure, ensure_eq};

type TestResult<T> = Result<T, Box<dyn core::error::Error + Send + Sync>>;
const METADATA: &str = "https://resource.example/.well-known/oauth-protected-resource/mcp";
const READONLY_METADATA: &str =
    "https://resource.example/.well-known/oauth-protected-resource/mcp/readonly";

#[tokio::test]
/// # Panics
///
/// Panics if the initial challenge does not ask for the `read` and `write`
/// scopes, so a client that never asks again cannot offer `write` at sign-in,
/// the protected resource metadata differs from the exact RFC 9728 document
/// naming the issuer and both scopes, or either starts upstream work.
async fn initial_challenge_asks_for_read_and_write_and_metadata_lists_both_scopes() {
    let fixture = Fixture::new().await.expect("fixture");
    let challenge_request = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("Host", "resource.example")
        .body(Body::empty())
        .expect("unauthenticated request");
    let challenge_response = fixture
        .router()
        .clone()
        .oneshot(challenge_request)
        .await
        .expect("challenge");
    assert_eq!(challenge_response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        challenge_response
            .headers()
            .get("Cache-Control")
            .expect("cache"),
        "no-store"
    );
    assert_eq!(
        challenge_response
            .headers()
            .get("WWW-Authenticate")
            .expect("challenge"),
        format!("Bearer resource_metadata=\"{METADATA}\", scope=\"read write\"").as_str()
    );
    drop(challenge_response);
    let claims = fixture.authority().expect("issuer claims");
    let issuer = claims.get("iss").expect("issuer");
    let expected = json!({"resource":"https://resource.example/mcp","authorization_servers":[issuer],
        "bearer_methods_supported":["header"],"scopes_supported":["read","write"]});
    for path in [
        "/.well-known/oauth-protected-resource/mcp",
        "/.well-known/oauth-protected-resource",
    ] {
        let request = Request::builder()
            .uri(path)
            .header("Host", "resource.example")
            .body(Body::empty())
            .expect("metadata request");
        let response = fixture
            .router()
            .clone()
            .oneshot(request)
            .await
            .expect("public metadata");
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        assert_eq!(
            response.headers().get("Cache-Control").expect("cache"),
            "public, max-age=300, s-maxage=3600",
            "{path}"
        );
        assert_eq!(
            response
                .headers()
                .get("Access-Control-Allow-Origin")
                .expect("cors"),
            "*",
            "{path}"
        );
        assert_eq!(
            response
                .headers()
                .get("Cross-Origin-Resource-Policy")
                .expect("corp"),
            "cross-origin",
            "{path}"
        );
        let bytes = to_bytes(response.into_body(), 16 << 10)
            .await
            .expect("bounded metadata");
        let value: Value = serde_json::from_slice(&bytes).expect("metadata JSON");
        assert_eq!(value, expected, "{path}");
    }
    for (method, path) in [
        ("POST", "/.well-known/oauth-protected-resource/mcp"),
        (
            "GET",
            "/.well-known/oauth-protected-resource/mcp?private=synthetic",
        ),
        ("POST", "/.well-known/oauth-protected-resource"),
        (
            "GET",
            "/.well-known/oauth-protected-resource?private=synthetic",
        ),
    ] {
        let disallowed = Request::builder()
            .method(method)
            .uri(path)
            .header("Host", "resource.example")
            .body(Body::empty())
            .expect("disallowed metadata request");
        let disallowed_response = fixture
            .router()
            .clone()
            .oneshot(disallowed)
            .await
            .expect("disallowed metadata response");
        assert_eq!(
            disallowed_response.status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "{method} {path}"
        );
        assert_eq!(
            disallowed_response
                .headers()
                .get("Cache-Control")
                .expect("cache"),
            "no-store",
            "{method} {path}"
        );
        assert!(
            disallowed_response
                .headers()
                .get("Access-Control-Allow-Origin")
                .is_none(),
            "{method} {path}"
        );
        assert!(
            disallowed_response
                .headers()
                .get("Cross-Origin-Resource-Policy")
                .is_none(),
            "{method} {path}"
        );
    }
    assert_eq!(fixture.state().verifies().load(Ordering::SeqCst), 0);
    assert_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
}

#[tokio::test]
/// # Panics
///
/// Panics if `/mcp/readonly` stops advertising read-only RFC 9728 metadata and
/// `scope="read"` challenges, accepts disallowed methods/origins/queries on its
/// metadata route, or breaks RFC 8707 audience isolation for readonly tokens.
async fn readonly_endpoint_advertises_read_only_metadata_and_challenges() {
    let fixture = Fixture::new().await.expect("fixture");
    let unauth_request = Request::builder()
        .method("POST")
        .uri("/mcp/readonly")
        .header("Host", "resource.example")
        .body(Body::empty())
        .expect("unauthenticated readonly request");
    let unauth_response = fixture
        .router()
        .clone()
        .oneshot(unauth_request)
        .await
        .expect("readonly challenge");
    assert_eq!(unauth_response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        unauth_response
            .headers()
            .get("Cache-Control")
            .expect("cache"),
        "no-store"
    );
    assert_eq!(
        unauth_response
            .headers()
            .get("WWW-Authenticate")
            .expect("challenge"),
        format!("Bearer resource_metadata=\"{READONLY_METADATA}\", scope=\"read\"").as_str()
    );
    drop(unauth_response);

    let claims = fixture.authority().expect("issuer claims");
    let issuer = claims.get("iss").expect("issuer");
    let expected = json!({
        "resource": "https://resource.example/mcp/readonly",
        "authorization_servers": [issuer],
        "bearer_methods_supported": ["header"],
        "scopes_supported": ["read"]
    });
    let metadata_request = Request::builder()
        .uri("/.well-known/oauth-protected-resource/mcp/readonly")
        .header("Host", "resource.example")
        .body(Body::empty())
        .expect("readonly metadata request");
    let metadata_response = fixture
        .router()
        .clone()
        .oneshot(metadata_request)
        .await
        .expect("readonly metadata");
    assert_eq!(metadata_response.status(), StatusCode::OK);
    assert_eq!(
        metadata_response
            .headers()
            .get("Cache-Control")
            .expect("cache"),
        "public, max-age=300, s-maxage=3600"
    );
    assert_eq!(
        metadata_response
            .headers()
            .get("Access-Control-Allow-Origin")
            .expect("cors"),
        "*"
    );
    assert_eq!(
        metadata_response
            .headers()
            .get("Cross-Origin-Resource-Policy")
            .expect("corp"),
        "cross-origin"
    );
    let bytes = to_bytes(metadata_response.into_body(), 16 << 10)
        .await
        .expect("bounded readonly metadata");
    let value: Value = serde_json::from_slice(&bytes).expect("readonly metadata JSON");
    assert_eq!(value, expected);

    for (method, path) in [
        ("POST", "/.well-known/oauth-protected-resource/mcp/readonly"),
        (
            "GET",
            "/.well-known/oauth-protected-resource/mcp/readonly?private=synthetic",
        ),
    ] {
        let disallowed = Request::builder()
            .method(method)
            .uri(path)
            .header("Host", "resource.example")
            .body(Body::empty())
            .expect("disallowed readonly metadata request");
        let response = fixture
            .router()
            .clone()
            .oneshot(disallowed)
            .await
            .expect("disallowed readonly metadata response");
        assert_eq!(
            response.status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "{method} {path}"
        );
        assert_eq!(
            response.headers().get("Cache-Control").expect("cache"),
            "no-store",
            "{method} {path}"
        );
        assert!(
            response
                .headers()
                .get("Access-Control-Allow-Origin")
                .is_none(),
            "{method} {path}"
        );
        assert!(
            response
                .headers()
                .get("Cross-Origin-Resource-Policy")
                .is_none(),
            "{method} {path}"
        );
    }

    let foreign_host = Request::builder()
        .uri("/.well-known/oauth-protected-resource/mcp/readonly")
        .header("Host", "foreign.example")
        .body(Body::empty())
        .expect("foreign host readonly metadata request");
    let foreign_response = fixture
        .router()
        .clone()
        .oneshot(foreign_host)
        .await
        .expect("foreign host response");
    assert_eq!(foreign_response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        foreign_response
            .headers()
            .get("Cache-Control")
            .expect("cache"),
        "no-store"
    );
    drop(foreign_response);

    let malformed = Request::builder()
        .method("POST")
        .uri("/mcp/readonly")
        .header("Host", "resource.example")
        .header("Authorization", "Bearer bad token")
        .body(Body::empty())
        .expect("malformed bearer on readonly");
    let malformed_response = fixture
        .router()
        .clone()
        .oneshot(malformed)
        .await
        .expect("malformed response");
    assert_eq!(malformed_response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        malformed_response
            .headers()
            .get("WWW-Authenticate")
            .expect("malformed challenge"),
        format!(
            "Bearer resource_metadata=\"{READONLY_METADATA}\", scope=\"read\", error=\"invalid_request\""
        )
        .as_str()
    );
    drop(malformed_response);

    let mut invalid_scope_claims = claims.clone();
    *invalid_scope_claims.get_mut("scope").expect("scope") = json!("SYNTHETIC_PRIVATE_SCOPE");
    fixture
        .introspection_reply(
            StatusCode::OK,
            invalid_scope_claims.to_string(),
            HeaderMap::new(),
        )
        .expect("insufficient readonly grant");
    let mut scope_request = request_message(1, "tools/list", json!({}), TOKEN).expect("request");
    *scope_request.uri_mut() = "/mcp/readonly".parse().expect("readonly uri");
    let scope_response = fixture
        .router()
        .clone()
        .oneshot(scope_request)
        .await
        .expect("scope denial on readonly");
    assert_eq!(scope_response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        scope_response
            .headers()
            .get("WWW-Authenticate")
            .expect("scope challenge"),
        format!(
            "Bearer resource_metadata=\"{READONLY_METADATA}\", scope=\"read\", error=\"insufficient_scope\""
        )
        .as_str()
    );
    drop(scope_response);

    let mut expired_claims = claims.clone();
    *expired_claims.get_mut("exp").expect("exp") = json!(0_i32);
    fixture
        .introspection_reply(StatusCode::OK, expired_claims.to_string(), HeaderMap::new())
        .expect("expired readonly grant");
    let mut invalid_request = request_message(1, "tools/list", json!({}), TOKEN).expect("request");
    *invalid_request.uri_mut() = "/mcp/readonly".parse().expect("readonly uri");
    let invalid_response = fixture
        .router()
        .clone()
        .oneshot(invalid_request)
        .await
        .expect("invalid token on readonly");
    assert_eq!(invalid_response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        invalid_response
            .headers()
            .get("WWW-Authenticate")
            .expect("invalid token challenge"),
        format!(
            "Bearer resource_metadata=\"{READONLY_METADATA}\", scope=\"read\", error=\"invalid_token\""
        )
        .as_str()
    );
    drop(invalid_response);

    let mut readonly_aud_claims = claims;
    *readonly_aud_claims.get_mut("aud").expect("aud") =
        json!("https://resource.example/mcp/readonly");
    fixture
        .introspection_reply(
            StatusCode::OK,
            readonly_aud_claims.to_string(),
            HeaderMap::new(),
        )
        .expect("readonly aud grant");
    let mut readonly_ok_request =
        request_message(1, "tools/list", json!({}), TOKEN).expect("request");
    *readonly_ok_request.uri_mut() = "/mcp/readonly".parse().expect("readonly uri");
    let readonly_ok = fixture
        .router()
        .clone()
        .oneshot(readonly_ok_request)
        .await
        .expect("readonly aud accepted");
    assert_eq!(readonly_ok.status(), StatusCode::OK);
    drop(readonly_ok);

    let default_rejected = fixture
        .router()
        .clone()
        .oneshot(request_message(1, "tools/list", json!({}), TOKEN).expect("request"))
        .await
        .expect("readonly aud rejected on /mcp");
    assert_eq!(default_rejected.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        default_rejected
            .headers()
            .get("WWW-Authenticate")
            .expect("default challenge"),
        format!(
            "Bearer resource_metadata=\"{METADATA}\", scope=\"read write\", error=\"invalid_token\""
        )
        .as_str()
    );
    assert_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
}

#[tokio::test]
/// # Panics
///
/// Panics if insufficient scope changes its status or challenge, starts execution,
/// fails recovery, changes upstream totals or leaks private telemetry.
async fn insufficient_scope_is_forbidden_with_a_complete_challenge_and_recovery() {
    let fixture = Fixture::new().await.expect("fixture");
    let base = fixture.authority().expect("issuer claims");
    let mut claims = base.clone();
    *claims.get_mut("scope").expect("scope claim") = json!("SYNTHETIC_PRIVATE_SCOPE");
    for (method, params) in [
        ("server/discover", json!({})),
        ("tools/list", json!({})),
        (
            "tools/call",
            json!({"name":"search","arguments":{"operation":"logs.read.v1"}}),
        ),
        (
            "tools/call",
            json!({"name":"execute","arguments":{"operation":"logs.read.v1","input":{}}}),
        ),
    ] {
        fixture
            .introspection_reply(StatusCode::OK, claims.to_string(), HeaderMap::new())
            .expect("insufficient grant");
        let request = request_message(1, method, params.clone(), TOKEN).expect("request");
        let response = fixture
            .router()
            .clone()
            .oneshot(request)
            .await
            .expect("scope challenge");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            response
                .headers()
                .get_all("WWW-Authenticate")
                .iter()
                .count(),
            1
        );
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
        assert_eq!(
            response
                .headers()
                .get("Cache-Control")
                .expect("cache bound"),
            "no-store"
        );
        assert_eq!(
            response
                .headers()
                .get("Content-Type")
                .expect("content type"),
            "application/json"
        );
        let bytes = to_bytes(response.into_body(), 1024)
            .await
            .expect("bounded private denial");
        let body: Value = serde_json::from_slice(&bytes).expect("JSON denial");
        assert_eq!(body.get("error"), Some(&json!("insufficient_scope")));
        assert!(
            body.get("message")
                .and_then(Value::as_str)
                .is_some_and(|text| !text.is_empty())
        );
        assert!(
            body.get("next")
                .and_then(Value::as_str)
                .is_some_and(|text| !text.is_empty())
        );
        assert_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
        fixture
            .introspection_reply(StatusCode::OK, base.to_string(), HeaderMap::new())
            .expect("repaired grant");
        assert_eq!(
            fixture
                .request(method, params, TOKEN)
                .await
                .expect("recovery")
                .0,
            StatusCode::OK
        );
    }
    assert_eq!(fixture.state().calls().load(Ordering::SeqCst), 1);
    assert_eq!(fixture.state().verifies().load(Ordering::SeqCst), 8);
    scope_observations(&fixture).expect("complete private observations");
}

/// # Errors
///
/// Returns a serialization error or an error if required stage and outcome observations are absent.
///
/// Fails if stage totals, pending work, scope-denial counts or telemetry privacy changes.
fn scope_observations(fixture: &Fixture) -> TestResult<()> {
    let snapshot = fixture
        .telemetry()
        .snapshot()
        .ok_or("missing observations")?;
    for stage in [Stage::RequestPrepared, Stage::Introspection] {
        let stats = snapshot
            .stages
            .iter()
            .find(|stats| stats.stage == stage)
            .ok_or("missing stage")?;
        ensure_eq!(stats.started, 8);
        ensure_eq!(stats.finished, 8);
        ensure_eq!(stats.pending, Some(0));
        ensure_eq!(
            stats
                .outcomes
                .iter()
                .find(|count| count.outcome == Outcome::PermissionDenied)
                .ok_or("missing scope denials")?
                .count,
            4
        );
    }
    let text = serde_json::to_string(&snapshot)?;
    ensure!(!text.contains("SYNTHETIC_PRIVATE_SCOPE"));
    ensure!(!text.contains(TOKEN));
    Ok(())
}

#[tokio::test]
/// # Panics
///
/// Panics if missing scope overrides credential or client ID denials, changes
/// their challenge and body contracts, or permits execution.
async fn missing_scope_does_not_mask_invalid_credentials_or_client_ids() {
    let fixture = Fixture::new().await.expect("fixture");
    let mut claims = fixture.authority().expect("valid claims");
    *claims.get_mut("scope").expect("scope") = json!("other:scope");
    for (field, value) in [
        ("exp", json!(0_i32)),
        ("iss", json!("https://foreign.example")),
        ("aud", json!("https://foreign.example/mcp")),
        ("client_id", json!("SYNTHETIC_PRIVATE_CLIENT\t")),
    ] {
        let mut invalid = claims.clone();
        *invalid.get_mut(field).expect("claim") = value;
        fixture
            .introspection_reply(StatusCode::OK, invalid.to_string(), HeaderMap::new())
            .expect("denied claims");
        let response = fixture
            .router()
            .clone()
            .oneshot(request_message(1, "tools/list", json!({}), TOKEN).expect("request"))
            .await
            .expect("denial");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_invalid_token_challenge(response.headers()).expect("denial challenge");
        assert_eq!(
            response
                .headers()
                .get("Content-Type")
                .expect("content type"),
            "application/json"
        );
        let bytes = to_bytes(response.into_body(), 1024)
            .await
            .expect("denial body");
        let body: Value = serde_json::from_slice(&bytes).expect("JSON denial");
        assert_eq!(body.get("error"), Some(&json!("invalid_token")));
        assert!(
            body.get("message")
                .and_then(Value::as_str)
                .is_some_and(|text| !text.is_empty())
        );
        assert!(
            body.get("next")
                .and_then(Value::as_str)
                .is_some_and(|text| !text.is_empty())
        );
    }
    drop(claims.as_object_mut().expect("claims").remove("scope"));
    fixture
        .introspection_reply(StatusCode::OK, claims.to_string(), HeaderMap::new())
        .expect("incomplete claim");
    assert_eq!(
        fixture
            .request("tools/list", json!({}), TOKEN)
            .await
            .expect("unavailable issuer")
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
    assert_eq!(fixture.state().verifies().load(Ordering::SeqCst), 5);
}

#[tokio::test]
/// # Errors
///
/// Returns a raw fixture, clock, JSON, queued exchange, token verification,
/// observation timeout or fixture shutdown error.
///
/// # Panics
///
/// Panics if allowed client identity, denied scope classification or retry guidance changes.
async fn direct_token_verification_classifies_scope_denial_and_recovers() -> TestResult<()> {
    let mut raw = Raw::new()?;
    let base = json!({"active":true,"exp":SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + 300,
        "iss":"https://issuer.example","aud":"https://resource.example/mcp","scope":"read",
        "token_type":"Bearer","jti":"synthetic-credential","client_id":"synthetic-client"});
    for scope in ["other:scope", "read"] {
        let mut claims = base.clone();
        *claims.get_mut("scope").ok_or("missing synthetic scope")? = json!(scope);
        let bytes = serde_json::to_vec(&claims)?;
        let headers = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", bytes.len()).into_bytes();
        let done = raw.queue("/introspect", headers, Some(bytes)).await?;
        let result = timeout(
            Duration::from_secs(2),
            raw.upstream().verify(TOKEN, RESOURCE),
        )
        .await?;
        assert_verified_scope(scope, result)?;
        timeout(Duration::from_secs(2), done).await???;
    }
    raw.finish().await?;
    Ok(())
}

/// # Errors
///
/// Returns an error if the invalid-token challenge is absent or contains invalid header text.
///
/// Fails if credential denial advertises insufficient scope or omits `invalid_token`.
fn assert_invalid_token_challenge(headers: &HeaderMap) -> TestResult<()> {
    let challenge = headers
        .get("WWW-Authenticate")
        .ok_or("challenge")?
        .to_str()?;
    ensure!(!challenge.contains("insufficient_scope"));
    ensure!(challenge.contains("error=\"invalid_token\""));
    Ok(())
}

/// # Errors
///
/// Returns a verification failure for the allowed scope or an error if a denied scope succeeds.
///
/// Fails if allowed client identity, denied scope classification or retry guidance changes.
fn assert_verified_scope(
    scope: &str,
    result: Result<logbrew_mcp::upstream::Principal, logbrew_mcp::Failure>,
) -> TestResult<()> {
    if scope == "read" {
        ensure_eq!(result?.client_id, "synthetic-client");
    } else {
        let failure = result.err().ok_or("insufficient grant accepted")?;
        ensure_eq!(failure.kind, Kind::PermissionDenied);
        ensure_eq!(failure.retry_after_ms, None);
    }
    Ok(())
}
