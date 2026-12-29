//! Same-origin authority equivalence and rejection before backend work.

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

/// # Errors
///
/// Returns a request construction, URI or header error for invalid fixture input.
fn execution(uri: &str, host: Option<&[u8]>, origin: Option<&[u8]>) -> TestResult<Request<Body>> {
    let mut request = request_message(
        1,
        "tools/call",
        json!({"name":"execute","arguments":{"operation":"logs.read.v1","input":{}}}),
        TOKEN,
    )?;
    *request.uri_mut() = uri.parse()?;
    drop(request.headers_mut().remove(header::HOST));
    if let Some(host) = host {
        drop(
            request
                .headers_mut()
                .insert(header::HOST, HeaderValue::from_bytes(host)?),
        );
    }
    if let Some(origin) = origin {
        drop(
            request
                .headers_mut()
                .insert(header::ORIGIN, HeaderValue::from_bytes(origin)?),
        );
    }
    Ok(request)
}

/// # Errors
///
/// Returns a request, bounded body-read or successful-response JSON error.
///
/// # Panics
///
/// Panics if the status, cache policy or execution result differs from the
/// expected contract, or the response contains a synthetic private marker.
async fn check(fixture: &Fixture, request: Request<Body>, expected: StatusCode) -> TestResult<()> {
    let response = fixture.router().clone().oneshot(request).await?;
    assert_eq!(response.status(), expected);
    assert_eq!(
        response.headers().get("Cache-Control"),
        Some(&HeaderValue::from_static("no-store"))
    );
    let bytes = to_bytes(response.into_body(), 5 << 20).await?;
    assert!(!String::from_utf8_lossy(&bytes).contains("SYNTHETIC_"));
    if expected == StatusCode::OK {
        let body: Value = serde_json::from_slice(&bytes)?;
        assert_eq!(
            body.pointer("/result/structuredContent/data/count"),
            Some(&json!(3_i32))
        );
    }
    Ok(())
}

/// # Panics
///
/// Panics if introspection or execution counts differ from the expected work.
fn backend_work(fixture: &Fixture, count: usize) {
    assert_eq!(fixture.state().verifies().load(Ordering::SeqCst), count);
    assert_eq!(fixture.state().calls().load(Ordering::SeqCst), count);
}

#[tokio::test]
/// # Errors
///
/// Returns a fixture, request construction or response-read error.
///
/// # Panics
///
/// Panics if malformed, mismatched, missing or duplicate hosts or URI
/// authorities are accepted or start upstream work, if equivalent default
/// HTTPS authorities are rejected, or if response privacy and execution
/// counts change.
async fn explicit_default_https_ports_match_the_configured_authority() -> TestResult<()> {
    let fixture = Fixture::new().await?;
    assert_rejected_host_and_uri_authorities(&fixture).await?;
    backend_work(&fixture, 0);
    for (uri, host, origin) in [
        ("/mcp", Some(b"resource.example:443".as_slice()), None),
        (
            "/mcp",
            Some(b"resource.example".as_slice()),
            Some(b"https://resource.example:443".as_slice()),
        ),
        (
            "https://resource.example:443/mcp",
            None,
            Some(b"https://resource.example".as_slice()),
        ),
        (
            "https://RESOURCE.EXAMPLE:443/mcp",
            Some(b"Resource.Example".as_slice()),
            Some(b"HTTPS://RESOURCE.EXAMPLE:443".as_slice()),
        ),
        (
            "https://resource.example:0443/mcp",
            Some(b"resource.example:0443".as_slice()),
            Some(b"https://resource.example:0443".as_slice()),
        ),
        ("https://resource.example/mcp", None, None),
        (
            "https://resource.example:443/mcp",
            Some(b"resource.example".as_slice()),
            None,
        ),
    ] {
        check(&fixture, execution(uri, host, origin)?, StatusCode::OK).await?;
    }
    backend_work(&fixture, 7);
    Ok(())
}

/// # Errors
///
/// Returns a request construction or response-read error.
async fn assert_rejected_host_and_uri_authorities(fixture: &Fixture) -> TestResult<()> {
    for host in [
        b"\xff".as_slice(),
        b"",
        b"resource.example:",
        b"resource.example:abc",
        b"resource.example:+443",
        b"resource.example:65536",
        b"user@resource.example",
        b"resource.example/path",
    ] {
        let metadata = Request::builder()
            .uri("https://resource.example/.well-known/oauth-protected-resource/mcp")
            .header(header::HOST, HeaderValue::from_bytes(host)?)
            .body(Body::empty())?;
        check(fixture, metadata, StatusCode::FORBIDDEN).await?;
        check(
            fixture,
            execution("https://resource.example/mcp", Some(host), None)?,
            StatusCode::FORBIDDEN,
        )
        .await?;
    }
    for (uri, host) in [
        (
            "https://foreign.example/mcp",
            Some(b"resource.example".as_slice()),
        ),
        (
            "https://resource.example/mcp",
            Some(b"foreign.example".as_slice()),
        ),
        (
            "https://resource.example:444/mcp",
            Some(b"resource.example".as_slice()),
        ),
        (
            "https://resource.example/mcp",
            Some(b"resource.example:444".as_slice()),
        ),
        ("/mcp", None),
    ] {
        check(fixture, execution(uri, host, None)?, StatusCode::FORBIDDEN).await?;
    }
    let mut duplicate = execution(
        "https://resource.example/mcp",
        Some(b"resource.example"),
        None,
    )?;
    let _: bool = duplicate
        .headers_mut()
        .append(header::HOST, HeaderValue::from_static("resource.example"));
    check(fixture, duplicate, StatusCode::FORBIDDEN).await
}

#[tokio::test]
/// # Errors
///
/// Returns a fixture, request construction or response-read error.
///
/// # Panics
///
/// Panics if malformed or duplicate origins are accepted or start upstream work,
/// equivalent HTTPS recovery fails, or response privacy changes.
async fn origin_equivalence_preserves_strict_syntax_and_https_scope() -> TestResult<()> {
    let fixture = Fixture::new().await?;
    for origin in [
        b"\xff".as_slice(),
        b"",
        b"null",
        b"http://resource.example",
        b"https://foreign.example",
        b"https://resource.example:444",
        b"https://resource.example:",
        b"https://resource.example:abc",
        b"https://resource.example:+443",
        b"https://resource.example:65536",
        b"https://user@resource.example",
        b"https://resource.example/",
        b"https://resource.example?query",
        b"https://resource.example#fragment",
        b"https://resource.example https://resource.example",
    ] {
        check(
            &fixture,
            execution("/mcp", Some(b"resource.example"), Some(origin))?,
            StatusCode::FORBIDDEN,
        )
        .await?;
    }
    let mut duplicate = execution(
        "/mcp",
        Some(b"resource.example"),
        Some(b"https://resource.example"),
    )?;
    let _: bool = duplicate.headers_mut().append(
        header::ORIGIN,
        HeaderValue::from_static("https://resource.example:443"),
    );
    check(&fixture, duplicate, StatusCode::FORBIDDEN).await?;
    let mut cross_site = execution("/mcp", Some(b"resource.example"), None)?;
    drop(cross_site.headers_mut().insert(
        header::HeaderName::from_static("sec-fetch-site"),
        HeaderValue::from_static("cross-site"),
    ));
    check(&fixture, cross_site, StatusCode::FORBIDDEN).await?;
    backend_work(&fixture, 0);
    check(
        &fixture,
        execution(
            "/mcp",
            Some(b"resource.example"),
            Some(b"https://resource.example:443"),
        )?,
        StatusCode::OK,
    )
    .await?;
    backend_work(&fixture, 1);
    Ok(())
}

#[tokio::test]
/// # Errors
///
/// Returns a fixture, request construction or response-read error.
///
/// # Panics
///
/// Panics if a nondefault or bracketed IPv6 authority accepts an omitted or
/// different port or starts upstream work for it, its exact or default-port
/// equivalent form is rejected, response privacy changes, or execution counts
/// differ from one.
async fn configured_authorities_keep_their_exact_port() -> TestResult<()> {
    let cases: [(&str, &[Case<'_>], Case<'_>); 2] = [
        (
            "https://resource.example:8443/mcp",
            &[
                (
                    "/mcp",
                    b"resource.example",
                    Some(b"https://resource.example:8443"),
                ),
                (
                    "/mcp",
                    b"resource.example:443",
                    Some(b"https://resource.example:8443"),
                ),
                (
                    "/mcp",
                    b"resource.example:8443",
                    Some(b"https://resource.example"),
                ),
                (
                    "/mcp",
                    b"resource.example:8443",
                    Some(b"https://resource.example:443"),
                ),
            ],
            (
                "https://resource.example:8443/mcp",
                b"resource.example:8443",
                Some(b"https://resource.example:8443"),
            ),
        ),
        (
            "https://[2001:db8::1]/mcp",
            &[("/mcp", b"[2001:db8::1]:444", None)],
            (
                "https://[2001:db8::1]:443/mcp",
                b"[2001:db8::1]",
                Some(b"https://[2001:db8::1]:443"),
            ),
        ),
    ];
    for (resource, rejected, accepted) in cases {
        exact_port(resource, rejected, accepted).await?;
    }
    Ok(())
}

/// Request URI, Host and optional Origin for one authority case.
type Case<'case> = (&'case str, &'case [u8], Option<&'case [u8]>);

/// Refuse each rejected case before upstream work, then run the accepted case once.
///
/// # Errors
///
/// Returns a fixture, request construction or response-read error.
///
/// # Panics
///
/// Panics if a status, response privacy or execution count differs.
async fn exact_port(resource: &str, rejected: &[Case<'_>], accepted: Case<'_>) -> TestResult<()> {
    let fixture = Fixture::for_resource(resource.to_owned()).await?;
    for &(uri, host, origin) in rejected {
        check(
            &fixture,
            execution(uri, Some(host), origin)?,
            StatusCode::FORBIDDEN,
        )
        .await?;
    }
    backend_work(&fixture, 0);
    let (uri, host, origin) = accepted;
    check(
        &fixture,
        execution(uri, Some(host), origin)?,
        StatusCode::OK,
    )
    .await?;
    backend_work(&fixture, 1);
    Ok(())
}

#[tokio::test]
/// # Errors
///
/// Returns a fixture, request construction, router, or assertion error if
/// same-origin `OPTIONS` fails to answer `204` with `Allow` and same-origin
/// CORS headers, if `?auth=required` skips the OAuth challenge, or if
/// cross-origin `OPTIONS` bypasses strict `403` DNS-rebinding rejection.
async fn options_allows_same_origin_preflight_and_rejects_cross_origin() -> TestResult<()> {
    let fixture = Fixture::new().await?;
    for uri in ["/mcp", "/mcp/readonly"] {
        let same_origin = Request::builder()
            .method("OPTIONS")
            .uri(uri)
            .header(header::HOST, "resource.example")
            .header(header::ORIGIN, "https://resource.example")
            .body(Body::empty())?;
        let response = fixture.router().clone().oneshot(same_origin).await?;
        ensure_eq!(response.status(), StatusCode::NO_CONTENT);
        ensure_eq!(
            response.headers().get(header::ALLOW),
            Some(&HeaderValue::from_static("POST, OPTIONS"))
        );
        ensure_eq!(
            response.headers().get(header::VARY),
            Some(&HeaderValue::from_static("Origin"))
        );
        ensure_eq!(
            response.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN),
            Some(&HeaderValue::from_static("https://resource.example"))
        );
        ensure_eq!(
            response.headers().get(header::ACCESS_CONTROL_ALLOW_METHODS),
            Some(&HeaderValue::from_static("POST, OPTIONS"))
        );
        ensure!(
            response
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_HEADERS)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|headers| {
                    headers.contains("Authorization")
                        && headers.contains("Content-Type")
                        && headers.contains("Accept")
                        && headers.contains("MCP-Protocol-Version")
                })
        );
        ensure_eq!(
            response.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
    }

    let no_origin = Request::builder()
        .method("OPTIONS")
        .uri("/mcp")
        .header(header::HOST, "resource.example")
        .body(Body::empty())?;
    let no_origin_response = fixture.router().clone().oneshot(no_origin).await?;
    ensure_eq!(no_origin_response.status(), StatusCode::NO_CONTENT);
    ensure_eq!(
        no_origin_response.headers().get(header::ALLOW),
        Some(&HeaderValue::from_static("POST, OPTIONS"))
    );
    ensure!(
        no_origin_response
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none()
    );

    let auth_required = Request::builder()
        .method("OPTIONS")
        .uri("/mcp?auth=required")
        .header(header::HOST, "resource.example")
        .header(header::ORIGIN, "https://resource.example")
        .body(Body::empty())?;
    let auth_required_response = fixture.router().clone().oneshot(auth_required).await?;
    ensure_eq!(auth_required_response.status(), StatusCode::UNAUTHORIZED);
    ensure!(
        auth_required_response
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .is_some()
    );

    for (origin, sec_fetch_site) in [
        (Some("https://foreign.example"), None),
        (Some("http://localhost:3000"), None),
        (Some("null"), None),
        (None, Some("cross-site")),
    ] {
        let mut builder = Request::builder()
            .method("OPTIONS")
            .uri("/mcp")
            .header(header::HOST, "resource.example");
        if let Some(origin) = origin {
            builder = builder.header(header::ORIGIN, origin);
        }
        if let Some(site) = sec_fetch_site {
            builder = builder.header("Sec-Fetch-Site", site);
        }
        let response = fixture
            .router()
            .clone()
            .oneshot(builder.body(Body::empty())?)
            .await?;
        ensure_eq!(response.status(), StatusCode::FORBIDDEN);
        ensure!(
            response
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .is_none()
        );
        ensure_eq!(
            response.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
    }
    backend_work(&fixture, 0);
    Ok(())
}
