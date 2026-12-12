//! MCP Apps (`ui://`) read-only resources and strict CSP metadata.

use core::sync::atomic::Ordering;

use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use super::http::{Fixture, TOKEN, request_message};
use crate::checks::{ensure, ensure_eq};

type TestResult<T> = Result<T, Box<dyn core::error::Error + Send + Sync>>;

const EXPECTED_URIS: [&str; 4] = [
    "ui://logbrew/issue-detail",
    "ui://logbrew/trace-waterfall",
    "ui://logbrew/analytics-summary",
    "ui://logbrew/setup-verify",
];

/// Assert that one `_meta` block locks down both MCP Apps `ui.csp` and `ChatGPT`
/// `openai/widgetCSP` without external network fetches or third-party domains.
///
/// # Errors
/// Returns an error if either CSP metadata block is absent or relaxes the
/// read-only domain policy.
fn assert_strict_csp_meta(meta: Option<&Value>, label: &str) -> TestResult<()> {
    let meta = meta.ok_or_else(|| format!("{label}: missing _meta"))?;
    let expected_ui = json!({
        "csp": {
            "connectDomains": [],
            "resourceDomains": [],
            "frameDomains": [],
            "baseUriDomains": []
        },
        "prefersBorder": true
    });
    let expected_openai = json!({
        "connect_domains": [],
        "resource_domains": [],
        "frame_domains": [],
        "redirect_domains": ["https://logbrew.co"]
    });
    ensure_eq!(meta.get("ui"), Some(&expected_ui));
    ensure_eq!(meta.get("openai/widgetCSP"), Some(&expected_openai));
    Ok(())
}

/// Assert that one HTML5 MCP App document declares strict document CSP, speaks
/// the MCP Apps `postMessage` bridge, and avoids unsafe DOM or network APIs.
///
/// # Errors
/// Returns an error if required HTML5/CSP/bridge markers are missing or an
/// unsafe DOM sink or outbound network primitive appears in the HTML.
fn assert_safe_html(uri: &str, html: &str) -> TestResult<()> {
    ensure!(html.is_ascii(), "{uri}: non-ASCII bytes in HTML");
    for required in [
        "<!DOCTYPE html>",
        "<html lang=\"en\">",
        "<meta http-equiv=\"Content-Security-Policy\"",
        "default-src 'none'",
        "connect-src 'none'",
        "frame-src 'none'",
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'none'",
        "ui/initialize",
        "ui/notifications/initialized",
        "ui/notifications/tool-result",
        "ui/notifications/host-context-changed",
        "ui/open-link",
        "prefers-color-scheme: dark",
        "prefers-reduced-motion: reduce",
    ] {
        ensure!(html.contains(required), "{uri}: missing {required}");
    }
    for forbidden in [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
        "fetch(",
        "XMLHttpRequest",
        "WebSocket",
        "<script src",
        "<link ",
        "@import",
        "http://",
        "Drop-off",
        "drop-off",
    ] {
        ensure!(!html.contains(forbidden), "{uri}: forbidden {forbidden}");
    }
    Ok(())
}

/// Send an unauthenticated MCP JSON-RPC request to the fixture router.
///
/// # Errors
/// Returns a request, router, body-read, or JSON decoding failure.
pub async fn send_anonymous(
    fixture: &Fixture,
    method: &str,
    params: Value,
) -> TestResult<(StatusCode, Value)> {
    let mut request = request_message(1, method, params, TOKEN)?;
    drop(request.headers_mut().remove(header::AUTHORIZATION));
    let response = fixture.router().clone().oneshot(request).await?;
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1 << 20).await?;
    Ok((status, serde_json::from_slice(&bytes)?))
}

#[tokio::test]
/// # Errors
///
/// Returns a fixture, request, router, or assertion error if `resources/list`,
/// `resources/templates/list`, or `resources/read` fail, CSP metadata relaxes,
/// unsafe HTML primitives appear, or unknown/cursor errors leak private text.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn ui_resources_advertise_strict_read_only_csp_and_static_xss_guards() -> TestResult<()> {
    let fixture = Fixture::new().await?;
    let (anon_status, anon_list) = send_anonymous(&fixture, "resources/list", json!({})).await?;
    ensure_eq!(anon_status, StatusCode::OK);
    let (auth_status, auth_list) = fixture.request("resources/list", json!({}), TOKEN).await?;
    ensure_eq!(auth_status, StatusCode::OK);
    ensure_eq!(anon_list.get("result"), auth_list.get("result"));
    ensure_eq!(fixture.state().verifies().load(Ordering::SeqCst), 1);
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);

    let resources = auth_list
        .pointer("/result/resources")
        .and_then(Value::as_array)
        .ok_or("resources")?;
    let uris: Vec<&str> = resources
        .iter()
        .filter_map(|item| item.get("uri").and_then(Value::as_str))
        .collect();
    ensure_eq!(uris, EXPECTED_URIS);

    for resource in resources {
        let uri = resource.get("uri").and_then(Value::as_str).ok_or("uri")?;
        ensure_eq!(
            resource.get("mimeType"),
            Some(&json!("text/html;profile=mcp-app"))
        );
        assert_strict_csp_meta(resource.get("_meta"), uri)?;

        let (read_status, read_reply) =
            send_anonymous(&fixture, "resources/read", json!({"uri": uri})).await?;
        ensure_eq!(read_status, StatusCode::OK);
        let content = read_reply
            .pointer("/result/contents/0")
            .ok_or("resource contents")?;
        ensure_eq!(content.get("uri"), Some(&json!(uri)));
        ensure_eq!(
            content.get("mimeType"),
            Some(&json!("text/html;profile=mcp-app"))
        );
        assert_strict_csp_meta(content.get("_meta"), uri)?;
        let html = content
            .get("text")
            .and_then(Value::as_str)
            .ok_or("resource text")?;
        ensure_eq!(
            resource.get("size"),
            Some(&json!(u64::try_from(html.len())?))
        );
        assert_safe_html(uri, html)?;
    }

    let (tpl_status, tpl_reply) =
        send_anonymous(&fixture, "resources/templates/list", json!({})).await?;
    ensure_eq!(tpl_status, StatusCode::OK);
    ensure_eq!(
        tpl_reply.pointer("/result/resourceTemplates"),
        Some(&json!([]))
    );

    // Cursor rejection and unknown resource privacy checks.
    for method in ["resources/list", "resources/templates/list"] {
        let (status, reply) = fixture
            .request(method, json!({"cursor": "SYNTHETIC_PRIVATE_CURSOR"}), TOKEN)
            .await?;
        ensure_eq!(status, StatusCode::OK);
        ensure_eq!(reply.pointer("/error/code"), Some(&json!(-32_602_i32)));
        ensure!(!reply.to_string().contains("SYNTHETIC_PRIVATE_"));
    }

    let (unknown_status, unknown_reply) = fixture
        .request(
            "resources/read",
            json!({"uri": "ui://logbrew/SYNTHETIC_PRIVATE_URI"}),
            TOKEN,
        )
        .await?;
    ensure_eq!(unknown_status, StatusCode::OK);
    ensure_eq!(
        unknown_reply.pointer("/error/code"),
        Some(&json!(-32_602_i32))
    );
    ensure!(!unknown_reply.to_string().contains("SYNTHETIC_PRIVATE_"));

    // Legacy 2025-11-25 clients keep JSON-RPC -32002 for unknown resources.
    let legacy_req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("Host", "resource.example")
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2025-11-25")
        .body(Body::from(
            json!({"jsonrpc":"2.0","id":7_u32,"method":"resources/read",
                "params":{"uri":"ui://logbrew/SYNTHETIC_PRIVATE_LEGACY"}})
            .to_string(),
        ))?;
    let legacy_resp = fixture.router().clone().oneshot(legacy_req).await?;
    ensure_eq!(legacy_resp.status(), StatusCode::OK);
    let legacy_bytes = to_bytes(legacy_resp.into_body(), 16 << 10).await?;
    let legacy_json: Value = serde_json::from_slice(&legacy_bytes)?;
    ensure_eq!(
        legacy_json.pointer("/error/code"),
        Some(&json!(-32_002_i32))
    );
    ensure!(!legacy_json.to_string().contains("SYNTHETIC_PRIVATE_"));
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
    Ok(())
}
