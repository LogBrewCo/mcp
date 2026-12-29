//! Clients that speak MCP 2025-06-18 or 2025-11-25: the `initialize` handshake,
//! then stateless requests without sessions, under the same authorization.

use alloc::collections::BTreeSet;
use core::sync::atomic::Ordering;

use axum::{
    body::{Body, to_bytes},
    http::{HeaderMap, HeaderValue, Request, StatusCode},
};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use super::http::{Fixture, OPEN, TOKEN};

type TestResult<T> = Result<T, Box<dyn core::error::Error + Send + Sync>>;

/// Send a request as a legacy client does: no per-request metadata, and the
/// negotiated version header after `initialize`.
///
/// # Errors
/// Returns a request construction, router or bounded response-body read error.
///
/// # Panics
/// Fails if the response repeats the synthetic delegated credential.
pub async fn send(
    fixture: &Fixture,
    version: Option<&str>,
    token: Option<&str>,
    message: &Value,
) -> TestResult<(StatusCode, Value, HeaderMap)> {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("Host", "resource.example")
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream");
    if let Some(version) = version {
        builder = builder.header("MCP-Protocol-Version", version);
    }
    if let Some(token) = token {
        builder = builder.header("Authorization", format!("Bearer {token}"));
    }
    let request = builder.body(Body::from(message.to_string()))?;
    let response = fixture.router().clone().oneshot(request).await?;
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 5 << 20).await?;
    assert!(!String::from_utf8_lossy(&bytes).contains(TOKEN));
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Ok((status, value, headers))
}

pub fn initialize(version: &str) -> Value {
    json!({"jsonrpc":"2.0","id":1_u32,"method":"initialize","params":{
        "protocolVersion":version,"capabilities":{},
        "clientInfo":{"name":"synthetic-legacy","version":"1"}}})
}

fn execute() -> Value {
    json!({"jsonrpc":"2.0","id":3_u32,"method":"tools/call","params":{
        "name":"execute","arguments":{"operation":"logs.read.v1","input":{}}}})
}

#[tokio::test]
/// # Panics
///
/// Panics if a 2025-06-18 or 2025-11-25 client cannot initialize, list the tool
/// and execute a read without a session, or if the server creates a session.
/// Also panics if `initialize` names the server differently from the registry
/// entry in `server.json` (clients show this title and icon for the
/// connection), omits light or dark HTTPS SVG/PNG icons, or drops the
/// instructions that tell an agent where to start.
async fn legacy_clients_initialize_list_and_execute_without_sessions() {
    let registry: Value =
        serde_json::from_str(include_str!("../../server.json")).expect("server.json");
    for version in ["2025-06-18", "2025-11-25"] {
        let fixture = Fixture::new().await.expect("fixture");
        let (init_status, init, init_headers) =
            send(&fixture, None, Some(TOKEN), &initialize(version))
                .await
                .expect("initialize");
        assert_eq!(init_status, StatusCode::OK, "{version}: {init}");
        assert_eq!(
            init.pointer("/result/protocolVersion"),
            Some(&json!(version))
        );
        assert!(init.pointer("/result/capabilities/tools").is_some());
        assert!(init_headers.get("Mcp-Session-Id").is_none());
        assert_eq!(
            init_headers.get("Cache-Control").map(HeaderValue::as_bytes),
            Some(b"no-store".as_slice())
        );
        assert_registry_identity(&init, &registry);

        let initialized = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
        let (notified, _, _) = send(&fixture, Some(version), Some(TOKEN), &initialized)
            .await
            .expect("initialized");
        assert_eq!(notified, StatusCode::ACCEPTED, "{version}");

        let list = json!({"jsonrpc":"2.0","id":2_u32,"method":"tools/list","params":{}});
        let (list_status, tools, _) = send(&fixture, Some(version), Some(TOKEN), &list)
            .await
            .expect("tools/list");
        assert_eq!(list_status, StatusCode::OK, "{version}: {tools}");
        let names: Vec<&Value> = tools
            .pointer("/result/tools")
            .and_then(Value::as_array)
            .map_or_default(|items| items.iter().filter_map(|tool| tool.get("name")).collect());
        assert_eq!(names, [&json!("logs_read")]);

        let (call_status, result, _) = send(&fixture, Some(version), Some(TOKEN), &execute())
            .await
            .expect("tools/call");
        assert_eq!(call_status, StatusCode::OK, "{version}: {result}");
        assert_eq!(
            result.pointer("/result/structuredContent/data/count"),
            Some(&json!(3_i32))
        );
        assert_eq!(fixture.state().calls().load(Ordering::SeqCst), 1);
    }
}

/// Assert that server icons cover light and dark SVG and PNG variants on the
/// canonical HTTPS host with valid sizes.
///
/// # Panics
///
/// Panics if any icon omits required fields, uses a foreign host, declares an
/// invalid theme, MIME type, or size, or leaves a variant uncovered.
fn assert_registry_icons(icons: &[Value]) {
    let mut coverage = BTreeSet::new();
    for icon in icons {
        let src = icon.get("src").and_then(Value::as_str).expect("icon src");
        let mime = icon
            .get("mimeType")
            .and_then(Value::as_str)
            .expect("icon mimeType");
        let theme = icon
            .get("theme")
            .and_then(Value::as_str)
            .expect("icon theme");
        let sizes = icon
            .get("sizes")
            .and_then(Value::as_array)
            .expect("icon sizes");
        assert!(
            src.starts_with("https://logbrew.co/"),
            "unexpected host: {src}"
        );
        assert!(
            matches!(theme, "light" | "dark"),
            "unexpected theme: {theme}"
        );
        match mime {
            "image/svg+xml" => assert_eq!(sizes, &[json!("any")]),
            "image/png" => assert_eq!(sizes, &[json!("512x512")]),
            other => panic!("unexpected icon mimeType: {other}"),
        }
        let _inserted: bool = coverage.insert((mime, theme));
    }
    let expected = BTreeSet::from([
        ("image/svg+xml", "light"),
        ("image/svg+xml", "dark"),
        ("image/png", "light"),
        ("image/png", "dark"),
    ]);
    assert_eq!(coverage, expected);
}

/// Check that an `initialize` result names the server as its registry entry does.
///
/// # Panics
///
/// Panics if `serverInfo` differs from the registry entry in `server.json`,
/// omits light or dark HTTPS SVG/PNG icons, or the instructions change.
fn assert_registry_identity(init: &Value, registry: &Value) {
    let info = init.pointer("/result/serverInfo").expect("serverInfo");
    assert_eq!(info.get("version"), Some(&json!(env!("CARGO_PKG_VERSION"))));
    for field in ["title", "version", "description", "icons", "websiteUrl"] {
        assert_eq!(info.get(field), registry.get(field), "serverInfo.{field}");
    }
    assert_registry_icons(
        info.get("icons")
            .and_then(Value::as_array)
            .expect("icons array"),
    );
    assert_eq!(
        init.pointer("/result/instructions"),
        Some(&json!(logbrew_mcp::protocol::INSTRUCTIONS))
    );
}

#[tokio::test]
/// # Panics
///
/// Panics if the Server Card stops serving the hybrid SEP-2127 and SEP-1649
/// document (registry metadata, host remote, protocol versions, `serverInfo`,
/// `capabilities`, OAuth `authentication`, and compact `tools` without
/// `outputSchema` or `_meta`), emits `$schema`, accepts a method other than
/// GET, or starts introspection or upstream work.
async fn server_card_repeats_the_registry_entry_for_this_host() {
    let catalog_bytes = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/catalog/operations.json"
    ))
    .expect("catalog");
    let fixture = Fixture::with_catalog(catalog_bytes).await.expect("fixture");
    let claims = fixture.authority().expect("issuer claims");
    let issuer = claims.get("iss").expect("issuer");
    let list = json!({"jsonrpc":"2.0","id":2_u32,"method":"tools/list","params":{}});
    let (list_status, listed, _) = send(&fixture, Some("2025-11-25"), None, &list)
        .await
        .expect("tools/list");
    assert_eq!(list_status, StatusCode::OK, "{listed}");
    let compact_tools: Vec<Value> = listed
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .expect("listed tools")
        .iter()
        .map(|tool| {
            let mut object = tool.as_object().expect("tool object").clone();
            drop(object.remove("outputSchema"));
            drop(object.remove("_meta"));
            Value::Object(object)
        })
        .collect();
    assert_eq!(compact_tools.len(), 40);
    for tool in &compact_tools {
        assert!(tool.get("name").and_then(Value::as_str).is_some());
        assert!(tool.get("title").and_then(Value::as_str).is_some());
        assert!(tool.get("description").and_then(Value::as_str).is_some());
        assert!(tool.get("inputSchema").and_then(Value::as_object).is_some());
        let annotations = tool
            .get("annotations")
            .and_then(Value::as_object)
            .expect("tool annotations");
        for hint in [
            "readOnlyHint",
            "destructiveHint",
            "idempotentHint",
            "openWorldHint",
        ] {
            assert!(
                annotations.get(hint).and_then(Value::as_bool).is_some(),
                "missing boolean annotation {hint}"
            );
        }
        assert!(tool.get("outputSchema").is_none());
        assert!(tool.get("_meta").is_none());
    }

    let mut expected: Value =
        serde_json::from_str(include_str!("../../server.json")).expect("server.json");
    let fields = expected.as_object_mut().expect("server.json object");
    drop(fields.remove("$schema"));
    for (field, value) in [
        (
            "remotes",
            json!([{"type":"streamable-http","url":"https://resource.example/mcp"}]),
        ),
        ("protocolVersion", json!("2026-07-28")),
        (
            "supportedProtocolVersions",
            json!(["2026-07-28", "2025-11-25", "2025-06-18"]),
        ),
        (
            "serverInfo",
            json!({
                "name": "logbrew-mcp",
                "title": "LogBrew",
                "version": env!("CARGO_PKG_VERSION"),
            }),
        ),
        (
            "capabilities",
            json!({
                "tools": {"listChanged": false},
                "resources": {"subscribe": false, "listChanged": false},
                "prompts": {"listChanged": false},
            }),
        ),
        (
            "authentication",
            json!({
                "required": true,
                "schemes": ["oauth2", "bearer"],
                "oauthProtectedResource": "https://resource.example/.well-known/oauth-protected-resource/mcp",
                "authorizationServers": [issuer],
                "scopesSupported": ["read", "write"],
            }),
        ),
        ("tools", Value::Array(compact_tools)),
    ] {
        drop(fields.insert(field.to_owned(), value));
    }

    for path in ["/mcp/server-card", "/.well-known/mcp/server-card.json"] {
        let card = |method: &str| {
            Request::builder()
                .method(method)
                .uri(path)
                .header("Host", "resource.example")
                .body(Body::empty())
                .expect("card request")
        };
        let response = fixture
            .router()
            .clone()
            .oneshot(card("GET"))
            .await
            .expect("card");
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
        let bytes = to_bytes(response.into_body(), 128 << 10)
            .await
            .expect("bounded card");
        let value: Value = serde_json::from_slice(&bytes).expect("card JSON");
        assert!(value.get("$schema").is_none(), "{path}");
        assert_eq!(value, expected, "{path}");
        let refused = fixture
            .router()
            .clone()
            .oneshot(card("POST"))
            .await
            .expect("refused card");
        assert_eq!(refused.status(), StatusCode::METHOD_NOT_ALLOWED, "{path}");
        assert_eq!(
            refused.headers().get("Cache-Control").expect("cache"),
            "no-store",
            "{path}"
        );
        assert!(
            refused
                .headers()
                .get("Access-Control-Allow-Origin")
                .is_none(),
            "{path}"
        );
        assert!(
            refused
                .headers()
                .get("Cross-Origin-Resource-Policy")
                .is_none(),
            "{path}"
        );
    }
    assert_eq!(fixture.state().verifies().load(Ordering::SeqCst), 0);
    assert_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);

    let multi = Fixture::for_resources(
        vec![
            "https://primary.example/mcp".to_owned(),
            "https://mirror.example/mcp".to_owned(),
        ],
        OPEN,
    )
    .await
    .expect("multi-host fixture");
    let mirror_response = multi
        .router()
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/.well-known/mcp/server-card.json")
                .header("Host", "mirror.example")
                .body(Body::empty())
                .expect("mirror card request"),
        )
        .await
        .expect("mirror card");
    assert_eq!(mirror_response.status(), StatusCode::OK);
    let mirror_bytes = to_bytes(mirror_response.into_body(), 128 << 10)
        .await
        .expect("mirror card body");
    let mirror_card: Value = serde_json::from_slice(&mirror_bytes).expect("mirror card JSON");
    assert_eq!(
        mirror_card.get("remotes"),
        Some(&json!([{"type":"streamable-http","url":"https://mirror.example/mcp"}]))
    );
    assert_eq!(
        mirror_card.pointer("/authentication/oauthProtectedResource"),
        Some(&json!(
            "https://mirror.example/.well-known/oauth-protected-resource/mcp"
        ))
    );
}

#[tokio::test]
/// # Panics
///
/// Panics if a legacy client without a token cannot initialize and list the
/// tools, or if its tool call reaches the handler or is answered without the
/// OAuth challenge.
async fn legacy_clients_list_without_a_token_and_need_oauth_to_call() {
    let fixture = Fixture::new().await.expect("fixture");
    let initialized = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
    let list = json!({"jsonrpc":"2.0","id":2_u32,"method":"tools/list","params":{}});
    for (version, message, expected) in [
        (None, initialize("2025-11-25"), StatusCode::OK),
        (Some("2025-11-25"), initialized, StatusCode::ACCEPTED),
        (Some("2025-11-25"), list, StatusCode::OK),
        (Some("2025-11-25"), execute(), StatusCode::UNAUTHORIZED),
    ] {
        let (status, body, headers) = send(&fixture, version, None, &message)
            .await
            .expect("response");
        assert_eq!(status, expected, "{message}: {body}");
        assert_eq!(
            headers.get("WWW-Authenticate").is_some(),
            expected == StatusCode::UNAUTHORIZED,
            "{message}"
        );
    }
    assert_eq!(fixture.state().verifies().load(Ordering::SeqCst), 0);
    assert_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
}

#[tokio::test]
/// # Panics
///
/// Panics if versions older than 2025-06-18, which lack the OAuth resource
/// indicator and structured tool results, start being accepted.
async fn versions_before_2025_06_18_are_refused() {
    let fixture = Fixture::new().await.expect("fixture");
    for version in ["2024-11-05", "2025-03-26"] {
        let (status, response, _) = send(&fixture, None, Some(TOKEN), &initialize(version))
            .await
            .expect("initialize");
        let negotiated = response.pointer("/result/protocolVersion");
        assert!(
            status != StatusCode::OK || negotiated != Some(&json!(version)),
            "{version} was accepted: {response}"
        );
    }
    assert_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
}

/// Assert that one legacy protocol version has no Skills extension.
///
/// # Panics
///
/// Panics if a client on this version is told about the Skills extension,
/// gets an answer to a skills method, reads a skill file, or sees other
/// capabilities or resources than before the extension existed.
async fn assert_no_skills(version: &str) {
    let skill = "skill://debug-production/SKILL.md";
    let request = |method: &str, params: Value| json!({"jsonrpc":"2.0","id":4_u32,"method":method,"params":params});
    let not_found = |message: &str| (StatusCode::OK, json!({"code":-32601_i32,"message":message}));
    let fixture = Fixture::new().await.expect("fixture");
    let (_, init, _) = send(&fixture, None, Some(TOKEN), &initialize(version))
        .await
        .expect("initialize");
    assert_eq!(
        init.pointer("/result/capabilities"),
        Some(&json!({"prompts":{},"resources":{},"tools":{}})),
        "{version}"
    );
    let resource_not_found = json!({"code":-32002_i32,"message":"unknown resource"});
    // A stateless request can name a legacy version in its own metadata.
    let inline = json!({"_meta":{
        "io.modelcontextprotocol/protocolVersion":version,
        "io.modelcontextprotocol/clientInfo":{"name":"synthetic-legacy","version":"1"},
        "io.modelcontextprotocol/clientCapabilities":{}}});
    for (token, message, expected) in [
        (
            Some(TOKEN),
            request("skills/list", json!({})),
            not_found("skills/list"),
        ),
        (
            Some(TOKEN),
            request("skills/get", json!({"uri":skill})),
            not_found("skills/get"),
        ),
        (
            Some(TOKEN),
            request("skills/get", json!({})),
            not_found("unknown method"),
        ),
        (
            Some(TOKEN),
            request("resources/read", json!({"uri":skill})),
            (StatusCode::OK, resource_not_found),
        ),
        (
            Some(TOKEN),
            request("skills/list", inline.clone()),
            (StatusCode::NOT_FOUND, not_found("skills/list").1),
        ),
        (
            None,
            request("skills/list", json!({})),
            (StatusCode::UNAUTHORIZED, Value::Null),
        ),
        (
            None,
            request("skills/list", inline),
            (StatusCode::UNAUTHORIZED, Value::Null),
        ),
    ] {
        let (status, body, headers) = send(&fixture, Some(version), token, &message)
            .await
            .expect("response");
        let error = body.get("error").filter(|error| error.is_object()).cloned();
        assert_eq!(
            (status, error.unwrap_or_default()),
            expected,
            "{version} {message}"
        );
        assert_eq!(
            headers.get("WWW-Authenticate").is_some(),
            token.is_none(),
            "{version} {message}"
        );
    }
    let list = request("resources/list", json!({}));
    let (_, listed, _) = send(&fixture, Some(version), Some(TOKEN), &list)
        .await
        .expect("resources/list");
    let uris: Vec<&str> = listed
        .pointer("/result/resources")
        .and_then(Value::as_array)
        .map_or_default(|items| {
            items
                .iter()
                .filter_map(|item| item.get("uri")?.as_str())
                .collect()
        });
    assert_eq!(uris.len(), 4, "{version}");
    assert!(uris.iter().all(|uri| uri.starts_with("ui://")), "{version}");
    assert_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
}

#[tokio::test]
/// # Panics
///
/// Panics if a 2025-06-18 or 2025-11-25 client sees any part of the Skills
/// extension. This test passes with and without the extension in the server.
async fn legacy_clients_see_no_skills() {
    for version in ["2025-06-18", "2025-11-25"] {
        assert_no_skills(version).await;
    }
}
