//! Unreadable messages keep protocol errors private and allow valid recovery.

use core::sync::atomic::Ordering;

use axum::{
    body::{Body, to_bytes},
    http::{StatusCode, header},
};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use super::http::{Fixture, TOKEN, request_message};

fn params() -> Value {
    json!({"name":"execute","arguments":{"operation":"logs.read.v1","input":{}}})
}

const INVALID_MESSAGES: &[(&[u8], i32, Option<i32>)] = &[
    (b"", -32_700_i32, None),
    (b" \r\n\t", -32_700_i32, None),
    (b"{\"private\":\"SYNTHETIC_PRIVATE_MARKER\"", -32_700_i32, None),
    (b"{\"private\":\"\xff\"}", -32_700_i32, None),
    (b"{} {}", -32_700_i32, None),
    (b"[]", -32_600_i32, None),
    (b"[{},{}]", -32_600_i32, None),
    (b"\"SYNTHETIC_PRIVATE_MARKER\"", -32_600_i32, None),
    (b"null", -32_600_i32, None),
    (b"{\"private\":1,\"priv\\u0061te\":2}", -32_600_i32, None),
    (
        br#"{"private":{"$serde_json::private::RawValue":"1"}}"#,
        -32_600_i32,
        None,
    ),
    (
        br#"{"private":{"a":1,"$serde_json::private::RawValue":"1"}}"#,
        -32_600_i32,
        None,
    ),
    (
        br#"{"jsonrpc":"2.0","id":1,"result":{"private":"SYNTHETIC_PRIVATE_MARKER"}}"#,
        -32_600_i32,
        Some(1_i32),
    ),
    (
        br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"SYNTHETIC_PRIVATE_MARKER"}}"#,
        -32_600_i32,
        Some(1_i32),
    ),
    (
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"execute","arguments":{"operation":"logs.read.v1","input":{}},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}},"result":{"private":"SYNTHETIC_PRIVATE_MARKER"}}"#,
        -32_600_i32,
        Some(1_i32),
    ),
    (
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"execute","arguments":{"operation":"logs.read.v1","input":{}},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}},"error":{"code":-32603,"message":"SYNTHETIC_PRIVATE_MARKER"}}"#,
        -32_600_i32,
        Some(1_i32),
    ),
];

#[tokio::test]
/// # Panics
/// Fails if unreadable JSON or malformed client-response shapes lose their
/// error code, reveal private bytes, start execution, change response bounds,
/// or prevent valid-request recovery.
async fn unreadable_json_returns_protocol_errors_and_recovers() {
    let fixture = Fixture::new().await.expect("fixture");
    for &(bytes, code, expected_id) in INVALID_MESSAGES {
        let mut request = request_message(1, "tools/call", params(), TOKEN).expect("request");
        *request.body_mut() = Body::from(bytes.to_vec());
        let response = fixture
            .router()
            .clone()
            .oneshot(request)
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).expect("type"),
            "application/json"
        );
        assert_eq!(
            response
                .headers()
                .get(header::CACHE_CONTROL)
                .expect("cache"),
            "no-store"
        );
        let response_bytes = to_bytes(response.into_body(), 256)
            .await
            .expect("bounded error");
        let value: Value = serde_json::from_slice(&response_bytes).expect("protocol error");
        assert_eq!(value.get("jsonrpc"), Some(&json!("2.0")));
        assert_eq!(value.pointer("/error/code"), Some(&json!(code)));
        assert_eq!(
            value.get("id"),
            Some(&expected_id.map_or(Value::Null, |id| json!(id)))
        );
        assert!(value.get("result").is_none());
        assert!(value.pointer("/error/data").is_none());
        assert!(!String::from_utf8_lossy(&response_bytes).contains("SYNTHETIC_PRIVATE_MARKER"));
        assert_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
    }
    let (status, result) = fixture
        .request("tools/call", params(), TOKEN)
        .await
        .expect("recovery");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        result.pointer("/result/structuredContent/data/count"),
        Some(&json!(3_i32))
    );
    assert_eq!(fixture.state().calls().load(Ordering::SeqCst), 1);
}
