//! W3C Trace Context propagation across MCP requests, tool executions, and upstream API calls.

use alloc::sync::Arc;
use core::time::Duration;
use std::{net::TcpListener, sync::Mutex};

use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
};
use rustls::pki_types::{CertificateDer, pem::PemObject as _};
use serde_json::{Value, json};
use tokio::task::JoinHandle;

use crate::http::{Fixture, TOKEN};

const INGEST_KEY: &str = "SYNTHETIC_INGEST_KEY";
const INCOMING_TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const INCOMING_PARENT_ID: &str = "00f067aa0ba902b7";
const INCOMING_TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
const INCOMING_TRACESTATE: &str = "rojo=00f067aa0ba902b7,congo=t61rcWkgMzE";

type Received = Arc<Mutex<Vec<Value>>>;

async fn receive(State(received): State<Received>, body: Bytes) -> StatusCode {
    let value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let Ok(mut batches) = received.lock() else {
        return StatusCode::INTERNAL_SERVER_ERROR;
    };
    batches.push(value);
    StatusCode::ACCEPTED
}

fn exported_events(received: &Received) -> Vec<Value> {
    received.lock().map_or_default(|batches| {
        batches
            .iter()
            .filter_map(|batch| batch.get("events").and_then(Value::as_array))
            .flatten()
            .cloned()
            .collect()
    })
}

fn call_params() -> Value {
    json!({"name":"execute","arguments":{"operation":"logs.read.v1","input":{}}})
}

/// # Panics
/// Panics if the expected span string attribute is absent.
fn field<'event>(event: &'event Value, pointer: &str) -> &'event str {
    event
        .pointer(pointer)
        .and_then(Value::as_str)
        .expect("span field")
}

/// # Panics
/// Panics if the string is not fixed-width nonzero lowercase hexadecimal.
fn assert_nonzero_lower_hex(value: &str, width: usize) {
    assert_eq!(value.len(), width, "unexpected hex length for {value}");
    assert!(
        value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')),
        "expected lowercase hex: {value}"
    );
    assert!(
        value.bytes().any(|byte| byte != b'0'),
        "expected nonzero hex: {value}"
    );
}

/// Start a local HTTPS ingest server and wire the fixture's telemetry exporter to it.
///
/// # Panics
/// Panics if binding the local listener, generating TLS material, or starting the exporter fails.
async fn start_ingest(
    fixture: &Fixture,
) -> (Received, JoinHandle<std::io::Result<()>>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("ingest listener");
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let port = listener.local_addr().expect("ingest address").port();
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("ingest certificate");
    let pem = certificate.cert.pem();
    let tls = axum_server::tls_rustls::RustlsConfig::from_pem(
        pem.as_bytes().to_vec(),
        certificate.signing_key.serialize_pem().as_bytes().to_vec(),
    )
    .await
    .expect("ingest TLS");
    let received = Received::default();
    let ingest = Router::new()
        .route("/v1/events", post(receive))
        .with_state(Arc::clone(&received));
    let server = tokio::spawn(
        axum_server::from_tcp_rustls(listener, tls)
            .expect("ingest server")
            .serve(ingest.into_make_service()),
    );
    let exporter = fixture
        .telemetry()
        .export(
            &format!("https://localhost:{port}/v1/events"),
            INGEST_KEY.as_bytes(),
            Some(CertificateDer::from_pem_slice(pem.as_bytes()).expect("certificate DER")),
        )
        .expect("exporter");
    let exporting = tokio::spawn(exporter.run());
    (received, server, exporting)
}

/// # Panics
/// Panics if one call's request span, execute span, and upstream trace headers do not match.
fn assert_traced_call(fixture: &Fixture, index: usize, req_span: &Value, exec_span: &Value) {
    let trace_id = field(req_span, "/attributes/traceId");
    let req_span_id = field(req_span, "/attributes/spanId");
    let exec_span_id = field(exec_span, "/attributes/spanId");
    assert_nonzero_lower_hex(trace_id, 32);
    assert_nonzero_lower_hex(req_span_id, 16);
    assert_nonzero_lower_hex(exec_span_id, 16);
    assert_eq!(field(exec_span, "/attributes/traceId"), trace_id);
    assert_ne!(exec_span_id, req_span_id);
    assert_eq!(
        exec_span
            .pointer("/attributes/parentSpanId")
            .and_then(Value::as_str),
        Some(req_span_id)
    );
    assert_eq!(
        exec_span
            .pointer("/attributes/context/trace/parentSpanId")
            .and_then(Value::as_str),
        Some(req_span_id)
    );
    assert_ne!(req_span.get("id"), exec_span.get("id"));
    assert_eq!(
        fixture
            .state()
            .introspection_traceparents()
            .get(index)
            .and_then(Option::as_deref),
        Some(format!("00-{trace_id}-{req_span_id}-01").as_str())
    );
    assert_eq!(
        fixture
            .state()
            .traceparents()
            .get(index)
            .and_then(Option::as_deref),
        Some(format!("00-{trace_id}-{exec_span_id}-01").as_str())
    );
    let expected_state = (index == 1).then_some(INCOMING_TRACESTATE);
    assert_eq!(
        fixture
            .state()
            .introspection_tracestates()
            .get(index)
            .and_then(Option::as_deref),
        expected_state
    );
    assert_eq!(
        fixture
            .state()
            .tracestates()
            .get(index)
            .and_then(Option::as_deref),
        expected_state
    );
    if index == 1 {
        assert_eq!(trace_id, INCOMING_TRACE_ID);
        assert_eq!(
            req_span
                .pointer("/attributes/parentSpanId")
                .and_then(Value::as_str),
            Some(INCOMING_PARENT_ID)
        );
    } else {
        assert_ne!(trace_id, INCOMING_TRACE_ID);
        assert!(req_span.pointer("/attributes/parentSpanId").is_none());
    }
}

/// # Panics
/// Panics if the failed introspection request span and issue do not match `/introspect`.
fn assert_failed_introspection(fixture: &Fixture, events: &[Value], failed_req: &Value) {
    let trace_id = field(failed_req, "/attributes/traceId");
    let span_id = field(failed_req, "/attributes/spanId");
    assert_eq!(field(failed_req, "/attributes/status"), "error");
    assert_eq!(
        fixture
            .state()
            .introspection_traceparents()
            .get(4)
            .and_then(Option::as_deref),
        Some(format!("00-{trace_id}-{span_id}-01").as_str())
    );
    let issue = events
        .iter()
        .find(|event| event.get("type").and_then(Value::as_str) == Some("issue"))
        .expect("failed introspection issue");
    assert_eq!(field(issue, "/attributes/context/trace/traceId"), trace_id);
    assert_eq!(field(issue, "/attributes/context/trace/spanId"), span_id);
}

#[tokio::test]
/// # Panics
///
/// Panics if exported MCP request and execute spans do not share one trace,
/// if introspection or execution API requests miss matching `traceparent` or
/// `tracestate` headers, if malformed incoming headers break execution or leak,
/// or if `tracestate` or tokens appear in exported telemetry.
async fn exported_spans_and_all_upstream_calls_propagate_w3c_trace_context() {
    let fixture = Fixture::new().await.expect("fixture");
    let (received, server, exporting) = start_ingest(&fixture).await;

    let cases: [&[(&str, &str)]; 4] = [
        &[],
        &[
            ("traceparent", INCOMING_TRACEPARENT),
            ("tracestate", INCOMING_TRACESTATE),
        ],
        &[
            (
                "traceparent",
                "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            ),
            ("tracestate", "vendor=SYNTHETIC_PRIVATE_STATE"),
        ],
        &[
            ("traceparent", INCOMING_TRACEPARENT),
            (
                "traceparent",
                "00-11111111111111111111111111111111-2222222222222222-01",
            ),
            ("tracestate", INCOMING_TRACESTATE),
        ],
    ];
    for extra in cases {
        let (status, _) = fixture
            .request_with_headers("tools/call", call_params(), TOKEN, extra)
            .await
            .expect("tool call");
        assert_eq!(status, StatusCode::OK);
    }

    fixture
        .introspection_reply(
            StatusCode::SERVICE_UNAVAILABLE,
            String::new(),
            HeaderMap::new(),
        )
        .expect("failing introspection");
    let (status, _) = fixture
        .request("tools/call", call_params(), TOKEN)
        .await
        .expect("failed introspection call");
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    let mut waited = Duration::ZERO;
    while exported_events(&received).len() < 10 && waited < Duration::from_secs(10) {
        tokio::time::sleep(Duration::from_millis(50)).await;
        waited += Duration::from_millis(50);
    }
    exporting.abort();
    server.abort();

    let events = exported_events(&received);
    assert_eq!(events.len(), 10, "expected 10 exported events");
    let request_spans: Vec<&Value> = events
        .iter()
        .filter(|event| {
            event.get("type").and_then(Value::as_str) == Some("span")
                && event.pointer("/attributes/name").and_then(Value::as_str) == Some("mcp request")
        })
        .collect();
    let execute_spans: Vec<&Value> = events
        .iter()
        .filter(|event| {
            event.get("type").and_then(Value::as_str) == Some("span")
                && event.pointer("/attributes/name").and_then(Value::as_str)
                    == Some("mcp execute logs.read.v1")
        })
        .collect();
    assert_eq!(request_spans.len(), 5);
    assert_eq!(execute_spans.len(), 4);

    for (index, (req_span, exec_span)) in request_spans.iter().zip(execute_spans.iter()).enumerate()
    {
        assert_traced_call(&fixture, index, req_span, exec_span);
    }
    assert_failed_introspection(&fixture, &events, request_spans.get(4).expect("failed req"));

    let serialized = Value::from(events).to_string();
    for prohibited in [
        "rojo",
        "congo",
        "SYNTHETIC_PRIVATE_STATE",
        TOKEN,
        "synthetic-client",
    ] {
        assert!(!serialized.contains(prohibited), "{prohibited} leaked");
    }
}

#[tokio::test]
/// # Panics
///
/// Panics if incoming valid `traceparent`/`tracestate` headers are not forwarded
/// when telemetry export is inactive, or if malformed headers are forwarded.
async fn incoming_trace_context_forwards_without_export_and_drops_malformed_headers() {
    let fixture = Fixture::new().await.expect("fixture");

    let cases: [&[(&str, &str)]; 4] = [
        &[
            ("traceparent", INCOMING_TRACEPARENT),
            ("tracestate", INCOMING_TRACESTATE),
        ],
        &[
            ("traceparent", INCOMING_TRACEPARENT),
            ("tracestate", "INVALID_UPPER=value"),
        ],
        &[
            (
                "traceparent",
                "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            ),
            ("tracestate", INCOMING_TRACESTATE),
        ],
        &[("tracestate", INCOMING_TRACESTATE)],
    ];
    for extra in cases {
        let (status, _) = fixture
            .request_with_headers("tools/call", call_params(), TOKEN, extra)
            .await
            .expect("tool call");
        assert_eq!(status, StatusCode::OK);
    }

    let expected_parents = vec![
        Some(INCOMING_TRACEPARENT.to_owned()),
        Some(INCOMING_TRACEPARENT.to_owned()),
        None,
        None,
    ];
    let expected_states = vec![Some(INCOMING_TRACESTATE.to_owned()), None, None, None];
    assert_eq!(
        fixture.state().introspection_traceparents(),
        expected_parents
    );
    assert_eq!(fixture.state().traceparents(), expected_parents);
    assert_eq!(fixture.state().introspection_tracestates(), expected_states);
    assert_eq!(fixture.state().tracestates(), expected_states);
}
