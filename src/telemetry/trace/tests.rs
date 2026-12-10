//! Strict W3C `traceparent` and `tracestate` parser boundaries and redaction.

use axum::http::{HeaderMap, HeaderValue};

use super::{IncomingTrace, TraceHeaders, TraceParent};

const VALID_TP: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

/// # Panics
/// Panics if valid W3C `traceparent` headers fail to parse or malformed ones are accepted.
#[test]
fn traceparent_parses_strict_w3c_v00_and_rejects_malformed_values() {
    let parsed = TraceParent::parse(&format!(" \t{VALID_TP}\t ")).expect("valid traceparent");
    assert_eq!(parsed.trace_id(), 0x4bf9_2f35_77b3_4da6_a3ce_929d_0e0e_4736);
    assert_eq!(parsed.parent_id(), 0x00f0_67aa_0ba9_02b7);
    assert_eq!(
        parsed
            .header_value()
            .as_ref()
            .and_then(|value| value.to_str().ok()),
        Some(VALID_TP)
    );

    let unsampled = TraceParent::parse("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00")
        .expect("unsampled traceparent");
    assert_eq!(
        unsampled
            .header_value()
            .as_ref()
            .and_then(|value| value.to_str().ok()),
        Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00")
    );

    for invalid in [
        "",
        "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
        "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00F067AA0BA902B7-01",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0A",
        "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra",
        "00-4bf92f3577b34da6a3ce929d0e0e473-00f067aa0ba902b7-01",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b-01",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-1",
    ] {
        assert_eq!(
            TraceParent::parse(invalid),
            None,
            "must reject invalid traceparent: {invalid}"
        );
    }
}

/// # Panics
/// Panics if `tracestate` validation, member/size bounds, duplicate-key rejection,
/// or `Debug` redaction fail.
#[test]
fn incoming_trace_validates_tracestate_bounds_and_redacts_debug() {
    let mut headers = HeaderMap::new();
    let _: bool = headers.append("traceparent", HeaderValue::from_static(VALID_TP));
    let _: bool = headers.append(
        "tracestate",
        HeaderValue::from_static(" rojo=00f067aa0ba902b7 , , 1tenant@vendor=abc "),
    );
    let _: bool = headers.append("tracestate", HeaderValue::from_static("congo=t61rcWkgMzE"));
    let incoming = IncomingTrace::from_headers(&headers);
    assert!(incoming.parent().is_some());
    assert_eq!(
        incoming
            .tracestate()
            .as_ref()
            .and_then(|value| value.to_str().ok()),
        Some("rojo=00f067aa0ba902b7,1tenant@vendor=abc,congo=t61rcWkgMzE")
    );
    assert_eq!(format!("{incoming:?}"), "incoming trace [redacted]");
    let outbound = TraceHeaders::new(
        incoming.parent().and_then(TraceParent::header_value),
        incoming.tracestate(),
    );
    assert_eq!(format!("{outbound:?}"), "trace headers [redacted]");

    let max_members = (0_u8..32_u8)
        .map(|index| format!("k{index}=v"))
        .collect::<Vec<_>>()
        .join(",");
    let too_many_members = (0_u8..33_u8)
        .map(|index| format!("k{index}=v"))
        .collect::<Vec<_>>()
        .join(",");
    let exact_512 = format!("a={},b={}", "x".repeat(254), "y".repeat(253));
    assert_eq!(exact_512.len(), 512);
    let over_512 = format!("a={},b={}", "x".repeat(254), "y".repeat(254));
    assert_eq!(over_512.len(), 513);

    for (raw, expected_some) in [
        (max_members.as_str(), true),
        (too_many_members.as_str(), false),
        (exact_512.as_str(), true),
        (over_512.as_str(), false),
        ("a=1,a=2", false),
        ("A=1", false),
        ("a=bad\tvalue", false),
        ("a= ", false),
        ("a=bad=value", false),
        ("a=", false),
        ("tenant@1system=v", false),
        (" , , ", false),
    ] {
        let mut case_headers = HeaderMap::new();
        let _: bool = case_headers.append("traceparent", HeaderValue::from_static(VALID_TP));
        let _: bool = case_headers.append(
            "tracestate",
            HeaderValue::from_str(raw).expect("valid header bytes"),
        );
        let parsed = IncomingTrace::from_headers(&case_headers);
        assert!(parsed.parent().is_some(), "parent stays valid for {raw}");
        assert_eq!(
            parsed.tracestate().is_some(),
            expected_some,
            "unexpected tracestate outcome for {raw}"
        );
    }
}
