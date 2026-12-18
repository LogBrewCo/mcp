//! HTTP validation before SDK dispatch, preserving legacy protocol support.

use axum::{
    Json,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse as _, Response},
};
use base64::Engine as _;
use serde::{Serialize, de::IgnoredAny};
use serde_json::{Value, json};

mod errors;
pub use errors::fixed_header_error;
mod identifiers;
#[cfg(fuzzing)]
pub use identifiers::round_trip_id;
pub use identifiers::{prepare_id, restore_id};

#[derive(Serialize)]
struct HttpError {
    error: &'static str,
    message: &'static str,
    next: &'static str,
}

/// Build a structured JSON HTTP error response with an actionable next step.
pub fn json_error(
    status: StatusCode,
    error: &'static str,
    message: &'static str,
    next: &'static str,
) -> Response {
    (
        status,
        Json(HttpError {
            error,
            message,
            next,
        }),
    )
        .into_response()
}

/// Build a structured JSON HTTP error response with one extra header.
pub fn json_error_with_header(
    status: StatusCode,
    header_name: header::HeaderName,
    header_value: HeaderValue,
    error: &'static str,
    message: &'static str,
    next: &'static str,
) -> Response {
    (
        status,
        [(header_name, header_value)],
        Json(HttpError {
            error,
            message,
            next,
        }),
    )
        .into_response()
}

pub fn prepare_media(headers: &mut HeaderMap) -> Option<Response> {
    if !crate::media::json(headers) {
        return Some(json_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "invalid_content_type",
            "Request Content-Type must be application/json.",
            "Set Content-Type: application/json and retry.",
        ));
    }
    // Media type tokens are case-insensitive. Normalize only after parsing;
    // the SDK's prefix check otherwise accepts unrelated JSON-like subtypes.
    drop(headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    ));
    if !acceptable(headers) {
        return Some(json_error(
            StatusCode::NOT_ACCEPTABLE,
            "not_acceptable",
            "Accept header must include application/json and text/event-stream.",
            "Set Accept: application/json, text/event-stream and retry.",
        ));
    }
    drop(headers.insert(
        header::ACCEPT,
        HeaderValue::from_static("application/json, text/event-stream"),
    ));
    None
}

pub fn prepare(headers: &HeaderMap, body: &Value) -> Option<Response> {
    if body.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || body.get("method").and_then(Value::as_str).is_none()
        || body.get("result").is_some()
        || body.get("error").is_some()
        || body.get("id").is_some_and(|id| !valid_id(id))
    {
        return Some(rpc_error(body, -32600, "invalid client request"));
    }
    if headers.get_all("mcp-protocol-version").iter().count() > 1 {
        return Some(rpc_error(body, -32020, "duplicate protocol version header"));
    }
    if let Some(response) = validate_event_name_header(headers, body) {
        return Some(response);
    }
    None
}

fn validate_event_name_header(headers: &HeaderMap, body: &Value) -> Option<Response> {
    let method = body.get("method").and_then(Value::as_str)?;
    if !matches!(
        method,
        "events/poll" | "events/subscribe" | "events/unsubscribe" | "events/stream"
    ) {
        return None;
    }
    let mut values = headers.get_all("mcp-name").iter();
    let header = match (values.next(), values.next()) {
        (_, Some(_)) => return Some(rpc_error(body, -32_020, "invalid request headers")),
        (Some(value), None) => Some(value),
        (None, None) => None,
    };
    let expected = body.pointer("/params/name").and_then(Value::as_str);
    let required = client_declares_events(body);
    let Some(header) = header else {
        return required.then(|| rpc_error(body, -32_020, "invalid request headers"));
    };
    let Some(decoded) = decode_mcp_name(header) else {
        return Some(rpc_error(body, -32_020, "invalid request headers"));
    };
    let matches = match expected {
        Some(name) => decoded == name,
        None => !required && decoded.is_empty(),
    };
    (!matches).then(|| rpc_error(body, -32_020, "invalid request headers"))
}

fn decode_mcp_name(header: &HeaderValue) -> Option<String> {
    let raw = header.to_str().ok()?;
    if let Some(encoded) = raw
        .strip_prefix("=?base64?")
        .and_then(|rest| rest.strip_suffix("?="))
    {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .ok()?;
        String::from_utf8(bytes).ok()
    } else {
        Some(raw.to_owned())
    }
}

fn client_declares_events(body: &Value) -> bool {
    body.pointer("/params/_meta/io.modelcontextprotocol~1clientCapabilities")
        .and_then(Value::as_object)
        .is_some_and(|capabilities| {
            capabilities.contains_key("io.modelcontextprotocol/events")
                || capabilities
                    .get("extensions")
                    .and_then(Value::as_object)
                    .is_some_and(|extensions| {
                        extensions.contains_key("io.modelcontextprotocol/events")
                    })
        })
}

fn valid_id(id: &Value) -> bool {
    identifiers::valid(id)
}

// The strict parser refused the body. Well-formed JSON that it refuses (duplicate
// keys, wrong roots, reserved keys, exceeded budgets) is an invalid request; a
// syntax check that skips values keeps reserved keys out of that decision.
pub fn rejected_json(bytes: &[u8]) -> Response {
    let (code, message) = if core::str::from_utf8(bytes)
        .is_ok_and(|text| serde_json::from_str::<IgnoredAny>(text).is_ok())
    {
        (-32_600_i32, "invalid client request")
    } else {
        (-32_700_i32, "invalid JSON request")
    };
    rpc_error(&Value::Null, code, message)
}

fn rpc_error(body: &Value, code: i32, message: &str) -> Response {
    rpc_error_response(StatusCode::BAD_REQUEST, body, code, message)
}

pub fn invalid_params(status: StatusCode, body: &Value) -> Response {
    rpc_error_response(status, body, -32_602_i32, "invalid method parameters")
}

fn rpc_error_response(status: StatusCode, body: &Value, code: i32, message: &str) -> Response {
    let mut error = json!({"jsonrpc":"2.0","error":{"code":code,"message":message}});
    if let Some(id) = body.get("id").filter(|id| valid_id(id))
        && let Some(fields) = error.as_object_mut()
    {
        drop(fields.insert("id".to_owned(), id.clone()));
    }
    (status, Json(error)).into_response()
}

fn acceptable(headers: &HeaderMap) -> bool {
    let mut json = false;
    let mut events = false;
    for field in headers.get_all(header::ACCEPT) {
        let Ok(field) = field.to_str() else {
            return false;
        };
        let Some((field_json, field_events)) = acceptable_field(field) else {
            return false;
        };
        json |= field_json;
        events |= field_events;
    }
    json && events
}

fn acceptable_field(field: &str) -> Option<(bool, bool)> {
    let mut json = false;
    let mut events = false;
    let mut quoted = false;
    let mut escaped = false;
    for media_field in
        field.split(|character| media_separator(character, &mut quoted, &mut escaped))
    {
        if media_field.trim().is_empty() {
            continue;
        }
        let media = media_field.trim().parse::<mime::Mime>().ok()?;
        let mut quality = media.params().filter(|parameter| parameter.0 == "q");
        let weight = quality.next().map(|(_, value)| value);
        if quality.next().is_some() {
            return None;
        }
        let enabled = weight.map_or(Some(true), |weight| positive_quality(weight.as_str()))?;
        json |= enabled && media.essence_str() == "application/json";
        events |= enabled && media.essence_str() == "text/event-stream";
    }
    Some((json, events))
}

const fn media_separator(character: char, quoted: &mut bool, escaped: &mut bool) -> bool {
    if *escaped {
        *escaped = false;
        return false;
    }
    match character {
        '\\' if *quoted => *escaped = true,
        '"' => *quoted = !*quoted,
        ',' if !*quoted => return true,
        _ => {}
    }
    false
}

fn positive_quality(value: &str) -> Option<bool> {
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    if fraction.len() > 3 || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    match whole {
        "0" => Some(fraction.bytes().any(|byte| byte != b'0')),
        "1" if fraction.bytes().all(|byte| byte == b'0') => Some(true),
        _ => None,
    }
}
