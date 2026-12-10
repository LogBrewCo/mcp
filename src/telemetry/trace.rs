//! Strict W3C Trace Context (`traceparent` and `tracestate`) parsing and propagation.

use core::fmt;

use axum::http::{HeaderMap, HeaderValue};

#[cfg(test)]
mod tests;

/// Maximum byte length of a normalized `tracestate` header (W3C Trace Context section 3.3.1.1).
const MAX_TRACESTATE_BYTES: usize = 512;
/// Maximum raw byte budget inspected across incoming `tracestate` header fields.
const MAX_RAW_TRACESTATE_BYTES: usize = 4096;
/// Maximum list-members allowed in `tracestate` (W3C Trace Context section 3.3.1.1).
const MAX_TRACESTATE_MEMBERS: usize = 32;

/// Validated W3C Trace Context `traceparent` (version `00`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraceParent {
    trace_id: u128,
    parent_id: u64,
    flags: u8,
}

impl TraceParent {
    /// Parse a strict W3C version `00` `traceparent` with nonzero lowercase hex IDs.
    pub fn parse(value: &str) -> Option<Self> {
        let trimmed = trim_ows(value);
        let mut fields = trimmed.split('-');
        let version = fields.next()?;
        let trace_hex = fields.next()?;
        let parent_hex = fields.next()?;
        let flags_hex = fields.next()?;
        if fields.next().is_some()
            || version != "00"
            || !lower_hex(trace_hex, 32)
            || !lower_hex(parent_hex, 16)
            || !lower_hex(flags_hex, 2)
        {
            return None;
        }
        let trace_id = u128::from_str_radix(trace_hex, 16).ok()?;
        let parent_id = u64::from_str_radix(parent_hex, 16).ok()?;
        let flags = u8::from_str_radix(flags_hex, 16).ok()?;
        if trace_id == 0 || parent_id == 0 {
            return None;
        }
        Some(Self {
            trace_id,
            parent_id,
            flags,
        })
    }

    pub const fn trace_id(self) -> u128 {
        self.trace_id
    }

    pub const fn parent_id(self) -> u64 {
        self.parent_id
    }

    /// Format this validated `traceparent` as an outbound HTTP header value.
    pub fn header_value(self) -> Option<HeaderValue> {
        HeaderValue::from_str(&format!(
            "00-{:032x}-{:016x}-{:02x}",
            self.trace_id, self.parent_id, self.flags
        ))
        .ok()
    }
}

/// Validated outbound W3C Trace Context headers for one upstream API request.
#[derive(Clone, Default)]
pub struct TraceHeaders {
    parent: Option<HeaderValue>,
    state: Option<HeaderValue>,
}

impl TraceHeaders {
    pub const fn new(parent: Option<HeaderValue>, state: Option<HeaderValue>) -> Self {
        Self { parent, state }
    }

    pub fn into_parts(self) -> (Option<HeaderValue>, Option<HeaderValue>) {
        (self.parent, self.state)
    }
}

impl fmt::Debug for TraceHeaders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("trace headers [redacted]")
    }
}

/// Validated W3C Trace Context extracted from an incoming HTTP request.
#[derive(Clone, Default)]
pub struct IncomingTrace {
    parent: Option<TraceParent>,
    tracestate: Option<HeaderValue>,
}

impl fmt::Debug for IncomingTrace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("incoming trace [redacted]")
    }
}

impl IncomingTrace {
    /// Extract a valid `traceparent` and, only when valid, a bounded `tracestate`.
    /// Duplicate or malformed `traceparent` values are ignored safely.
    pub fn from_headers(headers: &HeaderMap) -> Self {
        let mut values = headers.get_all("traceparent").iter();
        let Some(first) = values.next() else {
            return Self::default();
        };
        if values.next().is_some() {
            return Self::default();
        }
        let Some(parent) = first.to_str().ok().and_then(TraceParent::parse) else {
            return Self::default();
        };
        let tracestate = parse_tracestate(headers);
        Self {
            parent: Some(parent),
            tracestate,
        }
    }

    pub const fn parent(&self) -> Option<TraceParent> {
        self.parent
    }

    pub fn tracestate(&self) -> Option<HeaderValue> {
        self.tracestate.clone()
    }
}

/// Parse and normalize W3C `tracestate` headers within strict size and member limits.
fn parse_tracestate(headers: &HeaderMap) -> Option<HeaderValue> {
    let mut raw_bytes: usize = 0;
    let mut keys: Vec<&str> = Vec::new();
    let mut members: Vec<&str> = Vec::new();
    let mut normalized_len: usize = 0;

    for field in headers.get_all("tracestate") {
        let text = field.to_str().ok()?;
        raw_bytes = raw_bytes.checked_add(text.len())?;
        if raw_bytes > MAX_RAW_TRACESTATE_BYTES {
            return None;
        }
        for raw_member in text.split(',') {
            push_tracestate_member(raw_member, &mut keys, &mut members, &mut normalized_len)?;
        }
    }
    if members.is_empty() {
        return None;
    }
    HeaderValue::from_str(&members.join(",")).ok()
}

/// Validate and append one `tracestate` list-member if non-empty.
fn push_tracestate_member<'header>(
    raw_member: &'header str,
    keys: &mut Vec<&'header str>,
    members: &mut Vec<&'header str>,
    normalized_len: &mut usize,
) -> Option<()> {
    let member = trim_ows(raw_member);
    if member.is_empty() {
        return Some(());
    }
    if members.len() >= MAX_TRACESTATE_MEMBERS {
        return None;
    }
    let (key, value) = member.split_once('=')?;
    if !valid_tracestate_key(key) || !valid_tracestate_value(value) || keys.contains(&key) {
        return None;
    }
    let separator = usize::from(!members.is_empty());
    let next_len = normalized_len
        .checked_add(separator)?
        .checked_add(member.len())?;
    if next_len > MAX_TRACESTATE_BYTES {
        return None;
    }
    *normalized_len = next_len;
    keys.push(key);
    members.push(member);
    Some(())
}

/// Validate a W3C `tracestate` key (`simple-key` or `tenant-id@system-id`).
fn valid_tracestate_key(key: &str) -> bool {
    key.split_once('@').map_or_else(
        || valid_key_part(key, 256, false),
        |(tenant, system)| valid_key_part(tenant, 241, true) && valid_key_part(system, 14, false),
    )
}

/// Validate one W3C `tracestate` key component.
fn valid_key_part(part: &str, max_len: usize, allow_digit_start: bool) -> bool {
    let bytes = part.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if bytes.len() > max_len {
        return false;
    }
    let first_ok = first.is_ascii_lowercase() || (allow_digit_start && first.is_ascii_digit());
    first_ok && bytes.iter().all(|&byte| is_key_char(byte))
}

const fn is_key_char(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-' | b'*' | b'/')
}

/// Validate a W3C `tracestate` value (`0*255(chr) nblk-chr`, excluding `,` and `=`).
fn valid_tracestate_value(value: &str) -> bool {
    let bytes = value.as_bytes();
    let Some(&last) = bytes.last() else {
        return false;
    };
    if bytes.len() > 256 || last == b' ' {
        return false;
    }
    bytes
        .iter()
        .all(|&byte| matches!(byte, 0x20..=0x7e) && byte != b',' && byte != b'=')
}

fn trim_ows(value: &str) -> &str {
    value.trim_matches([' ', '\t'])
}

fn lower_hex(value: &str, width: usize) -> bool {
    value.len() == width
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}
