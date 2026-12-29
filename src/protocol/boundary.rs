//! HTTP admission, authorization and request preparation before SDK dispatch.

use alloc::sync::Arc;
use core::{net::SocketAddr, time::Duration};

use axum::{
    body::{Body, to_bytes},
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::Next,
    response::{IntoResponse as _, Response},
};
use rmcp::model::{CallToolRequestParams, ProtocolVersion, RequestMetaObject};
use serde::Deserialize as _;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{
    Authority, Challenges, CursorSupplied, OriginalArguments, RequestTrace, Resource, Shared,
    agent_skills,
};
use crate::{
    REQUEST_BYTES,
    admission::Ticket,
    bearer,
    catalog::{OperationFilter, ToolsetFilter},
    deadline,
    error::Kind,
    json as strict_json, responses,
    telemetry::{IncomingTrace, Outcome, Stage, TraceHeaders},
    transport,
    upstream::AuthorizationFailure,
};

const DISCOVERY_CACHE_CONTROL: &str = "public, max-age=300, s-maxage=3600";
const NO_STORE: &str = "no-store";
const MAX_QUERY_BYTES: usize = 512;

#[derive(Clone, Copy)]
struct EndpointQuery {
    auth_required: bool,
    path_readonly: bool,
    filter: OperationFilter,
}

pub(super) async fn boundary(
    State(shared): State<Arc<Shared>>,
    mut request: Request,
    next: Next,
) -> Response {
    let incoming = IncomingTrace::from_headers(request.headers());
    let measurement = shared
        .telemetry
        .begin_with_parent(Stage::RequestPrepared, incoming.parent());
    let introspect_trace = measurement.outbound_trace(Some(&incoming));
    let path = request.uri().path();
    let cacheable_discovery = request.method() == axum::http::Method::GET
        && request.uri().query().is_none()
        && (path == shared.metadata_path
            || path == shared.readonly_metadata_path
            || path == super::PATHLESS_METADATA_PATH
            || path == shared.server_card_path
            || path == super::WELL_KNOWN_SERVER_CARD_PATH);
    drop(request.extensions_mut().insert(RequestTrace {
        span: measurement.context(),
        incoming,
    }));
    let mut response = guarded(&shared, request, next, introspect_trace).await;
    let cacheable_ok = cacheable_discovery && response.status() == StatusCode::OK;
    let cache_control = if cacheable_ok {
        DISCOVERY_CACHE_CONTROL
    } else {
        NO_STORE
    };
    drop(response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static(cache_control),
    ));
    if cacheable_ok {
        drop(response.headers_mut().insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            header::HeaderValue::from_static("*"),
        ));
        drop(response.headers_mut().insert(
            header::HeaderName::from_static("cross-origin-resource-policy"),
            header::HeaderValue::from_static("cross-origin"),
        ));
    }
    drop(response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        header::HeaderValue::from_static("nosniff"),
    ));
    measurement.finish(Outcome::status(response.status().as_u16()));
    response
}

async fn guarded(
    shared: &Shared,
    mut request: Request,
    next: Next,
    introspect_trace: TraceHeaders,
) -> Response {
    let Some(resource) = valid_host_origin(shared, &request) else {
        return (StatusCode::FORBIDDEN, "invalid host or origin").into_response();
    };
    let path = request.uri().path();
    let path_readonly = if path == shared.path {
        false
    } else if path == shared.readonly_path {
        true
    } else {
        return next.run(request).await;
    };
    let Some(endpoint) = parse_endpoint_query(shared, path_readonly, request.uri().query()) else {
        return transport::json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "The MCP endpoint query parameters are invalid or unsupported.",
            &shared.invalid_query_next,
        );
    };
    let _previous_filter: Option<OperationFilter> =
        request.extensions_mut().insert(endpoint.filter);
    // Admission comes before a request slot or introspection is spent.
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0);
    let client = shared.limiter.client(peer, request.headers());
    let ticket = match shared.limiter.reserve(client) {
        Ok(ticket) => ticket,
        Err(wait) => return throttled(wait),
    };
    let Ok(permit) = Arc::clone(&shared.slots).try_acquire_owned() else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, "1")],
            "request capacity reached",
        )
            .into_response();
    };
    let connection = request
        .extensions()
        .get::<crate::delivery::Connection>()
        .cloned();
    let response = if request.method() == axum::http::Method::OPTIONS && !endpoint.auth_required {
        options_preflight(resource, request.headers())
    } else {
        authorized(
            shared,
            resource,
            endpoint,
            request,
            next,
            ticket,
            introspect_trace,
        )
        .await
    };
    responses::hold(response, permit, connection, &shared.telemetry)
}

/// Safe `OPTIONS` answer for requests that already passed strict same-origin
/// host and origin validation. Cross-origin requests are rejected earlier with
/// HTTP 403 and never reach this handler.
fn options_preflight(resource: &Resource, headers: &HeaderMap) -> Response {
    let mut response = StatusCode::NO_CONTENT.into_response();
    let response_headers = response.headers_mut();
    drop(response_headers.insert(
        header::ALLOW,
        header::HeaderValue::from_static("POST, OPTIONS"),
    ));
    drop(response_headers.insert(header::VARY, header::HeaderValue::from_static("Origin")));
    if headers.contains_key(header::ORIGIN) {
        drop(response_headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, resource.origin.clone()));
        drop(response_headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            header::HeaderValue::from_static("POST, OPTIONS"),
        ));
        drop(response_headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            header::HeaderValue::from_static(
                "Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Method, Mcp-Name",
            ),
        ));
        drop(response_headers.insert(
            header::ACCESS_CONTROL_MAX_AGE,
            header::HeaderValue::from_static("600"),
        ));
    }
    response
}

async fn authorized(
    shared: &Shared,
    resource: &Resource,
    endpoint: EndpointQuery,
    mut request: Request,
    next: Next,
    ticket: Ticket,
    introspect_trace: TraceHeaders,
) -> Response {
    let challenges = resource.challenges(endpoint.path_readonly);
    let token = match bearer::parse(request.headers()) {
        Ok(token) => Zeroizing::new(token.to_owned()),
        Err(bearer::Rejection::Missing) => {
            if endpoint.auth_required {
                return unauthorized(challenges);
            }
            let work = async {
                match public_request(request).await {
                    Some(request) => {
                        prepared_request(shared, resource, false, endpoint.filter, request, next)
                            .await
                    }
                    None => unauthorized(challenges),
                }
            };
            return deadline::within(Duration::from_secs(10), work)
                .await
                .unwrap_or_else(|| {
                    (StatusCode::GATEWAY_TIMEOUT, "request deadline exceeded").into_response()
                });
        }
        Err(bearer::Rejection::Malformed) => {
            return transport::json_error_with_header(
                StatusCode::BAD_REQUEST,
                header::WWW_AUTHENTICATE,
                challenges.invalid_request.clone(),
                "invalid_request",
                "The Authorization header is malformed.",
                "Send one Authorization header with the Bearer scheme and a valid token.",
            );
        }
    };
    let (target_resource, fallback_resource) = if endpoint.path_readonly {
        (
            resource.readonly_identifier.as_str(),
            Some(resource.identifier.as_str()),
        )
    } else {
        (resource.identifier.as_str(), None)
    };
    let work = async {
        let principal = match shared
            .upstream
            .verify_request(&token, target_resource, fallback_resource, introspect_trace)
            .await
        {
            Ok(principal) if principal.valid() => {
                shared.limiter.refund(ticket);
                principal
            }
            Err(failure) => return authorization_failure(challenges, failure),
            _ => {
                return (StatusCode::SERVICE_UNAVAILABLE, "authorization unavailable")
                    .into_response();
            }
        };
        let write = principal.write;
        drop(request.extensions_mut().insert(Authority {
            principal,
            token: Arc::new(token),
        }));
        prepared_request(shared, resource, write, endpoint.filter, request, next).await
    };
    deadline::within(Duration::from_secs(10), work)
        .await
        .unwrap_or_else(|| {
            (StatusCode::GATEWAY_TIMEOUT, "request deadline exceeded").into_response()
        })
}

/// Methods that require a verified Bearer token on `POST /mcp`, returning
/// HTTP 401 with an RFC 9728 `WWW-Authenticate` challenge when unauthenticated.
const PROTECTED_METHODS: [&str; 6] = [
    "tools/call",
    "events/poll",
    "events/subscribe",
    "events/unsubscribe",
    "events/stream",
    "notifications/cancelled",
];

/// The request rebuilt from its bounded body when an unauthenticated `POST /mcp`
/// should receive a public MCP answer or a JSON-RPC 2.0 error (`-32700`,
/// `-32600`, `-32601`). Protected methods, version-gated extensions on older
/// protocol versions, non-POST requests, and probes without valid MCP media
/// headers keep the RFC 9728 401 OAuth challenge.
async fn public_request(request: Request) -> Option<Request> {
    if request.method() != axum::http::Method::POST {
        return None;
    }
    if !crate::media::unencoded(request.headers())
        || !crate::media::json(request.headers())
        || !transport::acceptable(request.headers())
    {
        return None;
    }
    let (parts, body) = request.into_parts();
    let bytes = to_bytes(body, REQUEST_BYTES).await.ok()?;
    let Ok(value) = strict_json::object(&bytes, REQUEST_BYTES) else {
        return Some(Request::from_parts(parts, Body::from(bytes)));
    };
    if value.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(Request::from_parts(parts, Body::from(bytes)));
    }
    let Some(method) = value.get("method").and_then(Value::as_str) else {
        return Some(Request::from_parts(parts, Body::from(bytes)));
    };
    let protected = match method {
        // Protocol versions without the Skills and Events extensions keep the
        // challenge. `events/list` describes event types and holds no data.
        "skills/list" | "skills/get" | "events/list" => !agent_skills::served(
            value
                .pointer("/params/_meta/io.modelcontextprotocol~1protocolVersion")
                .and_then(Value::as_str),
        ),
        _ => PROTECTED_METHODS.contains(&method),
    };
    (!protected).then(|| Request::from_parts(parts, Body::from(bytes)))
}

/// Validate and bind a request body before SDK dispatch. `write` says whether
/// the verified token carries the `write` scope.
async fn prepared_request(
    shared: &Shared,
    resource: &Resource,
    write: bool,
    filter: OperationFilter,
    mut request: Request,
    next: Next,
) -> Response {
    let mut original_id = None;
    if request.method() == axum::http::Method::POST {
        if !crate::media::unencoded(request.headers()) {
            return transport::json_error_with_header(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                header::ACCEPT_ENCODING,
                header::HeaderValue::from_static("identity"),
                "unsupported_content_encoding",
                "Request content encoding is not supported.",
                "Send an unencoded JSON body without Content-Encoding or with Content-Encoding: identity.",
            );
        }
        let (mut parts, body) = request.into_parts();
        if let Some(response) = transport::prepare_media(&mut parts.headers) {
            return response;
        }
        let Ok(bytes) = to_bytes(body, REQUEST_BYTES).await else {
            return transport::json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                "Request body exceeds the maximum allowed size.",
                "Reduce the JSON-RPC request size and retry.",
            );
        };
        let Ok(mut value) = strict_json::object(&bytes, REQUEST_BYTES) else {
            return transport::rejected_json(&bytes);
        };
        if let Some(response) = transport::prepare(&parts.headers, &value) {
            return response;
        }
        let call = value.get("method").and_then(Value::as_str) == Some("tools/call");
        let operation = match value.pointer("/params/name").and_then(Value::as_str) {
            Some("execute") => value
                .pointer("/params/arguments/operation")
                .and_then(Value::as_str),
            Some(name) => shared.callable_tool_operation(name),
            None => None,
        };
        // MCP runtime insufficient-scope handling: refuse a write operation
        // without the `write` scope before the tool runs or the API is contacted.
        // When the URL filter already blocks the operation (read-only URL or
        // excluded toolset), let the tool handler reject it in-band instead of
        // issuing an OAuth write-scope challenge.
        if !write
            && !filter.read_only
            && call
            && operation.is_some_and(|id| {
                shared.catalog.needs_write(id) && shared.catalog.allows_toolset(id, filter.toolsets)
            })
        {
            return transport::json_error_with_header(
                StatusCode::FORBIDDEN,
                header::WWW_AUTHENTICATE,
                resource.write_scope_challenge.clone(),
                "insufficient_scope",
                "This operation requires the write scope.",
                "Reconnect and grant the write scope listed in WWW-Authenticate, then retry.",
            );
        }
        // The SDK deserializes tool data through serde's internal value
        // representation. Bind the exact validated arguments separately so
        // ordinary object keys cannot become private serializer records.
        if call {
            if let Some(arguments) = value.pointer_mut("/params/arguments")
                && arguments.is_object()
            {
                drop(
                    parts
                        .extensions
                        .insert(OriginalArguments(arguments.clone())),
                );
                *arguments = json!({});
            }
            // Reject malformed `tools/call` params before SDK dispatch so
            // `rmcp`'s peer validation cannot echo raw client input in
            // `error.data.detail`.
            if value.get("id").is_some() && !valid_call_tool_params(&value) {
                let status = if missing_required_meta(&parts.headers, &value) {
                    StatusCode::BAD_REQUEST
                } else {
                    StatusCode::OK
                };
                return transport::invalid_params(status, &value);
            }
        }
        original_id = transport::prepare_id(&mut value);
        // Keep cursor presence when the SDK drops a malformed optional value.
        if matches!(
            value.get("method").and_then(Value::as_str),
            Some(
                "tools/list"
                    | "resources/list"
                    | "resources/templates/list"
                    | "prompts/list"
                    | "skills/list"
            )
        ) && value.pointer("/params/cursor").is_some()
        {
            let _previous_cursor = parts.extensions.insert(CursorSupplied);
        }
        request = Request::from_parts(parts, Body::from(value.to_string()));
    }
    let response = transport::restore_id(original_id, next.run(request).await).await;
    transport::fixed_header_error(response).await
}

/// Whether `value` carries valid `tools/call` parameters for SDK dispatch.
fn valid_call_tool_params(value: &Value) -> bool {
    value
        .get("params")
        .filter(|params| params.is_object())
        .is_some_and(|params| CallToolRequestParams::deserialize(params).is_ok())
}

/// Whether a `2026-07-28` or newer request lacks required `_meta` fields.
fn missing_required_meta(headers: &HeaderMap, value: &Value) -> bool {
    let requires_meta = headers
        .get("mcp-protocol-version")
        .and_then(|header| header.to_str().ok())
        .is_some_and(|version| version >= ProtocolVersion::V_2026_07_28.as_str());
    if !requires_meta {
        return false;
    }
    let Some(meta) = value
        .pointer("/params/_meta")
        .and_then(|meta| RequestMetaObject::deserialize(meta).ok())
    else {
        return true;
    };
    !meta
        .missing_required_keys(&ProtocolVersion::V_2026_07_28)
        .is_empty()
}

/// Parse and validate MCP endpoint query parameters (`auth`, `readonly`, `toolsets`).
fn parse_endpoint_query(
    shared: &Shared,
    path_readonly: bool,
    query: Option<&str>,
) -> Option<EndpointQuery> {
    let Some(raw) = query else {
        return Some(EndpointQuery {
            auth_required: false,
            path_readonly,
            filter: OperationFilter {
                read_only: path_readonly,
                toolsets: None,
            },
        });
    };
    if raw.is_empty() || raw.len() > MAX_QUERY_BYTES {
        return None;
    }
    let mut auth_required = false;
    let mut seen_auth = false;
    let mut query_readonly = false;
    let mut seen_readonly = false;
    let mut toolsets: Option<ToolsetFilter> = None;
    for pair in raw.split('&') {
        if pair.is_empty() {
            return None;
        }
        let (key, value) = pair.split_once('=')?;
        if value.is_empty() {
            return None;
        }
        match key {
            "auth" if !seen_auth && value == "required" => {
                seen_auth = true;
                auth_required = true;
            }
            "readonly" if !seen_readonly && matches!(value, "true" | "1") => {
                seen_readonly = true;
                query_readonly = true;
            }
            "toolsets" if toolsets.is_none() => {
                toolsets = Some(parse_toolsets(shared, value)?);
            }
            _ => return None,
        }
    }
    Some(EndpointQuery {
        auth_required,
        path_readonly,
        filter: OperationFilter {
            read_only: path_readonly || query_readonly,
            toolsets,
        },
    })
}

/// Parse a comma-separated list of canonical catalog toolset names.
fn parse_toolsets(shared: &Shared, value: &str) -> Option<ToolsetFilter> {
    let normalized = value.replace("%2C", ",").replace("%2c", ",");
    let mut filter = ToolsetFilter::default();
    let mut count = 0_usize;
    for name in normalized.split(',') {
        if name.is_empty() {
            return None;
        }
        let index = shared.toolset_index(name)?;
        filter.insert(index);
        count = count.saturating_add(1);
    }
    (count > 0).then_some(filter)
}

/// The resource the request's host and origin select, unless a cross-site
/// browser request tries to change state.
fn valid_host_origin<'shared>(
    shared: &'shared Shared,
    request: &Request,
) -> Option<&'shared Resource> {
    if !matches!(
        *request.method(),
        axum::http::Method::GET | axum::http::Method::HEAD
    ) && request
        .headers()
        .get_all("Sec-Fetch-Site")
        .iter()
        .any(|value| value == "cross-site")
    {
        return None;
    }
    shared.resource(request)
}

/// A stable 429 for a client that spent its unauthenticated budget.
fn throttled(wait: Duration) -> Response {
    let seconds = wait
        .as_secs()
        .saturating_add(u64::from(wait.subsec_nanos() > 0))
        .max(1);
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(header::RETRY_AFTER, seconds.to_string())],
        "too many unauthenticated requests",
    )
        .into_response()
}

fn unauthorized(challenges: &Challenges) -> Response {
    transport::json_error_with_header(
        StatusCode::UNAUTHORIZED,
        header::WWW_AUTHENTICATE,
        challenges.challenge.clone(),
        "unauthorized",
        "Authentication is required for this MCP request.",
        "Discover OAuth metadata from the WWW-Authenticate resource_metadata URL and retry with a Bearer token.",
    )
}

fn authorization_failure(challenges: &Challenges, failure: AuthorizationFailure) -> Response {
    match failure {
        AuthorizationFailure::InsufficientScope => transport::json_error_with_header(
            StatusCode::FORBIDDEN,
            header::WWW_AUTHENTICATE,
            challenges.insufficient_scope.clone(),
            "insufficient_scope",
            "The bearer token lacks the required scope.",
            "Re-authorize with the scopes listed in WWW-Authenticate and retry.",
        ),
        AuthorizationFailure::Rejected(failure) if failure.kind == Kind::Unauthorized => {
            transport::json_error_with_header(
                StatusCode::UNAUTHORIZED,
                header::WWW_AUTHENTICATE,
                challenges.invalid_token.clone(),
                "invalid_token",
                "The bearer token is invalid or expired.",
                "Refresh or re-authorize your OAuth token using the WWW-Authenticate resource_metadata URL and retry.",
            )
        }
        AuthorizationFailure::Rejected(_) => {
            (StatusCode::SERVICE_UNAVAILABLE, "authorization unavailable").into_response()
        }
    }
}
