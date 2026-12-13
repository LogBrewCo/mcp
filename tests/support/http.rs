//! Shared synthetic HTTPS backend and authenticated protocol request fixtures.

use alloc::sync::Arc;
use core::{
    net::SocketAddr,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::{
    net::TcpListener,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::State,
    http::{HeaderMap, Request, StatusCode, header},
    response::{IntoResponse as _, Response},
    routing::post,
};
use logbrew_mcp::{
    admission::Admission,
    catalog::Catalog,
    protocol,
    telemetry::Telemetry,
    upstream::{MachineCredential, Upstream, UpstreamOptions},
    webhooks::Webhooks,
};
use rustls::pki_types::{CertificateDer, pem::PemObject as _};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tower::ServiceExt as _;
use zeroize::Zeroizing;

use super::count::discard_count;
use crate::checks::ensure_eq;

pub const RESOURCE: &str = "https://resource.example/mcp";
pub const TOKEN: &str = "SYNTHETIC_DELEGATED_CREDENTIAL";
/// Limits wide enough that only admission tests reach them.
pub const OPEN: Admission = Admission {
    burst: 64,
    per_minute: 60_000,
    tracked_clients: 64,
    rejected_token_seconds: 0,
    trusted_proxy: None,
};
const CLIENT_ID: &str = "synthetic-client";
const MACHINE_SECRET: &str = "SYNTHETIC_MACHINE_SECRET +:%& ";
// RFC 6749 section 2.3.1 encodes each component before HTTP Basic encoding.
// One service login authenticates both introspection and execution.
const SERVICE_AUTH: &str =
    "Basic c2VydmljZSUyQmNsaWVudCUyQytvbmU6U1lOVEhFVElDX01BQ0hJTkVfU0VDUkVUKyUyQiUzQSUyNSUyNis=";

type TestResult<T> = Result<T, Box<dyn core::error::Error + Send + Sync>>;

pub struct StateData {
    active: AtomicBool,
    calls: AtomicUsize,
    verifies: AtomicUsize,
    issuer: String,
    resource: String,
    token: String,
    client_id: String,
    reply: Mutex<Option<Reply>>,
    introspection_reply: Mutex<Option<Reply>>,
    pause: AtomicBool,
    active_executions: Arc<AtomicUsize>,
    release: tokio::sync::Notify,
    traceparents: Mutex<Vec<Option<String>>>,
    tracestates: Mutex<Vec<Option<String>>>,
    introspection_traceparents: Mutex<Vec<Option<String>>>,
    introspection_tracestates: Mutex<Vec<Option<String>>>,
    requests: Mutex<Vec<Value>>,
}

impl StateData {
    pub const fn active(&self) -> &AtomicBool {
        &self.active
    }

    pub const fn calls(&self) -> &AtomicUsize {
        &self.calls
    }

    pub const fn verifies(&self) -> &AtomicUsize {
        &self.verifies
    }

    pub const fn pause(&self) -> &AtomicBool {
        &self.pause
    }

    pub const fn active_executions(&self) -> &Arc<AtomicUsize> {
        &self.active_executions
    }

    pub const fn release(&self) -> &tokio::sync::Notify {
        &self.release
    }

    /// The operation and input of each execution request, in arrival order.
    pub fn requests(&self) -> Vec<Value> {
        self.requests
            .lock()
            .map_or_else(|_| Vec::new(), |seen| seen.clone())
    }

    /// The `traceparent` header of each execution request, in arrival order.
    pub fn traceparents(&self) -> Vec<Option<String>> {
        self.traceparents
            .lock()
            .map_or_else(|_| Vec::new(), |seen| seen.clone())
    }

    /// The `tracestate` header of each execution request, in arrival order.
    pub fn tracestates(&self) -> Vec<Option<String>> {
        self.tracestates
            .lock()
            .map_or_else(|_| Vec::new(), |seen| seen.clone())
    }

    /// The `traceparent` header of each introspection request, in arrival order.
    pub fn introspection_traceparents(&self) -> Vec<Option<String>> {
        self.introspection_traceparents
            .lock()
            .map_or_else(|_| Vec::new(), |seen| seen.clone())
    }

    /// The `tracestate` header of each introspection request, in arrival order.
    pub fn introspection_tracestates(&self) -> Vec<Option<String>> {
        self.introspection_tracestates
            .lock()
            .map_or_else(|_| Vec::new(), |seen| seen.clone())
    }
}

struct ExecutionGuard(Arc<AtomicUsize>);

impl Drop for ExecutionGuard {
    fn drop(&mut self) {
        discard_count(self.0.fetch_sub(1, Ordering::SeqCst));
    }
}

#[derive(Clone)]
struct Reply {
    status: StatusCode,
    body: String,
    headers: HeaderMap,
}

impl axum::response::IntoResponse for Reply {
    fn into_response(self) -> Response {
        let mut response = (self.status, self.body).into_response();
        drop(response.headers_mut().insert(
            header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("application/json"),
        ));
        response.headers_mut().extend(self.headers);
        response
    }
}

pub struct Fixture {
    state: Arc<StateData>,
    /// The PEM certificate and key that the synthetic HTTPS servers present.
    tls: (String, String),
    catalog: Arc<Catalog>,
    router: Router,
    telemetry: Telemetry,
    handle: axum_server::Handle<core::net::SocketAddr>,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.handle.shutdown();
        self.task.abort();
    }
}

impl Fixture {
    pub const fn state(&self) -> &Arc<StateData> {
        &self.state
    }

    /// The PEM certificate and private key for another synthetic `localhost`
    /// HTTPS server that the router trusts.
    pub fn tls(&self) -> (&str, &str) {
        (&self.tls.0, &self.tls.1)
    }

    pub const fn router(&self) -> &Router {
        &self.router
    }

    /// The unlisted `search` or `execute` definition as its wire JSON.
    ///
    /// # Errors
    /// Returns an error for another name or a serialization failure.
    pub fn compatibility_tool(&self, name: &str) -> TestResult<Value> {
        let tool = protocol::compatibility_tools(&self.catalog)
            .into_iter()
            .find(|tool| tool.name == name)
            .ok_or("compatibility tool")?;
        Ok(serde_json::to_value(tool)?)
    }

    pub const fn telemetry(&self) -> &Telemetry {
        &self.telemetry
    }

    /// Start the default synthetic HTTPS backend and authenticated request router.
    ///
    /// # Errors
    /// Propagates HTTPS fixture construction or startup readiness failures.
    pub async fn new() -> TestResult<Self> {
        Self::for_resource(RESOURCE.to_owned()).await
    }

    /// Start the fixture with the supplied resource identity.
    ///
    /// # Errors
    /// Propagates invalid resource or HTTPS fixture setup failures.
    pub async fn for_resource(resource: String) -> TestResult<Self> {
        Self::for_resources(vec![resource], OPEN).await
    }

    /// Start the fixture serving every supplied resource at its own host. The
    /// synthetic authorization server issues tokens for the first one.
    ///
    /// # Errors
    /// Propagates invalid resource lists, limits or HTTPS fixture setup failures.
    pub async fn for_resources(resources: Vec<String>, admission: Admission) -> TestResult<Self> {
        Self::build(resources, None, TOKEN, CLIENT_ID, admission).await
    }

    /// Start the fixture with an authorization server that confirms the supplied client ID.
    ///
    /// # Errors
    /// Propagates HTTPS fixture construction or startup readiness failures.
    pub async fn with_client_id(client_id: &str) -> TestResult<Self> {
        Self::build(vec![RESOURCE.to_owned()], None, TOKEN, client_id, OPEN).await
    }

    /// Start the fixture with the supplied admission limits.
    ///
    /// # Errors
    /// Propagates invalid limits or HTTPS fixture setup failures.
    pub async fn with_admission(admission: Admission) -> TestResult<Self> {
        Self::build(vec![RESOURCE.to_owned()], None, TOKEN, CLIENT_ID, admission).await
    }

    /// Start the fixture with the supplied catalog bytes and their computed checksum.
    ///
    /// # Errors
    /// Propagates catalog rejection or HTTPS fixture setup failures.
    pub async fn with_catalog(artifact: Vec<u8>) -> TestResult<Self> {
        Self::build(
            vec![RESOURCE.to_owned()],
            Some(artifact),
            TOKEN,
            CLIENT_ID,
            OPEN,
        )
        .await
    }

    /// Start the fixture expecting the supplied synthetic delegated credential.
    ///
    /// # Errors
    /// Propagates HTTPS fixture construction failures.
    pub async fn with_token(token: &str) -> TestResult<Self> {
        Self::build(vec![RESOURCE.to_owned()], None, token, CLIENT_ID, OPEN).await
    }

    /// Assemble the synthetic backend, fixture certificate trust, catalog and protocol router.
    ///
    /// # Errors
    /// Propagates loopback listener, certificate, TLS, machine credential, upstream,
    /// catalog or router configuration failures. Rejects missing listener readiness
    /// or expiry of the three-second startup wait.
    async fn build(
        resources: Vec<String>,
        artifact: Option<Vec<u8>>,
        token: &str,
        client_id: &str,
        admission: Admission,
    ) -> TestResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let issuer = format!("https://localhost:{}", address.port());
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
        let pem = certificate.cert.pem();
        let tls = axum_server::tls_rustls::RustlsConfig::from_pem(
            pem.as_bytes().to_vec(),
            certificate.signing_key.serialize_pem().as_bytes().to_vec(),
        )
        .await?;
        let state = Arc::new(StateData {
            active: AtomicBool::new(true),
            calls: AtomicUsize::new(0),
            verifies: AtomicUsize::new(0),
            issuer: issuer.clone(),
            resource: resources.first().cloned().unwrap_or_default(),
            token: token.to_owned(),
            client_id: client_id.to_owned(),
            reply: Mutex::new(None),
            introspection_reply: Mutex::new(None),
            pause: AtomicBool::new(false),
            active_executions: Arc::new(AtomicUsize::new(0)),
            release: tokio::sync::Notify::new(),
            traceparents: Mutex::new(Vec::new()),
            tracestates: Mutex::new(Vec::new()),
            introspection_traceparents: Mutex::new(Vec::new()),
            introspection_tracestates: Mutex::new(Vec::new()),
            requests: Mutex::new(Vec::new()),
        });
        let backend = Router::new()
            .route("/introspect", post(introspect))
            .route("/execute", post(execute))
            .with_state(Arc::clone(&state));
        let handle = axum_server::Handle::new();
        let upstream = Upstream::with_certificate(
            UpstreamOptions {
                introspection_endpoint: format!("{issuer}/introspect"),
                execution_endpoint: format!("{issuer}/execute"),
                issuer: issuer.clone(),
                service_credential: MachineCredential::new(
                    "service+client, one".to_owned(),
                    Zeroizing::new(MACHINE_SECRET.to_owned()),
                )?,
            },
            Some(CertificateDer::from_pem_slice(pem.as_bytes())?),
        )?;
        let artifact = match artifact {
            Some(artifact) => artifact,
            None => serde_json::to_vec(&json!({"format_version":1_i32,"operations":[{
                "id":"logs.read.v1","info":{"summary":"Read logs","permission":"read","documentation":"https://docs.example/logs",
                    "stability":"stable","cost":"one read","safety":"read_only"},
                "input_schema":{"type":"object","additionalProperties":false,
                    "properties":{"context":{"type":"object"}}},
                "output_schema":{"type":"object","additionalProperties":false,"required":["count"],
                    "properties":{"count":{"type":"integer"},"blob":{"type":"string"}}}
            }]}))?,
        };
        let catalog = Catalog::load(&artifact, &Sha256::digest(&artifact).into())?;
        let telemetry = upstream.telemetry();
        let router = protocol::router(
            Arc::clone(&catalog),
            upstream,
            Webhooks::loopback(CertificateDer::from_pem_slice(pem.as_bytes())?)?,
            resources,
            issuer,
            admission,
        )?;
        let future = axum_server::from_tcp_rustls(listener, tls)?
            .handle(handle.clone())
            .serve(backend.into_make_service());
        let task = tokio::spawn(future);
        let fixture = Self {
            state,
            tls: (pem, certificate.signing_key.serialize_pem()),
            catalog,
            router,
            telemetry,
            handle,
            task,
        };
        let _: SocketAddr = tokio::time::timeout(
            core::time::Duration::from_secs(3),
            fixture.handle.listening(),
        )
        .await?
        .ok_or_else(|| std::io::Error::other("fixture listener unavailable"))?;
        Ok(fixture)
    }

    /// Set the execution response to the supplied fixture response.
    ///
    /// # Errors
    /// Returns an error if the execution response slot is poisoned.
    pub fn reply(&self, status: StatusCode, body: String, headers: HeaderMap) -> TestResult<()> {
        set_reply(
            &self.state.reply,
            Reply {
                status,
                body,
                headers,
            },
        )
    }

    /// Set the introspection response to the supplied fixture response.
    ///
    /// # Errors
    /// Returns an error if the introspection response slot is poisoned.
    pub fn introspection_reply(
        &self,
        status: StatusCode,
        body: String,
        headers: HeaderMap,
    ) -> TestResult<()> {
        set_reply(
            &self.state.introspection_reply,
            Reply {
                status,
                body,
                headers,
            },
        )
    }

    /// Build current synthetic introspection claims without exposing the clock error.
    ///
    /// # Errors
    /// Returns an error if the system clock precedes the Unix epoch.
    pub fn authority(&self) -> TestResult<Value> {
        claims(&self.state).map_err(|status| {
            std::io::Error::other(format!("fixture authority unavailable: {status}")).into()
        })
    }

    /// Grant the supplied scope list on the next introspections.
    ///
    /// # Errors
    /// Returns an error if the fixture claims or introspection reply are unavailable.
    pub fn grant(&self, scope: &str) -> TestResult<()> {
        let mut claims = self.authority()?;
        *claims.get_mut("scope").ok_or("scope claim")? = json!(scope);
        self.introspection_reply(StatusCode::OK, claims.to_string(), HeaderMap::new())
    }

    /// Send one authenticated protocol request and inspect its bounded response.
    ///
    /// # Errors
    /// Propagates request construction, router dispatch or bounded body-read failures.
    ///
    /// # Panics
    /// Fails if cache control differs from `no-store`, a session ID appears or the
    /// response repeats the default synthetic delegated credential.
    pub async fn request(
        &self,
        method: &str,
        params: Value,
        token: &str,
    ) -> TestResult<(StatusCode, Value)> {
        self.request_with_headers(method, params, token, &[]).await
    }

    /// Send one authenticated protocol request with extra HTTP headers and inspect its response.
    ///
    /// # Errors
    /// Propagates request construction, router dispatch or bounded body-read failures.
    ///
    /// # Panics
    /// Fails if cache control differs from `no-store`, a session ID appears or the
    /// response repeats the default synthetic delegated credential.
    pub async fn request_with_headers(
        &self,
        method: &str,
        params: Value,
        token: &str,
        extra_headers: &[(&str, &str)],
    ) -> TestResult<(StatusCode, Value)> {
        let mut request = request_message(1, method, params, token)?;
        for &(name, value) in extra_headers {
            let header_name = axum::http::HeaderName::from_bytes(name.as_bytes())?;
            let header_value = axum::http::HeaderValue::from_str(value)?;
            let _: bool = request.headers_mut().append(header_name, header_value);
        }
        let response = self.router.clone().oneshot(request).await?;
        assert_eq!(
            response
                .headers()
                .get("Cache-Control")
                .map(axum::http::HeaderValue::as_bytes),
            Some(b"no-store".as_slice())
        );
        assert!(response.headers().get("Mcp-Session-Id").is_none());
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 5 << 20).await?;
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        assert!(!String::from_utf8_lossy(&bytes).contains(TOKEN));
        Ok((status, value))
    }
}

/// Build a self-contained protocol request with current fixture metadata and headers.
///
/// # Errors
/// Rejects non-object parameters and propagates invalid request-header construction.
pub fn request_message(
    id: u64,
    method: &str,
    mut params: Value,
    token: &str,
) -> TestResult<Request<Body>> {
    drop(
        params
            .as_object_mut()
            .ok_or_else(|| std::io::Error::other("invalid fixture parameters"))?
            .insert(
                "_meta".to_owned(),
                json!({
            "io.modelcontextprotocol/protocolVersion":"2026-07-28",
            "io.modelcontextprotocol/clientInfo":{"name":"synthetic","version":"1"},
            "io.modelcontextprotocol/clientCapabilities":{}}),
            ),
    );
    let name = params
        .get("name")
        .or_else(|| params.get("uri"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    Ok(Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("Host", "resource.example")
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2026-07-28")
        .header("Mcp-Method", method)
        .header("Mcp-Name", name)
        .body(Body::from(
            json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}).to_string(),
        ))?)
}

/// Store a synthetic response in the selected shared fixture slot.
///
/// # Errors
/// Returns an error if the response slot's mutex is poisoned.
fn set_reply(slot: &Mutex<Option<Reply>>, reply: Reply) -> TestResult<()> {
    let Ok(mut current) = slot.lock() else {
        return Err(std::io::Error::other("fixture reply unavailable").into());
    };
    *current = Some(reply);
    Ok(())
}

/// Check introspection request credentials and return the configured or current claims.
///
/// # Errors
/// Returns an internal error for a poisoned response slot or service unavailable
/// when the system clock precedes the Unix epoch.
///
/// # Panics
/// Fails if machine authorization, form content type or encoded delegated
/// credential and token-type hint differ from the expected fixture request.
async fn introspect(
    State(state): State<Arc<StateData>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response, StatusCode> {
    assert_eq!(
        headers
            .get(header::AUTHORIZATION)
            .map(axum::http::HeaderValue::as_bytes),
        Some(SERVICE_AUTH.as_bytes())
    );
    assert_eq!(
        headers
            .get(header::CONTENT_TYPE)
            .map(axum::http::HeaderValue::as_bytes),
        Some(b"application/x-www-form-urlencoded".as_slice())
    );
    let expected = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("token", &state.token)
        .append_pair("token_type_hint", "access_token")
        .finish();
    assert_eq!(body.as_ref(), expected.as_bytes());
    record_trace_headers(
        &headers,
        &state.introspection_traceparents,
        &state.introspection_tracestates,
    )?;
    discard_count(state.verifies.fetch_add(1, Ordering::SeqCst));
    let reply = {
        let Ok(slot) = state.introspection_reply.lock() else {
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        };
        slot.clone()
    };
    if let Some(reply) = reply {
        return Ok(reply.into_response());
    }
    Ok(axum::Json(claims(&state)?).into_response())
}

/// Produce current synthetic introspection claims from the fixture authority state.
///
/// # Errors
/// Returns service unavailable if the system clock precedes the Unix epoch.
fn claims(state: &StateData) -> Result<Value, StatusCode> {
    let Ok(elapsed) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    };
    let now = elapsed.as_secs();
    Ok(
        json!({"active":state.active.load(Ordering::SeqCst),"iss":state.issuer,
        "aud":state.resource,"exp":now.saturating_add(60),"iat":now,"token_type":"Bearer",
        "scope":"read","jti":"synthetic-credential-reference","client_id":state.client_id}),
    )
}

/// Check execution identity, track active work and return the configured fixture result.
///
/// # Errors
/// Returns bad request for invalid JSON and an internal error for a poisoned response slot.
///
/// # Panics
/// Fails if machine authorization, content type, delegated credential, credential
/// reference, client identity or supplied context differs from the fixture contract.
async fn execute(
    State(state): State<Arc<StateData>>,
    headers: HeaderMap,
    bytes: axum::body::Bytes,
) -> Result<Response, StatusCode> {
    assert_eq!(
        headers
            .get(header::AUTHORIZATION)
            .map(axum::http::HeaderValue::as_bytes),
        Some(SERVICE_AUTH.as_bytes())
    );
    assert_eq!(
        headers
            .get(header::CONTENT_TYPE)
            .map(axum::http::HeaderValue::as_bytes),
        Some(b"application/json".as_slice())
    );
    let Ok(input) = logbrew_mcp::json::object(&bytes, 64 << 10) else {
        return Err(StatusCode::BAD_REQUEST);
    };
    assert_eq!(
        input.get("token").and_then(Value::as_str),
        Some(state.token.as_str())
    );
    assert_eq!(
        input.get("credential_id").and_then(Value::as_str),
        Some("synthetic-credential-reference")
    );
    assert_eq!(
        input.get("client_id").and_then(Value::as_str),
        Some(state.client_id.as_str())
    );
    record_trace_headers(&headers, &state.traceparents, &state.tracestates)?;
    if let Some(request) = input.get("request") {
        let Ok(mut seen) = state.requests.lock() else {
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        };
        seen.push(request.clone());
    }
    discard_count(state.calls.fetch_add(1, Ordering::SeqCst));
    discard_count(state.active_executions.fetch_add(1, Ordering::SeqCst));
    let _active = ExecutionGuard(Arc::clone(&state.active_executions));
    if state.pause.load(Ordering::SeqCst) {
        state.release.notified().await;
    }
    if let Some(context) = input.pointer("/request/input/context") {
        assert_eq!(
            context.get("$serde_json::private::Number"),
            Some(&json!("123"))
        );
        assert_eq!(context.get("context"), Some(&json!("preserved")));
    }
    let reply = {
        let Ok(slot) = state.reply.lock() else {
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        };
        slot.clone()
    };
    Ok(reply.map_or_else(
        || axum::Json(json!({"count":3_i32})).into_response(),
        Reply::into_response,
    ))
}

/// Record one upstream request's `traceparent` and `tracestate` headers in arrival order.
///
/// # Errors
/// Returns an internal error if either trace recording slot is poisoned.
fn record_trace_headers(
    headers: &HeaderMap,
    traceparents: &Mutex<Vec<Option<String>>>,
    tracestates: &Mutex<Vec<Option<String>>>,
) -> Result<(), StatusCode> {
    let traceparent = headers
        .get("traceparent")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let tracestate = headers
        .get("tracestate")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    {
        let Ok(mut seen) = traceparents.lock() else {
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        };
        seen.push(traceparent);
    }
    {
        let Ok(mut seen) = tracestates.lock() else {
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        };
        seen.push(tracestate);
    }
    Ok(())
}

/// Check the maximum-size result and over-budget failure envelopes.
///
/// # Errors
/// Returns an error if a maximum-size result omits its data.
///
/// Fails if encoded data size, data/error exclusivity or the rejected result's
/// error category differs from the expected envelope.
pub fn assert_output_budget(content: &Value, size: usize) -> TestResult<()> {
    if size == logbrew_mcp::OUTPUT_BYTES {
        ensure_eq!(
            content
                .get("data")
                .ok_or("missing output data")?
                .to_string()
                .len(),
            size
        );
        ensure_eq!(content.get("error"), Some(&Value::Null));
    } else {
        ensure_eq!(content.get("data"), Some(&Value::Null));
        ensure_eq!(content.pointer("/error/code"), Some(&json!("unavailable")));
    }
    Ok(())
}
