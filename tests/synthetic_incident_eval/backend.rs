//! Loopback HTTPS backend wiring the real `logbrew-mcp` router to the seeded dataset.

use alloc::sync::Arc;
use core::net::SocketAddr;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use std::net::TcpListener;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::{Body, Bytes, to_bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use axum::{Router, routing::post};
use base64::Engine as _;
use logbrew_mcp::admission::Admission;
use logbrew_mcp::catalog::Catalog;
use logbrew_mcp::protocol;
use logbrew_mcp::upstream::{MachineCredential, Upstream, UpstreamOptions};
use logbrew_mcp::webhooks::Webhooks;
use rustls::pki_types::{CertificateDer, pem::PemObject as _};
use serde_json::{Value, json};
use tower::ServiceExt as _;
use zeroize::Zeroizing;

use crate::{TestResult, checks::ensure_eq, dataset::TelemetryDataset};

const RESOURCE: &str = "https://resource.example/mcp";
const TOKEN: &str = "SYNTHETIC_EVAL_DELEGATED_TOKEN";

struct BackendState {
    issuer: String,
    auth: String,
    dataset: Arc<TelemetryDataset>,
    recorded: Mutex<Vec<(String, Value)>>,
}

pub struct EvalServer {
    state: Arc<BackendState>,
    router: Router,
    next_id: AtomicU64,
    handle: axum_server::Handle<SocketAddr>,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl Drop for EvalServer {
    fn drop(&mut self) {
        self.handle.shutdown();
        self.task.abort();
    }
}

impl EvalServer {
    /// Start the loopback HTTPS mock API and real `logbrew-mcp` router with the shipped catalog.
    ///
    /// # Errors
    /// Propagates catalog verification, TLS setup, listener bind, or router errors.
    pub async fn start(dataset: Arc<TelemetryDataset>) -> TestResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let issuer = format!("https://localhost:{}", listener.local_addr()?.port());
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
        let pem = cert.cert.pem();
        let key_bytes = cert.signing_key.serialize_pem().into_bytes();
        let tls =
            axum_server::tls_rustls::RustlsConfig::from_pem(pem.as_bytes().to_vec(), key_bytes)
                .await?;
        let (sid, sec) = ("synthetic-eval-service", "SYNTHETIC_EVAL_SERVICE_SECRET");
        let b64 = base64::engine::general_purpose::STANDARD.encode(format!("{sid}:{sec}"));
        let state = Arc::new(BackendState {
            issuer: issuer.clone(),
            auth: format!("Basic {b64}"),
            dataset,
            recorded: Mutex::new(Vec::new()),
        });
        let cred = MachineCredential::new(sid.to_owned(), Zeroizing::new(sec.to_owned()))?;
        let opts = UpstreamOptions {
            introspection_endpoint: format!("{issuer}/introspect"),
            execution_endpoint: format!("{issuer}/execute"),
            issuer: issuer.clone(),
            service_credential: cred,
        };
        let up = Upstream::with_certificate(
            opts,
            Some(CertificateDer::from_pem_slice(pem.as_bytes())?),
        )?;
        let open = Admission {
            burst: 64,
            per_minute: 60_000,
            tracked_clients: 64,
            rejected_token_seconds: 0,
            trusted_proxy: None,
        };
        let router = protocol::router(
            load_catalog()?,
            up,
            Webhooks::new()?,
            vec![RESOURCE.to_owned()],
            issuer,
            open,
        )?;
        let app = Router::new()
            .route("/introspect", post(introspect))
            .route("/execute", post(execute))
            .with_state(Arc::clone(&state));
        let handle = axum_server::Handle::new();
        let task = tokio::spawn(
            axum_server::from_tcp_rustls(listener, tls)?
                .handle(handle.clone())
                .serve(app.into_make_service()),
        );
        let _: SocketAddr = tokio::time::timeout(Duration::from_secs(3), handle.listening())
            .await?
            .ok_or("eval backend listener unavailable")?;
        Ok(Self {
            state,
            router,
            next_id: AtomicU64::new(1),
            handle,
            task,
        })
    }

    #[must_use]
    pub fn counts(&self) -> (usize, usize, usize, usize, usize) {
        self.state.dataset.counts()
    }

    #[must_use]
    pub fn recorded(&self) -> Vec<(String, Value)> {
        self.state
            .recorded
            .lock()
            .map_or_else(|_| Vec::new(), |e| e.clone())
    }

    pub fn clear_recorded(&self) {
        if let Ok(mut e) = self.state.recorded.lock() {
            e.clear();
        }
    }

    /// # Errors
    /// Returns request, transport, header, or JSON decoding errors.
    pub async fn mcp_call(
        &self,
        tool: &str,
        args: Value,
    ) -> TestResult<(StatusCode, usize, Value)> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let body = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": tool, "arguments": args, "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientInfo": {"name": "synthetic-eval", "version": "1"}, "io.modelcontextprotocol/clientCapabilities": {}}}});
        let req = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("Host", "resource.example")
            .header("Authorization", format!("Bearer {TOKEN}"))
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .header("MCP-Protocol-Version", "2026-07-28")
            .header("Mcp-Method", "tools/call")
            .header("Mcp-Name", tool)
            .body(Body::from(body.to_string()))?;
        let res = self.router.clone().oneshot(req).await?;
        let cache = res
            .headers()
            .get("Cache-Control")
            .map(axum::http::HeaderValue::as_bytes);
        ensure_eq!(cache, Some(b"no-store".as_slice()));
        let st = res.status();
        let bytes = to_bytes(res.into_body(), 5 << 20).await?;
        let doc: Value = serde_json::from_slice(&bytes)?;
        let out = doc
            .pointer("/result/structuredContent")
            .cloned()
            .unwrap_or(Value::Null);
        Ok((st, bytes.len(), out))
    }

    /// # Errors
    /// Returns operation lookup or JSON serialization errors.
    pub fn direct_execute(&self, op: &str, input: &Value) -> TestResult<(usize, Value)> {
        let data = self.state.dataset.execute_operation(op, input)?;
        Ok((serde_json::to_vec(&data)?.len(), data))
    }
}

/// # Errors
/// Returns filesystem, UTF-8, hex-parsing, or catalog verification errors.
fn load_catalog() -> TestResult<Arc<Catalog>> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(dir.join("catalog/operations.json"))?;
    let pin = std::fs::read_to_string(dir.join("catalog/operations.json.sha256"))?;
    let hex = pin
        .strip_suffix("  operations.json\n")
        .filter(|s| s.len() == 64)
        .ok_or("invalid catalog sha256 pin")?;
    let mut sha = [0_u8; 32];
    for (slot, pair) in sha.iter_mut().zip(hex.as_bytes().chunks(2)) {
        *slot = u8::from_str_radix(core::str::from_utf8(pair)?, 16)?;
    }
    Ok(Catalog::load(&bytes, &sha)?)
}

fn auth_ok(headers: &HeaderMap, expected: &str) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .map(axum::http::HeaderValue::as_bytes)
        == Some(expected.as_bytes())
}

/// # Errors
/// Returns an HTTP status code if auth fails or the system clock fails.
async fn introspect(
    State(state): State<Arc<BackendState>>,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    if !auth_ok(&headers, &state.auth) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let Ok(elapsed) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    };
    let now = elapsed.as_secs();
    Ok(axum::Json(json!({"active": true, "iss": state.issuer, "aud": RESOURCE, "exp": now.saturating_add(120), "iat": now, "token_type": "Bearer", "scope": "read", "jti": "synthetic-eval-cred", "client_id": "synthetic-eval-client"})).into_response())
}

/// # Errors
/// Returns an HTTP status code if auth fails, JSON is invalid, or the subject is missing.
async fn execute(
    State(state): State<Arc<BackendState>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Response, StatusCode> {
    if !auth_ok(&headers, &state.auth) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let Ok(payload) = logbrew_mcp::json::object(&bytes, 64 << 10) else {
        return Err(StatusCode::BAD_REQUEST);
    };
    let op = payload
        .pointer("/request/operation")
        .and_then(Value::as_str);
    let (Some(op), Some(input)) = (op, payload.pointer("/request/input")) else {
        return Err(StatusCode::BAD_REQUEST);
    };
    if let Ok(mut log) = state.recorded.lock() {
        log.push((op.to_owned(), input.clone()));
    }
    state.dataset.execute_operation(op, input).map_or_else(
        |_| Err(StatusCode::NOT_FOUND),
        |d| Ok(axum::Json(d).into_response()),
    )
}
