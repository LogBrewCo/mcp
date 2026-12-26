//! The Events extension (SEP-3415): a client on MCP 2026-07-28 polls or
//! subscribes to a project's issue and alert events, and gets only events from
//! projects that its token can read.

use alloc::{collections::BTreeMap, sync::Arc};
use core::{
    fmt::Write as _,
    sync::atomic::{AtomicU16, AtomicUsize, Ordering},
    time::Duration,
};
use std::{
    fs,
    net::TcpListener,
    os::unix::fs::{DirBuilderExt as _, PermissionsExt as _},
    path::PathBuf,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    Router,
    body::{Bytes, to_bytes},
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse as _, Response},
    routing::post,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit as _, Mac as _};
use logbrew_mcp::startup::{Config, Service};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::sync::Barrier;
use tower::ServiceExt as _;

use super::{
    http::{Fixture, TOKEN, request_message},
    legacy,
};
use crate::checks::{ensure, ensure_eq};

type TestResult<T> = Result<T, Box<dyn core::error::Error + Send + Sync>>;

const PROJECT: &str = "00000000-0000-4000-8000-000000000001";
const OTHER_PROJECT: &str = "00000000-0000-4000-8000-000000000002";
/// Base64 of 32 synthetic key bytes.
const KEY: &str = "U1lOVEhFVElDX1dFQkhPT0tfU0lHTklOR19LRVlfMzI=";

fn secret() -> String {
    format!("whsec_{KEY}")
}

/// The default synthetic operation plus `projects.activity.v1`.
///
/// # Errors
/// Returns a serialization error.
fn catalog() -> TestResult<Vec<u8>> {
    let info = |summary: &str| {
        json!({"summary":summary,"permission":"read","documentation":"https://docs.example/ops",
            "stability":"experimental","cost":"one read","safety":"read_only"})
    };
    let nullable = json!({"type":["string","null"]});
    Ok(serde_json::to_vec(
        &json!({"format_version":1_i32,"operations":[
            {"id":"logs.read.v1","info":info("Read logs"),
                "input_schema":{"type":"object","additionalProperties":false,"properties":{}},
                "output_schema":{"type":"object","properties":{"count":{"type":"integer"}}}},
            {"id":"projects.activity.v1","info":info("Read a project's issue and alert activity"),
                "input_schema":{"type":"object","additionalProperties":false,
                    "required":["project_id","type"],"properties":{
                    "project_id":{"type":"string","format":"uuid"},
                    "type":{"type":"string","enum":["issue.created","issue.regressed",
                        "issue.reopened","alert_rule.fired"]},
                    "cursor":{"type":"string","maxLength":512},
                    "since":{"type":"string","format":"date-time"},
                    "limit":{"type":"integer","minimum":0,"maximum":100}}},
                "output_schema":{"type":"object","additionalProperties":false,
                    "required":["activity","cursor","has_more","truncated"],"properties":{
                    "activity":{"type":"array","items":{"type":"object","additionalProperties":false,
                        "required":["id","type","at","cursor","project_id","issue_id","title","link",
                            "alert_rule_id","alert_rule_name"],"properties":{
                        "id":{"type":"string"},"type":{"type":"string"},"at":{"type":"string"},
                        "cursor":{"type":"string"},"project_id":{"type":"string"},
                        "issue_id":nullable,"title":{"type":"string"},"link":{"type":"string"},
                        "alert_rule_id":nullable,"alert_rule_name":nullable}}},
                    "cursor":{"type":"string"},"has_more":{"type":"boolean"},
                    "truncated":{"type":"boolean"}}}}
        ]}),
    )?)
}

fn item(kind: &str, project: &str, id: &str, cursor: &str) -> Value {
    let alert = kind == "alert_rule.fired";
    json!({"id":id,"type":kind,"at":"2026-12-13T10:00:00Z","cursor":cursor,"project_id":project,
        "issue_id":"issue-1","title":"TypeError in checkout","link":"https://logbrew.co/issues/issue-1",
        "alert_rule_id":alert.then_some("rule-1"),"alert_rule_name":alert.then_some("Checkout errors")})
}

/// Set the next API answers to one activity page.
///
/// # Errors
/// Returns a fixture reply error.
fn page(fixture: &Fixture, activity: &[Value], cursor: &str, more: bool) -> TestResult<()> {
    fixture.reply(
        StatusCode::OK,
        json!({"activity":activity,"cursor":cursor,"has_more":more,"truncated":more}).to_string(),
        HeaderMap::new(),
    )
}

/// The `error` member of a JSON-RPC answer.
///
/// # Errors
/// Returns an error for an HTTP failure or an answer without an error.
async fn rpc_error(fixture: &Fixture, method: &str, params: Value) -> TestResult<Value> {
    let (status, reply) = fixture.request(method, params, TOKEN).await?;
    ensure_eq!(status, StatusCode::OK);
    Ok(reply.get("error").cloned().ok_or("expected an error")?)
}

/// One request the synthetic webhook endpoint received.
#[derive(Clone)]
struct Delivery {
    id: String,
    subscription: String,
    signed: bool,
    body: Value,
}

struct HookState {
    status: AtomicU16,
    ok_budget: AtomicUsize,
    verify_barrier: Option<Arc<Barrier>>,
    seen: Mutex<Vec<Delivery>>,
}

/// A synthetic HTTPS webhook endpoint on `localhost` that checks each
/// signature, answers challenges, and answers events with `status`.
struct Hook {
    state: Arc<HookState>,
    url: String,
    handle: axum_server::Handle<core::net::SocketAddr>,
}

impl Drop for Hook {
    fn drop(&mut self) {
        self.handle.shutdown();
    }
}

impl Hook {
    /// # Errors
    /// Returns a listener, TLS, or startup error.
    async fn start(fixture: &Fixture, status: StatusCode) -> TestResult<Self> {
        Self::start_with(fixture, status, 0, None).await
    }

    /// # Errors
    /// Returns a listener, TLS, or startup error.
    async fn start_with(
        fixture: &Fixture,
        status: StatusCode,
        ok_budget: usize,
        verify_barrier: Option<Arc<Barrier>>,
    ) -> TestResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let (certificate, key) = fixture.tls();
        let tls = axum_server::tls_rustls::RustlsConfig::from_pem(
            certificate.as_bytes().to_vec(),
            key.as_bytes().to_vec(),
        )
        .await?;
        let state = Arc::new(HookState {
            status: AtomicU16::new(status.as_u16()),
            ok_budget: AtomicUsize::new(ok_budget),
            verify_barrier,
            seen: Mutex::new(Vec::new()),
        });
        let app = Router::new()
            .route("/hook", post(receive))
            .route("/hook/{slot}", post(receive))
            .with_state(Arc::clone(&state));
        let handle = axum_server::Handle::new();
        drop(tokio::spawn(
            axum_server::from_tcp_rustls(listener, tls)?
                .handle(handle.clone())
                .serve(app.into_make_service()),
        ));
        let _: core::net::SocketAddr =
            tokio::time::timeout(Duration::from_secs(3), handle.listening())
                .await?
                .ok_or("hook listener unavailable")?;
        Ok(Self {
            state,
            url: format!("https://localhost:{port}/hook"),
            handle,
        })
    }

    fn seen(&self) -> Vec<Delivery> {
        self.state
            .seen
            .lock()
            .map_or_else(|_| Vec::new(), |seen| seen.clone())
    }

    fn subscribe(&self, name: &str) -> Value {
        json!({"name":name,"arguments":{"project_id":PROJECT},
            "delivery":{"mode":"webhook","url":self.url,"secret":secret()},"cursor":null})
    }
}

/// Check a Standard Webhooks signature header against the synthetic key.
fn signed(headers: &HeaderMap, body: &[u8]) -> bool {
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    };
    let (Ok(key), id, timestamp) = (
        STANDARD.decode(KEY),
        header("webhook-id"),
        header("webhook-timestamp"),
    ) else {
        return false;
    };
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(&key) else {
        return false;
    };
    mac.update(format!("{id}.{timestamp}.").as_bytes());
    mac.update(body);
    let expected = format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes()));
    header("webhook-signature")
        .split(' ')
        .any(|signature| signature == expected)
}

async fn receive(State(state): State<Arc<HookState>>, headers: HeaderMap, body: Bytes) -> Response {
    let payload: Value = serde_json::from_slice(&body).unwrap_or_default();
    let delivery = Delivery {
        id: headers
            .get("webhook-id")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned(),
        subscription: headers
            .get("x-mcp-subscription-id")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned(),
        signed: signed(&headers, &body),
        body: payload.clone(),
    };
    let valid = delivery.signed;
    if let Ok(mut seen) = state.seen.lock() {
        seen.push(delivery);
    }
    if payload.get("type") == Some(&json!("verification")) {
        if let Some(barrier) = state.verify_barrier.as_ref() {
            let _leader = barrier.wait().await;
        }
        return if valid {
            axum::Json(json!({"challenge":payload.get("challenge")})).into_response()
        } else {
            StatusCode::UNAUTHORIZED.into_response()
        };
    }
    if state
        .ok_budget
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
            left.checked_sub(1)
        })
        .is_ok()
    {
        return StatusCode::OK.into_response();
    }
    StatusCode::from_u16(state.status.load(Ordering::SeqCst))
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
        .into_response()
}

/// Event deliveries, without control envelopes.
/// Wait up to 5 seconds until `done` holds for the requests `hook` received.
///
/// # Errors
/// Returns an error when the wait expires.
async fn until(hook: &Hook, done: impl Fn(&[Delivery]) -> bool) -> TestResult<Vec<Delivery>> {
    for _ in 0_u32..250 {
        let seen = hook.seen();
        if done(&seen) {
            return Ok(seen);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Err("the webhook endpoint did not receive the expected requests".into())
}

/// How many times each event message arrived.
fn per_message(seen: &[Delivery]) -> BTreeMap<&str, usize> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for event in events(seen) {
        let count = counts.entry(event.id.as_str()).or_default();
        *count = count.saturating_add(1);
    }
    counts
}

fn events(seen: &[Delivery]) -> Vec<&Delivery> {
    seen.iter()
        .filter(|delivery| delivery.body.get("type").is_none())
        .collect()
}

#[tokio::test]
/// # Errors
///
/// Returns an error if `server/discover` on 2026-07-28 does not declare the
/// extension with the activity operation in the catalog, `events/list` does
/// not describe the 4 project events, or a 2025-11-25 or 2025-06-18 client, or
/// a catalog without the operation, sees any part of the extension.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn events_need_protocol_2026_07_28_and_the_activity_operation() -> TestResult<()> {
    let fixture = Fixture::with_catalog(catalog()?).await?;
    let (_, discover) = fixture.request("server/discover", json!({}), TOKEN).await?;
    ensure_eq!(
        discover.pointer("/result/capabilities/extensions/io.modelcontextprotocol~1events"),
        Some(&json!({}))
    );
    let (_, list) = super::apps::send_anonymous(&fixture, "events/list", json!({})).await?;
    let described: Vec<(&str, &Value, &Value)> = list
        .pointer("/result/events")
        .and_then(Value::as_array)
        .ok_or("events")?
        .iter()
        .filter_map(|event| {
            Some((
                event.get("name")?.as_str()?,
                event.get("delivery")?,
                event.pointer("/inputSchema/required")?,
            ))
        })
        .collect();
    let both = json!(["poll", "webhook"]);
    let project = json!(["project_id"]);
    ensure_eq!(
        described,
        [
            "issue.created",
            "issue.regressed",
            "issue.reopened",
            "alert_rule.fired"
        ]
        .map(|name| (name, &both, &project))
        .to_vec()
    );
    for version in ["2025-06-18", "2025-11-25"] {
        let (_, init, _) =
            legacy::send(&fixture, None, Some(TOKEN), &legacy::initialize(version)).await?;
        ensure_eq!(
            init.pointer("/result/capabilities"),
            Some(&json!({"prompts":{},"resources":{},"tools":{}}))
        );
        let message = json!({"jsonrpc":"2.0","id":2_u32,"method":"events/list","params":{}});
        let (_, reply, _) = legacy::send(&fixture, Some(version), Some(TOKEN), &message).await?;
        ensure_eq!(reply.pointer("/error/code"), Some(&json!(-32_601_i32)));
    }
    let without = Fixture::new().await?;
    let (status, reply) = without.request("events/list", json!({}), TOKEN).await?;
    ensure_eq!(
        (status, reply.pointer("/error/code")),
        (StatusCode::NOT_FOUND, Some(&json!(-32_601_i32)))
    );
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
/// # Errors
///
/// Returns an error if a poll does not return the API page's events for the
/// polled project and type as occurrences with its cursor, `hasMore`, and
/// `truncated`, or a `null` cursor does not start from now without events.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn poll_returns_the_projects_events_after_the_cursor() -> TestResult<()> {
    let fixture = Fixture::with_catalog(catalog()?).await?;
    page(
        &fixture,
        &[
            item("alert_rule.fired", PROJECT, "event-1", "c1"),
            item("alert_rule.fired", OTHER_PROJECT, "event-2", "c2"),
        ],
        "c2",
        true,
    )?;
    let poll = |cursor: Value| {
        json!({"name":"alert_rule.fired","arguments":{"project_id":PROJECT},
            "cursor":cursor,"maxEvents":10_u32,"maxAgeMs":60_000_u32})
    };
    let (_, reply) = fixture
        .request("events/poll", poll(json!("c0")), TOKEN)
        .await?;
    ensure_eq!(
        reply.get("result"),
        Some(
            &json!({"resultType":"complete","events":[{"eventId":"event-1",
            "name":"alert_rule.fired","timestamp":"2026-12-13T10:00:00Z","data":{
            "issue_id":"issue-1","title":"TypeError in checkout","project_id":PROJECT,
            "link":"https://logbrew.co/issues/issue-1","alert_rule_id":"rule-1",
            "alert_rule_name":"Checkout errors"}}],
            "cursor":"c2","truncated":true,"hasMore":true,"nextPollMs":50_u32})
        )
    );
    page(&fixture, &[], "head", false)?;
    let (_, now) = fixture
        .request("events/poll", poll(Value::Null), TOKEN)
        .await?;
    ensure_eq!(now.pointer("/result/events"), Some(&json!([])));
    ensure_eq!(now.pointer("/result/cursor"), Some(&json!("head")));
    let requests = fixture.state().requests();
    let inputs: Vec<_> = requests
        .iter()
        .map(|request| request.get("input"))
        .collect();
    ensure_eq!(inputs.len(), 2);
    let first = inputs.first().copied().flatten().ok_or("first input")?;
    ensure_eq!(first.get("cursor"), Some(&json!("c0")));
    ensure_eq!(first.get("limit"), Some(&json!(10_u32)));
    ensure!(first.get("since").is_some_and(Value::is_string));
    ensure_eq!(
        inputs.get(1).copied().flatten(),
        Some(&json!({"project_id":PROJECT,"type":"alert_rule.fired","limit":0_u32}))
    );
    ensure!(
        requests
            .iter()
            .all(|request| request.get("operation") == Some(&json!("projects.activity.v1")))
    );
    Ok(())
}

#[tokio::test]
/// # Errors
///
/// Returns an error if a poll or subscription for a project that the token
/// cannot read succeeds, or the subscription challenges its callback.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn a_project_the_token_cannot_read_is_forbidden() -> TestResult<()> {
    let fixture = Fixture::with_catalog(catalog()?).await?;
    let hook = Hook::start(&fixture, StatusCode::OK).await?;
    fixture.reply(StatusCode::FORBIDDEN, "{}".to_owned(), HeaderMap::new())?;
    let poll = json!({"name":"issue.created","arguments":{"project_id":PROJECT}});
    for (method, params) in [
        ("events/poll", poll),
        ("events/subscribe", hook.subscribe("issue.created")),
    ] {
        ensure_eq!(
            rpc_error(&fixture, method, params).await?.get("code"),
            Some(&json!(-32_024_i32))
        );
    }
    ensure!(hook.seen().is_empty());
    Ok(())
}

#[tokio::test]
/// # Errors
///
/// Returns an error if a subscription with an unknown event, other arguments,
/// a callback that is not public HTTPS, a secret that is not `whsec_` and
/// base64 of 24 to 64 bytes, or push delivery reaches the API or the endpoint.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn subscribe_refuses_unsafe_callbacks_and_secrets() -> TestResult<()> {
    let fixture = Fixture::with_catalog(catalog()?).await?;
    let hook = Hook::start(&fixture, StatusCode::OK).await?;
    let insecure = hook.url.replacen("https://", "http://", 1);
    let credentials = hook.url.replacen("https://", "https://user:pass@", 1);
    let short = format!("whsec_{}", STANDARD.encode([7_u8; 23]));
    let long = format!("whsec_{}", STANDARD.encode([7_u8; 65]));
    let cases: [(&str, Value, i32); 11] = [
        ("/name", json!("issue.unknown"), -32_023),
        ("/arguments", json!({}), -32_602),
        (
            "/arguments",
            json!({"project_id":PROJECT,"level":"error"}),
            -32_602,
        ),
        ("/delivery/url", json!(insecure), -32_602),
        ("/delivery/url", json!(credentials), -32_602),
        ("/delivery/url", json!("https://10.0.0.1/hook"), -32_602),
        ("/delivery/url", json!("https://[fd00::1]/hook"), -32_602),
        ("/delivery/secret", json!(KEY), -32_602),
        ("/delivery/secret", json!(short), -32_602),
        ("/delivery/secret", json!(long), -32_602),
        ("/delivery/mode", json!("push"), -32_026),
    ];
    for (pointer, value, code) in cases {
        let mut params = hook.subscribe("issue.created");
        *params.pointer_mut(pointer).ok_or(pointer)? = value;
        ensure_eq!(
            rpc_error(&fixture, "events/subscribe", params)
                .await?
                .get("code"),
            Some(&json!(code))
        );
    }
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
    ensure!(hook.seen().is_empty());
    Ok(())
}

#[tokio::test]
/// # Errors
///
/// Returns an error if a subscription does not challenge its endpoint with a
/// signed nonce first, the first new issue does not arrive signed with the
/// subscription ID and a safe cursor, or unsubscribing does not end it.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn subscription_verifies_the_endpoint_then_delivers_signed_events() -> TestResult<()> {
    let fixture = Fixture::with_catalog(catalog()?).await?;
    let hook = Hook::start(&fixture, StatusCode::OK).await?;
    page(&fixture, &[], "c0", false)?;
    let params = hook.subscribe("issue.created");
    let (_, reply) = fixture
        .request("events/subscribe", params.clone(), TOKEN)
        .await?;
    let result = reply.get("result").ok_or("subscribe result")?;
    let id = result.get("id").and_then(Value::as_str).ok_or("id")?;
    ensure!(id.starts_with("sub_") && id.len() == 36);
    ensure_eq!(result.get("cursor"), Some(&json!("c0")));
    ensure_eq!(result.get("truncated"), Some(&json!(false)));
    ensure!(result.get("refreshBefore").is_some_and(Value::is_string));
    let challenge = hook.seen();
    ensure_eq!(challenge.len(), 1);
    let challenge = challenge.first().ok_or("challenge")?;
    ensure!(challenge.signed && challenge.subscription == id);
    ensure!(challenge.id.starts_with("msg_verification_"));
    ensure_eq!(challenge.body.get("type"), Some(&json!("verification")));

    page(
        &fixture,
        &[item("issue.created", PROJECT, "event-1", "c1")],
        "c1",
        false,
    )?;
    let seen = until(&hook, |seen| !events(seen).is_empty()).await?;
    let event = events(&seen).first().copied().cloned().ok_or("event")?;
    ensure!(event.signed && event.subscription == id);
    ensure!(
        event.id.starts_with("msg_")
            && event.id.len() > 20
            && event
                .id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    );
    ensure_eq!(
        event.body,
        json!({"eventId":"event-1","name":"issue.created","timestamp":"2026-12-13T10:00:00Z",
            "data":{"issue_id":"issue-1","title":"TypeError in checkout","project_id":PROJECT,
            "link":"https://logbrew.co/issues/issue-1"},"cursor":"c0"})
    );
    let requests = fixture.state().requests();
    ensure_eq!(
        requests.first().and_then(|request| request.get("input")),
        Some(&json!({"project_id":PROJECT,"type":"issue.created","limit":0_u32}))
    );
    ensure_eq!(
        requests
            .get(1)
            .and_then(|request| request.pointer("/input/cursor")),
        Some(&json!("c0"))
    );

    let unsubscribe = json!({"name":"issue.created","arguments":{"project_id":PROJECT},
        "delivery":{"url":hook.url}});
    let (_, ended) = fixture
        .request("events/unsubscribe", unsubscribe.clone(), TOKEN)
        .await?;
    ensure_eq!(ended.get("result"), Some(&json!({"resultType":"complete"})));
    ensure_eq!(
        rpc_error(&fixture, "events/unsubscribe", unsubscribe)
            .await?
            .get("code"),
        Some(&json!(-32_023_i32))
    );
    Ok(())
}
#[tokio::test]
/// # Errors
///
/// Returns an error if a delivery answered `410` or `413` is sent again, or
/// one answered `500` is not retried 3 times under the same message ID.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn deliveries_retry_failures_but_never_after_410_or_413() -> TestResult<()> {
    for (status, attempts) in [
        (StatusCode::GONE, 1),
        (StatusCode::PAYLOAD_TOO_LARGE, 1),
        (StatusCode::INTERNAL_SERVER_ERROR, 4),
    ] {
        let fixture = Fixture::with_catalog(catalog()?).await?;
        let hook = Hook::start(&fixture, status).await?;
        page(&fixture, &[], "c0", false)?;
        let (_, reply) = fixture
            .request("events/subscribe", hook.subscribe("issue.regressed"), TOKEN)
            .await?;
        ensure!(reply.get("result").is_some());
        page(
            &fixture,
            &[item("issue.regressed", PROJECT, "event-1", "c1")],
            "c1",
            false,
        )?;
        // Each poll reads the same synthetic page again, as a new message.
        let seen = until(&hook, |seen| events(seen).len() >= 6).await?;
        let per_message = per_message(&seen);
        let first = events(&seen).first().map(|event| event.id.as_str());
        ensure_eq!(
            first.and_then(|id| per_message.get(id)).copied(),
            Some(attempts)
        );
        ensure!(per_message.values().all(|count| *count <= attempts));
    }
    Ok(())
}

#[tokio::test]
/// # Errors
///
/// Returns an error if a subscription whose token loses project access does
/// not send one signed `terminated` envelope and end.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn losing_access_terminates_the_subscription() -> TestResult<()> {
    let fixture = Fixture::with_catalog(catalog()?).await?;
    let hook = Hook::start(&fixture, StatusCode::OK).await?;
    page(&fixture, &[], "c0", false)?;
    let (_, reply) = fixture
        .request("events/subscribe", hook.subscribe("issue.reopened"), TOKEN)
        .await?;
    ensure!(reply.get("result").is_some());
    fixture.reply(StatusCode::FORBIDDEN, "{}".to_owned(), HeaderMap::new())?;
    let terminated = |seen: &[Delivery]| {
        seen.iter()
            .any(|delivery| delivery.body.get("type") == Some(&json!("terminated")))
    };
    let seen = until(&hook, terminated).await?;
    let envelope = seen.last().ok_or("terminated")?;
    ensure!(envelope.signed && envelope.id.starts_with("msg_terminated_"));
    ensure_eq!(
        envelope.body.pointer("/error/code"),
        Some(&json!(-32_024_i32))
    );
    let unsubscribe = json!({"name":"issue.reopened","arguments":{"project_id":PROJECT},
        "delivery":{"url":hook.url}});
    ensure_eq!(
        rpc_error(&fixture, "events/unsubscribe", unsubscribe)
            .await?
            .get("code"),
        Some(&json!(-32_023_i32))
    );
    Ok(())
}

#[tokio::test]
/// # Errors
///
/// Returns an error if `projects.activity.v1` appears in `tools/list`, runs as
/// a named tool, or stops working via `execute` and `events/poll`.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn projects_activity_is_hidden_from_tools_list_but_runs_via_execute_and_events()
-> TestResult<()> {
    let fixture = Fixture::with_catalog(catalog()?).await?;
    let (status, list) = fixture.request("tools/list", json!({}), TOKEN).await?;
    ensure_eq!(status, StatusCode::OK);
    let names: Vec<&str> = list
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .ok_or("tools")?
        .iter()
        .filter_map(|tool| tool.get("name").and_then(Value::as_str))
        .collect();
    ensure_eq!(names, vec!["logs_read"]);
    let hidden_call = rpc_error(
        &fixture,
        "tools/call",
        json!({"name":"projects_activity","arguments":{"project_id":PROJECT,"type":"issue.created","limit":0_u32}}),
    )
    .await?;
    ensure_eq!(hidden_call.get("code"), Some(&json!(-32_602_i32)));
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);

    page(&fixture, &[], "head", false)?;
    let (exec_status, exec_reply) = fixture
        .request(
            "tools/call",
            json!({"name":"execute","arguments":{"operation":"projects.activity.v1",
                "input":{"project_id":PROJECT,"type":"issue.created","limit":0_u32}}}),
            TOKEN,
        )
        .await?;
    ensure_eq!(exec_status, StatusCode::OK);
    ensure_eq!(
        exec_reply.pointer("/result/structuredContent/data/cursor"),
        Some(&json!("head"))
    );
    let (poll_status, poll_reply) = fixture
        .request(
            "events/poll",
            json!({"name":"issue.created","arguments":{"project_id":PROJECT},"cursor":null}),
            TOKEN,
        )
        .await?;
    ensure_eq!(poll_status, StatusCode::OK);
    ensure_eq!(poll_reply.pointer("/result/cursor"), Some(&json!("head")));
    Ok(())
}

#[tokio::test]
/// # Errors
///
/// Returns an error if concurrent `events/subscribe` requests racing past the
/// pre-challenge quota check can exceed the per-credential limit of 16.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn concurrent_subscribes_enforce_per_credential_quota_atomically() -> TestResult<()> {
    let fixture = Arc::new(Fixture::with_catalog(catalog()?).await?);
    let seed_hook = Hook::start(&fixture, StatusCode::OK).await?;
    page(&fixture, &[], "c0", false)?;
    for index in 1_u32..=15_u32 {
        let project = format!("00000000-0000-4000-8000-{index:012x}");
        let params = json!({"name":"issue.created","arguments":{"project_id":project},
            "delivery":{"mode":"webhook","url":seed_hook.url,"secret":secret()},"cursor":null});
        let (_, reply) = fixture.request("events/subscribe", params, TOKEN).await?;
        ensure!(reply.get("result").is_some(), "seed {index}: {reply}");
    }
    let race_hook =
        Hook::start_with(&fixture, StatusCode::OK, 0, Some(Arc::new(Barrier::new(4)))).await?;
    let mut racers = Vec::new();
    for slot in 0_u32..4_u32 {
        let fixture = Arc::clone(&fixture);
        let url = format!("{}/{slot}", race_hook.url);
        let project = format!(
            "00000000-0000-4000-8000-{:012x}",
            16_u32.saturating_add(slot)
        );
        racers.push(tokio::spawn(async move {
            let params = json!({"name":"issue.created","arguments":{"project_id":project},
                "delivery":{"mode":"webhook","url":url,"secret":secret()},"cursor":null});
            fixture.request("events/subscribe", params, TOKEN).await
        }));
    }
    let mut succeeded = 0_usize;
    let mut exhausted = 0_usize;
    for racer in racers {
        let (status, reply) = racer.await??;
        ensure_eq!(status, StatusCode::OK);
        if reply.get("result").is_some() {
            succeeded = succeeded.saturating_add(1);
        } else {
            ensure_eq!(reply.pointer("/error/code"), Some(&json!(-32_025_i32)));
            ensure_eq!(
                reply.pointer("/error/data/limit"),
                Some(&json!("subscriptions"))
            );
            exhausted = exhausted.saturating_add(1);
        }
    }
    ensure_eq!((succeeded, exhausted), (1, 3));
    Ok(())
}

#[tokio::test]
/// # Errors
///
/// Returns an error if sustained failures above 95% over 100 attempts fail to
/// suspend delivery, if a refresh omits `deliveryStatus` or fails to reactivate,
/// or if healthy recovery does not clear `lastError` and `failedSince`.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn rolling_failures_suspend_delivery_and_refresh_reports_status_and_reactivates()
-> TestResult<()> {
    let fixture = Fixture::with_catalog(catalog()?).await?;
    let hook = Hook::start_with(&fixture, StatusCode::GONE, 5, None).await?;
    page(&fixture, &[], "c0", false)?;
    let subscribe = hook.subscribe("issue.created");
    let (_, initial) = fixture
        .request("events/subscribe", subscribe.clone(), TOKEN)
        .await?;
    ensure!(initial.get("result").is_some());
    ensure!(initial.pointer("/result/deliveryStatus").is_none());

    let batch: Vec<Value> = (0_u32..50_u32)
        .map(|i| {
            item(
                "issue.created",
                PROJECT,
                &format!("evt-{i}"),
                &format!("c-{i}"),
            )
        })
        .collect();
    page(&fixture, &batch, "c-batch", false)?;
    // 5 OK + 95 GONE = 95% over 100 (stays Active); 101st attempt is 96/100 (>95%) -> Suspended.
    let seen = until(&hook, |seen| events(seen).len() >= 101).await?;
    ensure_eq!(events(&seen).len(), 101);
    tokio::time::sleep(Duration::from_millis(160)).await;
    ensure_eq!(events(&hook.seen()).len(), 101);

    hook.state
        .status
        .store(StatusCode::OK.as_u16(), Ordering::SeqCst);
    let (_, refreshed) = fixture
        .request("events/subscribe", subscribe.clone(), TOKEN)
        .await?;
    ensure_eq!(
        refreshed.pointer("/result/deliveryStatus/active"),
        Some(&json!(false))
    );
    ensure_eq!(
        refreshed.pointer("/result/deliveryStatus/lastError"),
        Some(&json!("http_4xx"))
    );
    ensure!(
        refreshed
            .pointer("/result/deliveryStatus/lastDeliveryAt")
            .is_some_and(Value::is_string)
    );
    ensure!(
        refreshed
            .pointer("/result/deliveryStatus/failedSince")
            .is_some_and(Value::is_string)
    );

    let resumed = until(&hook, |seen| events(seen).len() >= 102).await?;
    ensure!(events(&resumed).len() >= 102);

    let (_, recovered) = fixture
        .request("events/subscribe", subscribe, TOKEN)
        .await?;
    ensure_eq!(
        recovered.pointer("/result/deliveryStatus/active"),
        Some(&json!(true))
    );
    ensure_eq!(
        recovered.pointer("/result/deliveryStatus/lastError"),
        Some(&Value::Null)
    );
    ensure!(
        recovered
            .pointer("/result/deliveryStatus/lastDeliveryAt")
            .is_some_and(Value::is_string)
    );
    ensure!(
        recovered
            .pointer("/result/deliveryStatus/failedSince")
            .is_none()
    );
    Ok(())
}

#[tokio::test]
/// # Errors
///
/// Returns an error if `Mcp-Name` mismatch, duplicate, malformed base64, or
/// absence when the client declares `io.modelcontextprotocol/events` is not
/// rejected with HTTP 400 / `-32020`, or if valid base64 or draft omission fails.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn mcp_name_header_is_validated_on_event_operations() -> TestResult<()> {
    let fixture = Fixture::with_catalog(catalog()?).await?;
    page(&fixture, &[], "head", false)?;
    let send = |request: axum::http::Request<axum::body::Body>| async {
        let response = fixture.router().clone().oneshot(request).await?;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 64 << 10).await?;
        let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Ok::<_, Box<dyn core::error::Error + Send + Sync>>((status, body, bytes))
    };

    for method in [
        "events/poll",
        "events/subscribe",
        "events/unsubscribe",
        "events/stream",
    ] {
        let mut mismatch = request_message(
            7,
            method,
            json!({"name":"issue.created","arguments":{"project_id":PROJECT}}),
            TOKEN,
        )?;
        drop(
            mismatch
                .headers_mut()
                .insert("mcp-name", "issue.regressed".parse()?),
        );
        let (status, body, bytes) = send(mismatch).await?;
        ensure_eq!(status, StatusCode::BAD_REQUEST);
        ensure_eq!(body.pointer("/error/code"), Some(&json!(-32_020_i32)));
        ensure_eq!(body.get("id"), Some(&json!(7_u32)));
        ensure!(!String::from_utf8_lossy(&bytes).contains("issue.regressed"));
    }

    let mut duplicate = request_message(
        8,
        "events/poll",
        json!({"name":"issue.created","arguments":{"project_id":PROJECT}}),
        TOKEN,
    )?;
    let _: bool = duplicate
        .headers_mut()
        .append("mcp-name", "issue.created".parse()?);
    let (status, body, _) = send(duplicate).await?;
    ensure_eq!(status, StatusCode::BAD_REQUEST);
    ensure_eq!(body.pointer("/error/code"), Some(&json!(-32_020_i32)));

    let mut bad_b64 = request_message(
        9,
        "events/poll",
        json!({"name":"issue.created","arguments":{"project_id":PROJECT}}),
        TOKEN,
    )?;
    drop(
        bad_b64
            .headers_mut()
            .insert("mcp-name", "=?base64?%%%?=".parse()?),
    );
    let (status, body, _) = send(bad_b64).await?;
    ensure_eq!(status, StatusCode::BAD_REQUEST);
    ensure_eq!(body.pointer("/error/code"), Some(&json!(-32_020_i32)));

    for caps in [
        json!({"extensions":{"io.modelcontextprotocol/events":{}}}),
        json!({"io.modelcontextprotocol/events":{}}),
    ] {
        let mut req = axum::http::Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("Host", "resource.example")
            .header("Authorization", format!("Bearer {TOKEN}"))
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .header("MCP-Protocol-Version", "2026-07-28")
            .header("Mcp-Method", "events/poll")
            .body(axum::body::Body::from(
                json!({"jsonrpc":"2.0","id":10_u32,"method":"events/poll","params":{
                    "name":"issue.created","arguments":{"project_id":PROJECT},"cursor":null,
                    "_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities":caps}}})
                .to_string(),
            ))?;
        drop(req.headers_mut().remove("mcp-name"));
        let (status, body, _) = send(req).await?;
        ensure_eq!(status, StatusCode::BAD_REQUEST);
        ensure_eq!(body.pointer("/error/code"), Some(&json!(-32_020_i32)));
    }
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);

    let mut b64 = request_message(
        11,
        "events/poll",
        json!({"name":"issue.created","arguments":{"project_id":PROJECT},"cursor":null}),
        TOKEN,
    )?;
    drop(
        b64.headers_mut()
            .insert("mcp-name", "=?base64?aXNzdWUuY3JlYXRlZA==?=".parse()?),
    );
    let (status, body, _) = send(b64).await?;
    ensure_eq!(status, StatusCode::OK);
    ensure_eq!(body.pointer("/result/cursor"), Some(&json!("head")));

    let mut draft_omitted = request_message(
        12,
        "events/poll",
        json!({"name":"issue.created","arguments":{"project_id":PROJECT},"cursor":null}),
        TOKEN,
    )?;
    drop(draft_omitted.headers_mut().remove("mcp-name"));
    let (status, body, _) = send(draft_omitted).await?;
    ensure_eq!(status, StatusCode::OK);
    ensure_eq!(body.pointer("/result/cursor"), Some(&json!("head")));
    Ok(())
}

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _cleanup = fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
/// # Errors
///
/// Returns an error if `upstream_ca_file` fails to configure custom TLS trust
/// for `Upstream` and `Telemetry`, accepts invalid CA material, or leaks custom
/// trust into `Webhooks::new()`.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn upstream_ca_file_trusts_upstream_and_telemetry_without_trusting_webhooks() -> TestResult<()>
{
    let dir = TempDir(
        std::env::temp_dir().join(format!("logbrew-mcp-upstream-ca-{}", std::process::id())),
    );
    let _cleanup = fs::remove_dir_all(&dir.0);
    fs::DirBuilder::new().mode(0o700).create(&dir.0)?;
    let write = |name: &str, bytes: &[u8], mode: u32| -> TestResult<PathBuf> {
        let path = dir.0.join(name);
        fs::write(&path, bytes)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
        Ok(path)
    };

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
    let pem = cert.cert.pem();
    let key_pem = cert.signing_key.serialize_pem();
    let tls = axum_server::tls_rustls::RustlsConfig::from_pem(
        pem.as_bytes().to_vec(),
        key_pem.as_bytes().to_vec(),
    )
    .await?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    let issuer = format!("https://localhost:{port}");
    let resource = "https://resource.example/mcp".to_owned();
    let ingest_hits = Arc::new(AtomicUsize::new(0));
    let ingest_counter = Arc::clone(&ingest_hits);
    let introspect_issuer = issuer.clone();
    let introspect_resource = resource.clone();
    let backend = Router::new()
        .route(
            "/introspect",
            post(move || {
                let iss = introspect_issuer.clone();
                let aud = introspect_resource.clone();
                async move {
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0_u64, |elapsed| elapsed.as_secs());
                    axum::Json(json!({
                        "active": true, "iss": iss, "aud": aud,
                        "exp": now.saturating_add(60), "iat": now,
                        "token_type": "Bearer", "scope": "read",
                        "jti": "synthetic-cred", "client_id": "synthetic-client"
                    }))
                }
            }),
        )
        .route(
            "/execute",
            post(async || axum::Json(json!({"count": 7_i32}))),
        )
        .route(
            "/ingest",
            post(move || {
                let hits = Arc::clone(&ingest_counter);
                async move {
                    let _prev = hits.fetch_add(1, Ordering::SeqCst);
                    StatusCode::ACCEPTED
                }
            }),
        );
    let handle = axum_server::Handle::new();
    drop(tokio::spawn(
        axum_server::from_tcp_rustls(listener, tls)?
            .handle(handle.clone())
            .serve(backend.into_make_service()),
    ));
    let _: core::net::SocketAddr = tokio::time::timeout(Duration::from_secs(3), handle.listening())
        .await?
        .ok_or("backend listener unavailable")?;

    let catalog_bytes = catalog()?;
    let mut digest = String::new();
    for byte in Sha256::digest(&catalog_bytes) {
        write!(digest, "{byte:02x}")?;
    }
    let catalog_file = write("catalog.json", &catalog_bytes, 0o644)?;
    let secret_file = write("secret", b"SYNTHETIC_MACHINE_SECRET", 0o600)?;
    let telemetry_key_file = write("telemetry-key", b"SYNTHETIC_TELEMETRY_KEY", 0o600)?;
    let cert_file = write("cert.pem", pem.as_bytes(), 0o644)?;
    let key_file = write("key.pem", key_pem.as_bytes(), 0o600)?;
    let ca_file = write("upstream-ca.pem", pem.as_bytes(), 0o644)?;
    let bad_ca_file = write("bad-ca.pem", b"not-a-pem", 0o644)?;

    let make_config = |ca: Value| {
        json!({
            "version": "6", "listen": "127.0.0.1:8080",
            "resources": [resource],
            "admission": {"burst": 64_u32, "per_minute": 60_000_u32, "tracked_clients": 64_u32, "rejected_token_seconds": 0_u32},
            "issuer": issuer,
            "introspection_endpoint": format!("{issuer}/introspect"),
            "execution_endpoint": format!("{issuer}/execute"),
            "service_client_id": "synthetic-service",
            "service_secret_file": secret_file,
            "catalog_file": catalog_file,
            "catalog_sha256": digest,
            "certificate_file": cert_file,
            "private_key_file": key_file,
            "telemetry_endpoint": format!("{issuer}/ingest"),
            "telemetry_key_file": telemetry_key_file,
            "upstream_ca_file": ca
        })
    };

    ensure!(Config::decode(&serde_json::to_vec(&make_config(json!("")))?).is_err());
    let bad_config = write(
        "bad-config.json",
        &serde_json::to_vec(&make_config(json!(bad_ca_file)))?,
        0o600,
    )?;
    ensure!(Service::load(&bad_config).is_err());

    let config_path = write(
        "config.json",
        &serde_json::to_vec(&make_config(json!(ca_file)))?,
        0o600,
    )?;
    let service = Service::load(&config_path)?;
    let exporter = service.telemetry.ok_or("expected telemetry exporter")?;
    let export_task = tokio::spawn(exporter.run());

    let req = request_message(
        1,
        "tools/call",
        json!({"name":"logs_read","arguments":{}}),
        TOKEN,
    )?;
    let resp = service.router.clone().oneshot(req).await?;
    ensure_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(&to_bytes(resp.into_body(), 64 << 10).await?)?;
    ensure_eq!(
        body.pointer("/result/structuredContent/data/count"),
        Some(&json!(7_i32))
    );

    let sub_req = request_message(
        2,
        "events/subscribe",
        json!({"name":"issue.created","arguments":{"project_id":PROJECT},
            "delivery":{"mode":"webhook","url":format!("{issuer}/hook"),"secret":secret()},"cursor":null}),
        TOKEN,
    )?;
    let sub_resp = service.router.clone().oneshot(sub_req).await?;
    ensure_eq!(sub_resp.status(), StatusCode::OK);
    let sub_body: Value = serde_json::from_slice(&to_bytes(sub_resp.into_body(), 64 << 10).await?)?;
    ensure_eq!(sub_body.pointer("/error/code"), Some(&json!(-32_602_i32)));

    let mut delivered = false;
    for _ in 0_u32..100_u32 {
        if ingest_hits.load(Ordering::SeqCst) > 0 {
            delivered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    ensure!(
        delivered,
        "telemetry exporter did not reach HTTPS ingest via upstream_ca_file"
    );
    export_task.abort();
    handle.shutdown();
    Ok(())
}
