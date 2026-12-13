//! The Events extension (SEP-3415): a client on MCP 2026-07-28 polls or
//! subscribes to a project's issue and alert events, and gets only events from
//! projects that its token can read.

use alloc::{collections::BTreeMap, sync::Arc};
use core::{
    sync::atomic::{AtomicU16, Ordering},
    time::Duration,
};
use std::{net::TcpListener, sync::Mutex};

use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse as _, Response},
    routing::post,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit as _, Mac as _};
use serde_json::{Value, json};
use sha2::Sha256;

use super::{
    http::{Fixture, TOKEN},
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
            seen: Mutex::new(Vec::new()),
        });
        let app = Router::new()
            .route("/hook", post(receive))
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
        return if valid {
            axum::Json(json!({"challenge":payload.get("challenge")})).into_response()
        } else {
            StatusCode::UNAUTHORIZED.into_response()
        };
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
            Some(&json!({"resources":{},"tools":{}}))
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
