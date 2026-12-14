//! The Events extension (SEP-3415, `io.modelcontextprotocol/events`).
//!
//! On protocol 2026-07-28 and later, a client gets new, regressed, and
//! reopened issues and fired alert rules of one project, by poll or by signed
//! webhook.
//!
//! Every read runs the `projects.activity.v1` API operation with the caller's
//! token, so a subscriber gets events only from projects that its token can
//! read. A webhook subscription is soft state that this process keeps: each
//! grant lasts at most 1 hour and never outlives the token, the client
//! refreshes it with its current token, and after a restart the refresh
//! resumes from the client's cursor.

use alloc::{collections::BTreeMap, sync::Arc};
use core::{fmt::Write as _, time::Duration};
use std::{
    sync::{Mutex, PoisonError},
    time::{SystemTime, UNIX_EPOCH},
};

use rmcp::model::{ErrorCode, ErrorData, JsonObject, ServerCapabilities};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use url::Url;
use zeroize::Zeroizing;

use super::{Authority, Shared};
use crate::{
    Failure,
    error::Kind,
    telemetry::rfc3339,
    upstream::Principal,
    webhooks::{Outcome, Refusal, Secret},
};

const EXTENSION: &str = "io.modelcontextprotocol/events";
/// The API operation that reads a project's activity in order after a cursor.
pub(super) const ACTIVITY: &str = "projects.activity.v1";
const ALERT_RULE_FIRED: &str = "alert_rule.fired";
/// Event names and descriptions, in `events/list` order.
const TYPES: [(&str, &str); 4] = [
    (
        "issue.created",
        "A new issue appeared in the project: its first occurrence was captured.",
    ),
    (
        "issue.regressed",
        "A resolved issue in the project happened again.",
    ),
    (
        "issue.reopened",
        "A resolved or archived issue in the project became unresolved again.",
    ),
    (ALERT_RULE_FIRED, "One of the project's alert rules fired."),
];

const INVALID_PARAMS: i32 = -32_602;
const NOT_FOUND: i32 = -32_023;
const FORBIDDEN: i32 = -32_024;
const RESOURCE_EXHAUSTED: i32 = -32_025;
const UNSUPPORTED: i32 = -32_026;
const CALLBACK_ENDPOINT: i32 = -32_027;

/// Longest grant; a refresh grants again.
const LONGEST_GRANT: Duration = Duration::from_secs(3_600);
/// Shortest grant a client can ask for, against refresh storms.
const SHORTEST_GRANT: Duration = Duration::from_secs(60);
/// How long a delivery still carries the replaced secret's signature too.
const ROTATION: Duration = Duration::from_secs(300);
/// How long a confirmed endpoint skips the challenge for one principal.
const VERIFIED_FOR: Duration = Duration::from_secs(3_600);
/// Delivery attempts per event: the first and 3 retries, about 10 minutes.
const ATTEMPTS: u32 = 4;
/// Rolling attempt window for circuit-breaker suspension (> 95% failure over >= 100 attempts).
const HEALTH_WINDOW: u8 = 100;
const SUSPEND_FAILURES: u32 = 95;
const HEALTH_WINDOW_MASK: u128 = u128::MAX.wrapping_shr(28);
const PER_CREDENTIAL: usize = 16;
const SUBSCRIPTIONS: usize = 1_024;
/// Challenge POSTs per callback host per minute.
const CHALLENGES_PER_HOST: u32 = 10;
/// Most entries kept in each bounded map of confirmations and challenges.
const REMEMBERED: usize = 4_096;
const POLL_BATCH: u64 = 50;
const CURSOR_BYTES: usize = 512;

/// Declare the extension in `server/discover` capabilities. The top-level
/// `events` key is the draft form that `ChatGPT` documents for discovery.
pub(super) fn declare(capabilities: &mut ServerCapabilities) {
    let _previous: Option<JsonObject> = capabilities
        .extensions
        .get_or_insert_with(Default::default)
        .insert(EXTENSION.to_owned(), JsonObject::new());
    let _previous_draft: Option<Value> = capabilities.extra.insert("events".to_owned(), json!({}));
}

/// Answer one `events/*` method.
///
/// # Errors
/// Returns the SEP-3415 error for the method.
pub(super) async fn handle(
    shared: Arc<Shared>,
    method: &str,
    params: Option<Value>,
    authority: Option<Authority>,
) -> Result<Value, ErrorData> {
    let params = match params {
        None => Map::new(),
        Some(Value::Object(params)) => params,
        Some(_) => return Err(error(INVALID_PARAMS, "params must be an object", None)),
    };
    let signed_in = || authority.clone().ok_or_else(forbidden);
    match method {
        "list" => list(&params),
        "poll" => poll(&shared, &params, &signed_in()?).await,
        "subscribe" => subscribe(shared, &params, signed_in()?).await,
        "unsubscribe" => unsubscribe(&shared, &params, &signed_in()?),
        "stream" => Err(error(
            UNSUPPORTED,
            "push delivery is not offered; use poll or webhook",
            Some(json!({"feature":"deliveryMode","value":"push"})),
        )),
        _ => Err(ErrorData::new(
            ErrorCode::METHOD_NOT_FOUND,
            "unknown method",
            None,
        )),
    }
}

/// The 4 event descriptors.
///
/// # Errors
/// `InvalidParams` for a pagination cursor: the list has only 1 page.
fn list(params: &Map<String, Value>) -> Result<Value, ErrorData> {
    if params.get("cursor").is_some_and(|cursor| !cursor.is_null()) {
        return Err(error(INVALID_PARAMS, "invalid event cursor", None));
    }
    let issue = json!({"type":"string","description":"Issue ID; read it with issues_investigate."});
    let common = [
        (
            "title",
            json!({"type":"string","description":"Issue title."}),
        ),
        (
            "project_id",
            json!({"type":"string","format":"uuid","description":"Project ID."}),
        ),
        (
            "link",
            json!({"type":"string","format":"uri","description":"The issue in LogBrew."}),
        ),
    ];
    let events: Vec<Value> = TYPES
        .iter()
        .map(|&(name, description)| {
            let mut properties: Map<String, Value> = common
                .iter()
                .map(|entry| (entry.0.to_owned(), entry.1.clone()))
                .collect();
            let mut required = vec!["issue_id", "title", "project_id", "link"];
            if name == ALERT_RULE_FIRED {
                drop(properties.insert(
                    "issue_id".to_owned(),
                    json!({"type":["string","null"],
                        "description":"Issue that fired the rule; null for a rule on all events."}),
                ));
                drop(properties.insert(
                    "alert_rule_id".to_owned(),
                    json!({"type":"string","description":"Alert rule ID."}),
                ));
                drop(properties.insert(
                    "alert_rule_name".to_owned(),
                    json!({"type":"string","description":"Alert rule name."}),
                ));
                required.extend(["alert_rule_id", "alert_rule_name"]);
            } else {
                drop(properties.insert("issue_id".to_owned(), issue.clone()));
            }
            json!({"name":name,"description":description,"delivery":["poll","webhook"],
                "inputSchema":{"type":"object","additionalProperties":false,"required":["project_id"],
                    "properties":{"project_id":{"type":"string","format":"uuid",
                        "description":"Project ID from projects_list."}}},
                "payloadSchema":{"type":"object","additionalProperties":false,
                    "required":required,"properties":properties}})
        })
        .collect();
    Ok(json!({"resultType":"complete","events":events}))
}

/// One event type and project.
struct Target {
    name: &'static str,
    project_id: String,
}

impl Target {
    /// The event name and its single `project_id` argument.
    ///
    /// # Errors
    /// `NotFound` for an unknown event name, `InvalidParams` for other arguments.
    fn parse(params: &Map<String, Value>) -> Result<Self, ErrorData> {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| error(INVALID_PARAMS, "name must be an event name", None))?;
        let name = TYPES
            .iter()
            .map(|&(known, _)| known)
            .find(|&known| known == name)
            .ok_or_else(|| error(NOT_FOUND, "unknown event", Some(json!({"kind":"event"}))))?;
        let arguments = params.get("arguments").and_then(Value::as_object);
        let project_id = arguments
            .filter(|arguments| arguments.len() == 1)
            .and_then(|arguments| arguments.get("project_id"))
            .and_then(Value::as_str)
            .filter(|id| uuid(id))
            .ok_or_else(|| {
                error(
                    INVALID_PARAMS,
                    "arguments must hold only project_id, a project UUID",
                    None,
                )
            })?;
        Ok(Self {
            name,
            project_id: project_id.to_ascii_lowercase(),
        })
    }
}

fn uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

/// A supplied cursor: absent and `null` mean "start from now".
///
/// # Errors
/// `InvalidParams` for a cursor that is not 1 to 512 visible ASCII characters.
fn cursor(params: &Map<String, Value>) -> Result<Option<String>, ErrorData> {
    let Some(value) = params.get("cursor").filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    value
        .as_str()
        .filter(|cursor| {
            !cursor.is_empty()
                && cursor.len() <= CURSOR_BYTES
                && cursor.bytes().all(|byte| byte.is_ascii_graphic())
        })
        .map(|cursor| Some(cursor.to_owned()))
        .ok_or_else(|| error(INVALID_PARAMS, "invalid cursor", None))
}

/// A non-negative integer parameter: absent and `null` give `None`.
///
/// # Errors
/// `InvalidParams` with `message` for any other value.
fn integer(
    params: &Map<String, Value>,
    name: &str,
    message: &'static str,
) -> Result<Option<u64>, ErrorData> {
    params
        .get(name)
        .filter(|value| !value.is_null())
        .map(|value| {
            value
                .as_u64()
                .ok_or_else(|| error(INVALID_PARAMS, message, None))
        })
        .transpose()
}

/// The replay floor from `maxAgeMs`, which applies only with a cursor.
///
/// # Errors
/// `InvalidParams` for a value that is not a non-negative integer.
fn since(
    params: &Map<String, Value>,
    cursor: Option<&String>,
) -> Result<Option<String>, ErrorData> {
    let Some(age) = integer(params, "maxAgeMs", "maxAgeMs must be an integer")? else {
        return Ok(None);
    };
    Ok(cursor.map(|_| {
        rfc3339(
            SystemTime::now()
                .checked_sub(Duration::from_millis(age))
                .unwrap_or(UNIX_EPOCH),
        )
    }))
}

/// One page of `projects.activity.v1`.
#[derive(Deserialize)]
struct Page {
    activity: Vec<Item>,
    cursor: String,
    has_more: bool,
    truncated: bool,
}

#[derive(Deserialize)]
struct Item {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    at: String,
    cursor: String,
    project_id: String,
    issue_id: Option<String>,
    title: String,
    link: String,
    alert_rule_id: Option<String>,
    alert_rule_name: Option<String>,
}

impl Item {
    /// The occurrence for `target`, or `None` for an item of another type or
    /// project, which the API must never send.
    fn occurrence(&self, target: &Target) -> Option<Map<String, Value>> {
        if (self.kind.as_str(), self.project_id.as_str())
            != (target.name, target.project_id.as_str())
        {
            return None;
        }
        let mut data = json!({"issue_id":self.issue_id,"title":self.title,
            "project_id":self.project_id,"link":self.link});
        if target.name == ALERT_RULE_FIRED {
            let fields = data.as_object_mut()?;
            drop(fields.insert(
                "alert_rule_id".to_owned(),
                json!(self.alert_rule_id.as_ref()?),
            ));
            drop(fields.insert(
                "alert_rule_name".to_owned(),
                json!(self.alert_rule_name.as_ref()?),
            ));
        } else {
            let _issue: &String = self.issue_id.as_ref()?;
        }
        let Value::Object(occurrence) = json!({"eventId":self.id,"name":target.name,
            "timestamp":self.at,"data":data})
        else {
            return None;
        };
        Some(occurrence)
    }
}

/// Read activity after `cursor` with the caller's authority. `limit` 0
/// returns no items and the position to start from.
///
/// # Errors
/// Returns the API failure, or `InvalidOutput` for a page outside the contract.
async fn read(
    shared: &Shared,
    principal: &Principal,
    token: &str,
    target: &Target,
    from: (Option<&String>, Option<String>),
    limit: u64,
) -> Result<Page, Failure> {
    let mut input = Map::new();
    drop(input.insert("project_id".to_owned(), json!(target.project_id)));
    drop(input.insert("type".to_owned(), json!(target.name)));
    drop(input.insert("limit".to_owned(), json!(limit)));
    if let Some(cursor) = from.0 {
        drop(input.insert("cursor".to_owned(), json!(cursor)));
    }
    if let Some(since) = from.1 {
        drop(input.insert("since".to_owned(), json!(since)));
    }
    let input = Value::Object(input);
    shared.catalog.input(ACTIVITY, &input)?;
    let data = shared
        .upstream
        .execute(principal, token, ACTIVITY, &input, None)
        .await?;
    shared.catalog.output(ACTIVITY, &data)?;
    serde_json::from_value(data).map_err(Failure::redact(Kind::InvalidOutput))
}

/// The JSON-RPC error for an API failure.
fn api_error(failure: Failure) -> ErrorData {
    match failure.kind {
        // An unknown project and one the token cannot read look the same.
        Kind::Unauthorized | Kind::PermissionDenied | Kind::NotFound => forbidden(),
        Kind::InvalidInput => error(INVALID_PARAMS, "invalid cursor or arguments", None),
        Kind::Throttled => error(
            RESOURCE_EXHAUSTED,
            "too many requests; poll less often",
            Some(json!({"limit":"requests"})),
        ),
        Kind::Configuration | Kind::UnknownOperation | Kind::InvalidOutput | Kind::Unavailable => {
            ErrorData::new(
                ErrorCode::INTERNAL_ERROR,
                "events are unavailable; try again later",
                None,
            )
        }
    }
}

/// The target's events after the cursor; without a cursor, none and the
/// position to start from.
///
/// # Errors
/// `InvalidParams`, `NotFound`, or the API failure as a JSON-RPC error.
async fn poll(
    shared: &Shared,
    params: &Map<String, Value>,
    authority: &Authority,
) -> Result<Value, ErrorData> {
    let target = Target::parse(params)?;
    let cursor = cursor(params)?;
    let since = since(params, cursor.as_ref())?;
    let limit = integer(params, "maxEvents", "maxEvents must be an integer")?
        .map_or(POLL_BATCH, |count| count.clamp(1, 100));
    let page = read(
        shared,
        &authority.principal,
        &authority.token,
        &target,
        (cursor.as_ref(), since),
        if cursor.is_some() { limit } else { 0 },
    )
    .await
    .map_err(api_error)?;
    let events: Vec<_> = page
        .activity
        .iter()
        .filter_map(|item| item.occurrence(&target))
        .collect();
    let next = u64::try_from(shared.webhooks.pace().poll.as_millis()).unwrap_or(u64::MAX);
    Ok(
        json!({"resultType":"complete","events":events,"cursor":page.cursor,
        "truncated":page.truncated,"hasMore":page.has_more,"nextPollMs":next}),
    )
}

/// Rolling per-subscription delivery health for circuit-breaker suspension.
#[derive(Default)]
struct DeliveryHealth {
    suspended: bool,
    recent_failures: u128,
    attempts: u8,
    last_delivery_at: Option<SystemTime>,
    last_error: Option<Refusal>,
    failed_since: Option<SystemTime>,
}

impl DeliveryHealth {
    fn record_success(&mut self, at: SystemTime) {
        self.recent_failures = self.recent_failures.wrapping_shl(1) & HEALTH_WINDOW_MASK;
        self.attempts = self.attempts.saturating_add(1).min(HEALTH_WINDOW);
        self.last_delivery_at = Some(at);
        self.last_error = None;
        self.failed_since = None;
    }

    fn record_failure(&mut self, error: Refusal, at: SystemTime) -> bool {
        self.recent_failures = (self.recent_failures.wrapping_shl(1) | 1_u128) & HEALTH_WINDOW_MASK;
        self.attempts = self.attempts.saturating_add(1).min(HEALTH_WINDOW);
        self.last_error = Some(error);
        if self.failed_since.is_none() {
            self.failed_since = Some(at);
        }
        if self.attempts >= HEALTH_WINDOW && self.recent_failures.count_ones() > SUSPEND_FAILURES {
            self.suspended = true;
        }
        self.suspended
    }

    fn status(&self) -> Value {
        let mut status = Map::new();
        drop(status.insert("active".to_owned(), json!(!self.suspended)));
        drop(
            status.insert(
                "lastDeliveryAt".to_owned(),
                self.last_delivery_at
                    .map_or(Value::Null, |at| json!(rfc3339(at))),
            ),
        );
        drop(
            status.insert(
                "lastError".to_owned(),
                self.last_error
                    .map_or(Value::Null, |error| json!(error.reason())),
            ),
        );
        if let Some(since) = self.failed_since {
            drop(status.insert("failedSince".to_owned(), json!(rfc3339(since))));
        }
        Value::Object(status)
    }

    const fn reactivate(&mut self) {
        if self.suspended {
            self.suspended = false;
            self.recent_failures = 0;
            self.attempts = 0;
            self.failed_since = None;
        }
    }
}

/// A webhook subscription's mutable part.
struct Grant {
    principal: Principal,
    token: Arc<Zeroizing<String>>,
    /// The current secret first; a replaced one stays until `rotated_until`.
    secrets: Vec<Secret>,
    rotated_until: Instant,
    expires: Instant,
    /// Safe to persist: every event before it was accepted or abandoned.
    cursor: String,
    health: DeliveryHealth,
}

/// What a delivery round needs from the grant, read under its lock.
struct Current {
    principal: Principal,
    token: Arc<Zeroizing<String>>,
    secrets: Vec<Secret>,
    cursor: String,
    suspended: bool,
}

struct Subscription {
    key: [u8; 32],
    id: String,
    target: Target,
    url: Url,
    credential_id: String,
    grant: Mutex<Grant>,
    stop: CancellationToken,
}

impl Subscription {
    fn grant(&self) -> std::sync::MutexGuard<'_, Grant> {
        self.grant.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The authority, secrets, and cursor to use now, or `None` once expired.
    fn current(&self) -> Option<Current> {
        let grant = self.grant();
        let now = Instant::now();
        let signing = if now < grant.rotated_until { 2 } else { 1 };
        (now < grant.expires).then(|| Current {
            principal: grant.principal.clone(),
            token: Arc::clone(&grant.token),
            secrets: grant.secrets.iter().take(signing).cloned().collect(),
            cursor: grant.cursor.clone(),
            suspended: grant.health.suspended,
        })
    }

    /// Renew the grant with the caller's authority, keep a replaced secret
    /// for `ROTATION`, reactivate if suspended, and return the watermark and
    /// observed delivery status.
    fn refresh(&self, secret: Secret, authority: Authority, expires: Instant) -> (String, Value) {
        let now = Instant::now();
        let mut grant = self.grant();
        let status = grant.health.status();
        grant.health.reactivate();
        if grant
            .secrets
            .first()
            .is_none_or(|current| !current.matches(&secret))
        {
            grant.secrets.insert(0, secret);
            grant.secrets.truncate(2);
            grant.rotated_until = now.checked_add(ROTATION).unwrap_or(now);
        }
        grant.principal = authority.principal;
        grant.token = authority.token;
        grant.expires = expires;
        let cursor = grant.cursor.clone();
        drop(grant);
        (cursor, status)
    }
}

/// Live webhook subscriptions and the bounded records that guard endpoints.
#[derive(Default)]
pub(super) struct Subscriptions {
    live: Mutex<BTreeMap<[u8; 32], Arc<Subscription>>>,
    /// Digests of (credential, URL) pairs whose endpoint answered a challenge.
    verified: Mutex<BTreeMap<[u8; 32], Instant>>,
    /// Challenge POSTs per callback host: window start and count.
    challenges: Mutex<BTreeMap<String, (Instant, u32)>>,
}

impl Subscriptions {
    fn live(&self) -> std::sync::MutexGuard<'_, BTreeMap<[u8; 32], Arc<Subscription>>> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Remove `subscription` if it is still the one under its key.
    fn retire(&self, subscription: &Arc<Subscription>) {
        let mut live = self.live();
        if live
            .get(&subscription.key)
            .is_some_and(|current| Arc::ptr_eq(current, subscription))
        {
            drop(live.remove(&subscription.key));
        }
        drop(live);
        subscription.stop.cancel();
    }

    fn verified(&self, pair: &[u8; 32]) -> bool {
        self.verified
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(pair)
            .is_some_and(|until| Instant::now() < *until)
    }

    fn remember_verified(&self, pair: [u8; 32]) {
        let now = Instant::now();
        let Some(until) = now.checked_add(VERIFIED_FOR) else {
            return;
        };
        let mut verified = self.verified.lock().unwrap_or_else(PoisonError::into_inner);
        if verified.len() >= REMEMBERED {
            verified.retain(|_, expiry| *expiry > now);
        }
        if verified.len() < REMEMBERED {
            let _previous: Option<Instant> = verified.insert(pair, until);
        }
    }

    /// Whether `credential` may not add a subscription: the process or the
    /// credential holds its most.
    fn full(&self, credential: &str) -> bool {
        is_full(&self.live(), credential)
    }

    /// Count one challenge to `host`; refuse past the per-minute limit.
    fn allow_challenge(&self, host: &str) -> bool {
        let now = Instant::now();
        let mut challenges = self
            .challenges
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let fresh = |start: &Instant| now.duration_since(*start) < Duration::from_secs(60);
        if challenges.len() >= REMEMBERED {
            challenges.retain(|_, entry| fresh(&entry.0));
        }
        let room = challenges.len() < REMEMBERED;
        match challenges.get_mut(host) {
            Some(entry) if fresh(&entry.0) => {
                entry.1 = entry.1.saturating_add(1);
                entry.1 <= CHALLENGES_PER_HOST
            }
            Some(entry) => {
                *entry = (now, 1);
                true
            }
            None if room => {
                let _previous: Option<(Instant, u32)> =
                    challenges.insert(host.to_owned(), (now, 1));
                true
            }
            None => false,
        }
    }
}

fn digest(parts: &[&str]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part.as_bytes());
        hasher.update([0]);
    }
    hasher.finalize().into()
}

/// The grant for a suggested `ttlMs`: at most 1 hour and never past the
/// token's expiry. A `null` suggestion (no expiry) also gets 1 hour.
///
/// # Errors
/// `InvalidParams` for a suggestion that is not a non-negative integer.
fn granted(params: &Map<String, Value>, principal: &Principal) -> Result<Duration, ErrorData> {
    let suggested = integer(params, "ttlMs", "ttlMs must be an integer")?
        .map_or(LONGEST_GRANT, |ttl| {
            Duration::from_millis(ttl).clamp(SHORTEST_GRANT, LONGEST_GRANT)
        });
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_unavailable| forbidden())?
        .as_secs();
    let token_left = Duration::from_secs(principal.expires_at.saturating_sub(now));
    Ok(suggested.min(token_left))
}

/// The webhook callback URL and secret from `delivery`.
///
/// # Errors
/// `Unsupported` for another delivery mode, `InvalidParams` for an unsafe
/// URL or a malformed secret.
fn delivery(shared: &Shared, params: &Map<String, Value>) -> Result<(Url, Secret), ErrorData> {
    let delivery = params
        .get("delivery")
        .and_then(Value::as_object)
        .ok_or_else(|| error(INVALID_PARAMS, "delivery must be an object", None))?;
    if let Some(mode) = delivery.get("mode").filter(|mode| *mode != "webhook") {
        return Err(error(
            UNSUPPORTED,
            "events/subscribe takes webhook delivery only",
            Some(json!({"feature":"deliveryMode","value":mode})),
        ));
    }
    let url = delivery
        .get("url")
        .and_then(Value::as_str)
        .and_then(|url| shared.webhooks.callback(url))
        .ok_or_else(|| {
            error(
                INVALID_PARAMS,
                "delivery.url must be a public https URL on port 443 without user info",
                None,
            )
        })?;
    let secret = delivery
        .get("secret")
        .and_then(Value::as_str)
        .and_then(Secret::parse)
        .ok_or_else(|| {
            error(
                INVALID_PARAMS,
                "delivery.secret must be whsec_ and base64 of 24 to 64 bytes",
                None,
            )
        })?;
    Ok((url, secret))
}

/// Start or refresh a webhook subscription after an access check, and
/// challenge an endpoint that has not confirmed this credential.
///
/// # Errors
/// The parameter errors, the API failure, `ResourceExhausted` past the
/// limits, or `CallbackEndpointError` when the endpoint does not confirm.
async fn subscribe(
    shared: Arc<Shared>,
    params: &Map<String, Value>,
    authority: Authority,
) -> Result<Value, ErrorData> {
    let target = Target::parse(params)?;
    let (url, secret) = delivery(&shared, params)?;
    let cursor = cursor(params)?;
    let since = since(params, cursor.as_ref())?;
    let granted = granted(params, &authority.principal)?;
    let credential = authority.principal.credential_id.as_str();
    let key = digest(&[credential, url.as_str(), target.name, &target.project_id]);
    let mut id = "sub_".to_owned();
    for byte in key.iter().take(16) {
        write!(id, "{byte:02x}").map_err(|_full| forbidden())?;
    }
    // Check access on every subscribe and refresh, and find where to start.
    let start = read(
        &shared,
        &authority.principal,
        &authority.token,
        &target,
        (cursor.as_ref(), since),
        0,
    )
    .await
    .map_err(api_error)?;
    let now = Instant::now();
    let expires = now.checked_add(granted).unwrap_or(now);
    let refresh_before = rfc3339(
        SystemTime::now()
            .checked_add(granted)
            .unwrap_or_else(SystemTime::now),
    );
    let existing = shared.subscriptions.live().get(&key).cloned();
    if let Some(existing) = existing.filter(|existing| existing.current().is_some()) {
        let (watermark, delivery_status) = existing.refresh(secret, authority, expires);
        return Ok(
            json!({"resultType":"complete","id":id,"refreshBefore":refresh_before,
            "cursor":watermark,"truncated":false,"deliveryStatus":delivery_status}),
        );
    }
    if shared.subscriptions.full(credential) {
        return Err(quota_exceeded());
    }
    verify(&shared, credential, &url, &id, &secret).await?;
    let subscription = Arc::new(Subscription {
        key,
        id: id.clone(),
        target,
        url,
        credential_id: credential.to_owned(),
        grant: Mutex::new(Grant {
            principal: authority.principal.clone(),
            token: Arc::clone(&authority.token),
            secrets: vec![secret.clone()],
            rotated_until: now,
            expires,
            cursor: start.cursor.clone(),
            health: DeliveryHealth::default(),
        }),
        stop: CancellationToken::new(),
    });
    let (existing_live, replaced) = {
        let mut live = shared.subscriptions.live();
        if let Some(existing) = live
            .get(&key)
            .filter(|existing| existing.current().is_some())
            .cloned()
        {
            drop(live);
            (Some(existing), None)
        } else if !live.contains_key(&key) && is_full(&live, credential) {
            drop(live);
            return Err(quota_exceeded());
        } else {
            let replaced = live.insert(key, Arc::clone(&subscription));
            drop(live);
            (None, replaced)
        }
    };
    if let Some(existing) = existing_live {
        let (watermark, delivery_status) = existing.refresh(secret, authority, expires);
        return Ok(
            json!({"resultType":"complete","id":id,"refreshBefore":refresh_before,
            "cursor":watermark,"truncated":false,"deliveryStatus":delivery_status}),
        );
    }
    if let Some(replaced) = replaced {
        replaced.stop.cancel();
    }
    drop(tokio::spawn(run(shared, subscription)));
    Ok(
        json!({"resultType":"complete","id":id,"refreshBefore":refresh_before,
        "cursor":start.cursor,"truncated":start.truncated}),
    )
}

/// Confirm that the endpoint wants deliveries for this principal, unless it
/// already answered a challenge within the last hour.
///
/// # Errors
/// `CallbackEndpointError` with the refusal category, or `ResourceExhausted`
/// past the per-host challenge limit.
async fn verify(
    shared: &Shared,
    credential: &str,
    url: &Url,
    id: &str,
    secret: &Secret,
) -> Result<(), ErrorData> {
    let pair = digest(&[credential, url.as_str()]);
    if shared.subscriptions.verified(&pair) {
        return Ok(());
    }
    if !shared
        .subscriptions
        .allow_challenge(url.host_str().unwrap_or_default())
    {
        return Err(error(
            RESOURCE_EXHAUSTED,
            "too many challenges to this host; try again in 1 minute",
            Some(json!({"limit":"challenges","max":CHALLENGES_PER_HOST})),
        ));
    }
    let webhooks = &shared.webhooks;
    let (Some(nonce), Some(message)) = (webhooks.nonce(), webhooks.message_id("verification"))
    else {
        return Err(callback_error(Refusal::ChallengeFailed));
    };
    let body = json!({"type":"verification","challenge":nonce}).to_string();
    let (status, answer) = webhooks
        .post(
            url,
            id,
            &message,
            core::slice::from_ref(secret),
            body.as_bytes(),
        )
        .await
        .map_err(callback_error)?;
    if status.is_client_error() {
        return Err(callback_error(Refusal::Http4xx));
    }
    if status.is_server_error() {
        return Err(callback_error(Refusal::Http5xx));
    }
    let echoed = serde_json::from_slice::<Value>(&answer)
        .ok()
        .and_then(|answer| answer.get("challenge")?.as_str().map(str::to_owned));
    if !status.is_success()
        || !echoed.is_some_and(|echoed| same(echoed.as_bytes(), nonce.as_bytes()))
    {
        return Err(callback_error(Refusal::ChallengeFailed));
    }
    shared.subscriptions.remember_verified(pair);
    Ok(())
}

/// Compare in constant time for equal lengths.
fn same(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0_u8, |difference, (left, right)| {
                difference | (left ^ right)
            })
            == 0
}

/// End the caller's subscription to the target at the callback URL.
///
/// # Errors
/// `InvalidParams` for bad arguments, `NotFound` when no such subscription
/// exists.
fn unsubscribe(
    shared: &Shared,
    params: &Map<String, Value>,
    authority: &Authority,
) -> Result<Value, ErrorData> {
    let target = Target::parse(params)?;
    let url = params
        .get("delivery")
        .and_then(|delivery| delivery.get("url"))
        .and_then(Value::as_str)
        .and_then(|url| shared.webhooks.callback(url))
        .ok_or_else(|| {
            error(
                INVALID_PARAMS,
                "delivery.url must be the subscribed URL",
                None,
            )
        })?;
    let key = digest(&[
        &authority.principal.credential_id,
        url.as_str(),
        target.name,
        &target.project_id,
    ]);
    let removed = shared.subscriptions.live().remove(&key);
    let subscription = removed.ok_or_else(|| {
        error(
            NOT_FOUND,
            "no such subscription",
            Some(json!({"kind":"subscription"})),
        )
    })?;
    subscription.stop.cancel();
    Ok(json!({"resultType":"complete"}))
}

/// Wait `delay`; `false` once the subscription stopped.
async fn wait(subscription: &Subscription, delay: Duration) -> bool {
    tokio::select! {
        () = subscription.stop.cancelled() => false,
        () = tokio::time::sleep(delay) => true,
    }
}

/// Read new activity and deliver it until the subscription stops, expires,
/// or loses access.
async fn run(shared: Arc<Shared>, subscription: Arc<Subscription>) {
    let interval = shared.webhooks.pace().poll;
    let mut delay = interval;
    while wait(&subscription, delay).await {
        let Some(current) = subscription.current() else {
            break;
        };
        let next = if current.suspended {
            match read(
                &shared,
                &current.principal,
                &current.token,
                &subscription.target,
                (Some(&current.cursor), None),
                0,
            )
            .await
            {
                Err(failure) if lost(&failure) => {
                    shared.subscriptions.retire(&subscription);
                    terminate(&shared, &subscription).await;
                    return;
                }
                Ok(_) | Err(_) => Some(interval),
            }
        } else {
            match read(
                &shared,
                &current.principal,
                &current.token,
                &subscription.target,
                (Some(&current.cursor), None),
                POLL_BATCH,
            )
            .await
            {
                Ok(page) => forward(&shared, &subscription, &page, interval).await,
                Err(failure) if lost(&failure) => {
                    shared.subscriptions.retire(&subscription);
                    terminate(&shared, &subscription).await;
                    return;
                }
                Err(_) => Some(interval),
            }
        };
        let Some(next) = next else {
            return;
        };
        delay = next;
    }
    shared.subscriptions.retire(&subscription);
}

enum DeliveryStep {
    Continue,
    Suspended,
    Stopped,
}

/// Whether the token can no longer read the project.
const fn lost(failure: &Failure) -> bool {
    matches!(
        failure.kind,
        Kind::Unauthorized | Kind::PermissionDenied | Kind::NotFound
    )
}

/// Deliver one page's events and then a `gap` notice if the API dropped
/// some. Returns the delay before the next read, or `None` once the
/// subscription stopped.
async fn forward(
    shared: &Shared,
    subscription: &Subscription,
    page: &Page,
    interval: Duration,
) -> Option<Duration> {
    for item in &page.activity {
        if let Some(occurrence) = item.occurrence(&subscription.target) {
            match announce(shared, subscription, occurrence).await {
                DeliveryStep::Continue => {}
                DeliveryStep::Suspended => return Some(interval),
                DeliveryStep::Stopped => return None,
            }
        }
        subscription.grant().cursor.clone_from(&item.cursor);
    }
    subscription.grant().cursor.clone_from(&page.cursor);
    let gap = json!({"type":"gap","cursor":page.cursor}).to_string();
    if page.truncated {
        match deliver(shared, subscription, "gap", gap.as_bytes()).await {
            DeliveryStep::Continue => {}
            DeliveryStep::Suspended => return Some(interval),
            DeliveryStep::Stopped => return None,
        }
    }
    Some(if page.has_more {
        Duration::ZERO
    } else {
        interval
    })
}

/// Deliver one occurrence with the watermark before it as its cursor.
async fn announce(
    shared: &Shared,
    subscription: &Subscription,
    mut occurrence: Map<String, Value>,
) -> DeliveryStep {
    let watermark = subscription.grant().cursor.clone();
    drop(occurrence.insert("cursor".to_owned(), json!(watermark)));
    let body = Value::Object(occurrence).to_string();
    deliver(shared, subscription, "", body.as_bytes()).await
}

/// Deliver one body with bounded jittered retries and rolling health tracking.
async fn deliver(
    shared: &Shared,
    subscription: &Subscription,
    kind: &str,
    body: &[u8],
) -> DeliveryStep {
    let Some(message) = shared.webhooks.message_id(kind) else {
        return DeliveryStep::Continue;
    };
    let mut delay = shared.webhooks.pace().retry;
    for attempt in 1..=ATTEMPTS {
        let Some(current) = subscription.current() else {
            return DeliveryStep::Stopped;
        };
        if current.suspended {
            return DeliveryStep::Suspended;
        }
        let (outcome, refusal) = shared
            .webhooks
            .deliver_outcome(
                &subscription.url,
                &subscription.id,
                &message,
                &current.secrets,
                body,
            )
            .await;
        let suspended = {
            let mut grant = subscription.grant();
            let now = SystemTime::now();
            match (outcome, refusal) {
                (Outcome::Accepted, _) => {
                    grant.health.record_success(now);
                    false
                }
                (_, Some(error)) => grant.health.record_failure(error, now),
                (_, None) => false,
            }
        };
        if suspended {
            return DeliveryStep::Suspended;
        }
        if outcome != Outcome::Retry || attempt == ATTEMPTS {
            break;
        }
        let wait_for = shared.webhooks.jitter(delay);
        if !wait(subscription, wait_for).await {
            return DeliveryStep::Stopped;
        }
        delay = delay.saturating_mul(4);
    }
    DeliveryStep::Continue
}

/// Tell the endpoint once that access ended, then forget the subscription.
async fn terminate(shared: &Shared, subscription: &Subscription) {
    let secrets = subscription.grant().secrets.clone();
    let Some(message) = shared.webhooks.message_id("terminated") else {
        return;
    };
    let body = json!({"type":"terminated","error":{"code":FORBIDDEN,"message":"Forbidden",
        "data":{"reason":"access revoked"}}})
    .to_string();
    let _outcome: Outcome = shared
        .webhooks
        .deliver(
            &subscription.url,
            &subscription.id,
            &message,
            &secrets,
            body.as_bytes(),
        )
        .await;
}

fn is_full(live: &BTreeMap<[u8; 32], Arc<Subscription>>, credential: &str) -> bool {
    live.len() >= SUBSCRIPTIONS
        || live
            .values()
            .filter(|other| other.credential_id == credential)
            .count()
            >= PER_CREDENTIAL
}

fn quota_exceeded() -> ErrorData {
    error(
        RESOURCE_EXHAUSTED,
        "too many subscriptions; unsubscribe one first",
        Some(json!({"limit":"subscriptions","max":PER_CREDENTIAL})),
    )
}

fn error(code: i32, message: &'static str, data: Option<Value>) -> ErrorData {
    ErrorData::new(ErrorCode(code), message, data)
}

fn forbidden() -> ErrorData {
    error(
        FORBIDDEN,
        "this connection cannot read the project; reconnect or pick another project",
        None,
    )
}

fn callback_error(refusal: Refusal) -> ErrorData {
    error(
        CALLBACK_ENDPOINT,
        "the callback endpoint did not confirm the subscription",
        Some(json!({"reason":refusal.reason()})),
    )
}
