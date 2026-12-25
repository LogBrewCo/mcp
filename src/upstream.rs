//! Fixed HTTPS upstreams with fresh introspection and no automatic retries.

use alloc::collections::BTreeMap;
use core::{fmt, time::Duration};
use std::sync::{Mutex, PoisonError};

use axum::http::HeaderValue;
use rustls::pki_types::CertificateDer;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::time::Instant;
use url::Url;
use zeroize::Zeroizing;

use crate::{
    Failure, INPUT_BYTES, OUTPUT_BYTES, bearer, deadline,
    error::Kind,
    json as strict_json,
    outbound::Outbound,
    telemetry::{Outcome, Stage, Telemetry, TraceHeaders},
};

/// Required on every request. It grants reads of every `read` catalog operation.
pub const READ_SCOPE: &str = "read";
/// Separately granted; an operation whose permission is `write` also needs it.
pub const WRITE_SCOPE: &str = "write";

const TOKEN_BYTES: usize = 8 << 10;
/// Accepted issuer clock lead for `iat` and `nbf`, in seconds.
const CLOCK_SKEW_SECONDS: u64 = 60;
const CLAIM_BYTES: usize = 64 << 10;
const HEADER_BYTES: usize = 16 << 10;
/// Most rejected tokens remembered at once.
const REJECTED_TOKENS: usize = 4096;

mod claims;
mod exchange;
#[cfg(test)]
mod tests;

use claims::{claims, valid_client_id, valid_token};
use exchange::{
    authorization, bounded_headers, bounded_response, form_component, response_failure,
};

#[derive(Clone, Copy)]
pub(crate) enum AuthorizationFailure {
    Rejected(Failure),
    InsufficientScope,
}

impl AuthorizationFailure {
    const fn failure(self) -> Failure {
        match self {
            Self::Rejected(failure) => failure,
            Self::InsufficientScope => Failure {
                kind: Kind::PermissionDenied,
                retry_after_ms: None,
            },
        }
    }
}

impl From<Failure> for AuthorizationFailure {
    fn from(failure: Failure) -> Self {
        Self::Rejected(failure)
    }
}

impl From<Kind> for AuthorizationFailure {
    fn from(kind: Kind) -> Self {
        Self::Rejected(kind.into())
    }
}

struct Verified {
    principal: Principal,
    scope_allowed: bool,
}

/// Verified identity references and write grant. These are not bearer credentials.
#[derive(Clone)]
pub struct Principal {
    /// Issuer credential reference.
    pub credential_id: String,
    /// Delegated client identifier.
    pub client_id: String,
    /// Whether the token also carries the `write` scope.
    pub write: bool,
    /// When the token expires, in Unix seconds.
    pub expires_at: u64,
}

impl Principal {
    /// Identity limits are enforced again before execution.
    #[must_use]
    pub fn valid(&self) -> bool {
        valid_token(&self.credential_id)
            && self.credential_id.len() <= 256
            && valid_client_id(&self.client_id, 2048)
    }
}

impl fmt::Debug for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("verified principal [redacted]")
    }
}

/// The service login for the fixed introspection and execution endpoints.
#[derive(Clone)]
pub struct MachineCredential {
    id: String,
    secret: Zeroizing<String>,
}

impl MachineCredential {
    /// Construct a bounded machine credential without diagnostic disclosure.
    ///
    /// # Errors
    /// Rejects empty or oversized secrets and credentials outside printable ASCII.
    pub fn new(id: String, secret: Zeroizing<String>) -> Result<Self, Failure> {
        // RFC 6749 Appendix A.2 defines client-secret using VSCHAR (%x20-7E).
        if !valid_client_id(&id, TOKEN_BYTES)
            || secret.is_empty()
            || secret.len() > TOKEN_BYTES
            || !secret.bytes().all(|byte| (b' '..=b'~').contains(&byte))
        {
            return Err(Kind::Configuration.into());
        }
        Ok(Self { id, secret })
    }
}

impl fmt::Debug for MachineCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("machine credential [redacted]")
    }
}

/// Trusted authority locations and the service login used at both.
pub struct UpstreamOptions {
    /// Fixed RFC 7662 endpoint.
    pub introspection_endpoint: String,
    /// Fixed operation execution endpoint.
    pub execution_endpoint: String,
    /// Expected issuer identifier.
    pub issuer: String,
    /// Service login shared by introspection and execution.
    pub service_credential: MachineCredential,
}

/// Outbound clients do not inherit proxy, cookies, or caller-selected destinations.
pub struct Upstream {
    client: Outbound,
    options: UpstreamOptions,
    telemetry: Telemetry,
    rejected_ttl: Duration,
    /// SHA-256 of each recently rejected resource and token pair, never the token itself.
    rejected: Mutex<BTreeMap<[u8; 32], (Instant, AuthorizationFailure)>>,
}

impl Upstream {
    /// Construct TLS-verified clients without opening a connection.
    ///
    /// # Errors
    /// Rejects invalid authority URLs or TLS client configuration.
    pub fn new(options: UpstreamOptions) -> Result<Self, Failure> {
        Self::with_certificate(options, None)
    }

    /// Add one explicitly trusted certificate, for isolated local HTTPS tests.
    /// The certificate must use DER encoding and contain at most 256 KiB.
    ///
    /// # Errors
    /// Rejects invalid configuration. This does not disable certificate validation.
    pub fn with_certificate(
        options: UpstreamOptions,
        certificate: Option<CertificateDer<'static>>,
    ) -> Result<Self, Failure> {
        for value in [
            &options.introspection_endpoint,
            &options.execution_endpoint,
            &options.issuer,
        ] {
            drop(canonical_https(value)?);
        }
        let client = Outbound::new(certificate)?;
        Ok(Self {
            client,
            options,
            telemetry: Telemetry::default(),
            rejected_ttl: Duration::ZERO,
            rejected: Mutex::new(BTreeMap::new()),
        })
    }

    /// Refuse a token for `ttl` after introspection rejected it, without asking
    /// again. Only definite denials are kept; `Duration::ZERO` disables this.
    #[must_use]
    pub(crate) const fn with_rejected_token_ttl(mut self, ttl: Duration) -> Self {
        self.rejected_ttl = ttl;
        self
    }

    /// Retain an operator observer without exposing a protocol tool or endpoint.
    #[must_use]
    pub fn telemetry(&self) -> Telemetry {
        self.telemetry.clone()
    }

    /// Introspect each request for the resource it reached (RFC 8707 audience).
    /// No positive authorization cache exists; recent definite rejections may
    /// be answered without introspection.
    ///
    /// # Errors
    /// Distinguishes rejected credentials, insufficient scope, and unavailable authorization.
    pub async fn verify(&self, token: &str, resource: &str) -> Result<Principal, Failure> {
        self.verify_request(token, resource, None, TraceHeaders::default())
            .await
            .map_err(AuthorizationFailure::failure)
    }

    /// Measure bounded per-request introspection. A token rejected for this
    /// resource within the configured window is refused again without
    /// introspection; a rejection never carries over to another resource.
    ///
    /// # Errors
    /// Preserves credential and scope denials; returns Unavailable for
    /// authorization service failures or an exceeded introspection deadline.
    pub(crate) async fn verify_request(
        &self,
        token: &str,
        resource: &str,
        fallback_resource: Option<&str>,
        trace: TraceHeaders,
    ) -> Result<Principal, AuthorizationFailure> {
        // The resource is a canonical URL, so it holds no NUL byte to blur the boundary.
        let key: [u8; 32] = Sha256::new()
            .chain_update(resource)
            .chain_update([0])
            .chain_update(token)
            .finalize()
            .into();
        if let Some(failure) = self.recently_rejected(&key) {
            return Err(failure);
        }
        let result = self
            .introspect(token, resource, fallback_resource, trace)
            .await;
        if let Err(failure) = result {
            self.remember_rejection(key, failure);
        }
        result
    }

    /// Return a rejection remembered for this token digest and still current.
    fn recently_rejected(&self, key: &[u8; 32]) -> Option<AuthorizationFailure> {
        let (until, failure) = *self
            .rejected
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)?;
        (Instant::now() < until).then_some(failure)
    }

    /// Remember a definite denial; unavailable outcomes are always retried.
    /// When full, expired entries are dropped first, and a new rejection is
    /// not kept if none expired.
    fn remember_rejection(&self, key: [u8; 32], failure: AuthorizationFailure) {
        let now = Instant::now();
        let Some(until) = now.checked_add(self.rejected_ttl) else {
            return;
        };
        if until <= now
            || !matches!(
                failure.failure().kind,
                Kind::Unauthorized | Kind::PermissionDenied
            )
        {
            return;
        }
        let mut rejected = self.rejected.lock().unwrap_or_else(PoisonError::into_inner);
        if rejected.len() >= REJECTED_TOKENS {
            rejected.retain(|_, entry| entry.0 > now);
        }
        if rejected.len() < REJECTED_TOKENS || rejected.contains_key(&key) {
            let _previous: Option<(Instant, AuthorizationFailure)> =
                rejected.insert(key, (until, failure));
        }
    }

    /// Introspect once within the deadline and record the outcome.
    ///
    /// # Errors
    /// Same as [`Self::verify_request`].
    async fn introspect(
        &self,
        token: &str,
        resource: &str,
        fallback_resource: Option<&str>,
        trace: TraceHeaders,
    ) -> Result<Principal, AuthorizationFailure> {
        let measurement = self.telemetry.begin(Stage::Introspection);
        let result = deadline::within(
            Duration::from_secs(5),
            self.verify_inner(token, resource, fallback_resource, trace),
        )
        .await
        .unwrap_or_else(|| Err(Kind::Unavailable.into()));
        measurement.finish(result.as_ref().map_or_else(
            |failure| Outcome::failure(failure.failure().kind),
            |_| Outcome::Completed,
        ));
        result
    }

    /// Introspect an opaque token and validate its claims. Any client the
    /// authorization server confirms is accepted; no local client policy applies.
    ///
    /// # Errors
    /// Rejects invalid tokens, claims, client IDs and insufficient scopes; fails
    /// closed on transport, header, body or introspection response errors.
    async fn verify_inner(
        &self,
        token: &str,
        resource: &str,
        fallback_resource: Option<&str>,
        trace: TraceHeaders,
    ) -> Result<Principal, AuthorizationFailure> {
        if !bearer::valid(token) {
            return Err(Kind::Unauthorized.into());
        }
        let response = self
            .client
            .post(
                &self.options.introspection_endpoint,
                authorization(&self.options.service_credential)?,
                "application/x-www-form-urlencoded",
                trace,
                format!(
                    "token={}&token_type_hint=access_token",
                    form_component(token)
                )
                .into_bytes(),
            )
            .await
            .map_err(Failure::redact(Kind::Unavailable))?;
        if !bounded_headers(&response) || response.status() != 200 {
            return Err(Kind::Unavailable.into());
        }
        let bytes = bounded_response(response, CLAIM_BYTES).await?;
        let value =
            strict_json::object(&bytes, CLAIM_BYTES).map_err(Failure::redact(Kind::Unavailable))?;
        let verified = claims(&value, &self.options.issuer, resource, fallback_resource)?;
        if !verified.scope_allowed {
            return Err(AuthorizationFailure::InsufficientScope);
        }
        Ok(verified.principal)
    }

    /// Execute using only freshly bound delegated authority and a fixed endpoint.
    /// A `traceparent` makes the API request a child of the caller's span.
    ///
    /// # Errors
    /// Returns stable status categories, bounded retry advice, and no upstream body.
    pub async fn execute(
        &self,
        principal: &Principal,
        token: &str,
        operation: &str,
        input: &Value,
        traceparent: Option<HeaderValue>,
    ) -> Result<Value, Failure> {
        self.execute_traced(
            principal,
            token,
            operation,
            input,
            TraceHeaders::new(traceparent, None),
        )
        .await
    }

    /// Execute with validated outbound `traceparent` and `tracestate` headers.
    ///
    /// # Errors
    /// Same as [`Self::execute`].
    pub(crate) async fn execute_traced(
        &self,
        principal: &Principal,
        token: &str,
        operation: &str,
        input: &Value,
        trace: TraceHeaders,
    ) -> Result<Value, Failure> {
        let measurement = self.telemetry.begin(Stage::UpstreamExecute);
        let result = deadline::within(
            Duration::from_secs(10),
            self.execute_inner(principal, token, operation, input, trace),
        )
        .await
        .unwrap_or_else(|| Err(Kind::Unavailable.into()));
        measurement.finish(Outcome::result(&result));
        result
    }

    /// Send bounded operation input with validated delegated authority.
    ///
    /// # Errors
    /// Rejects invalid authority or input, transport failures,
    /// invalid response framing and output outside the exact JSON budget.
    async fn execute_inner(
        &self,
        principal: &Principal,
        token: &str,
        operation: &str,
        input: &Value,
        trace: TraceHeaders,
    ) -> Result<Value, Failure> {
        if !principal.valid()
            || !bearer::valid(token)
            || !valid_token(operation)
            || operation.len() > 128
        {
            return Err(Kind::Unavailable.into());
        }
        let input_bytes = serde_json::to_vec(input).map_err(Failure::redact(Kind::InvalidInput))?;
        drop(strict_json::object(&input_bytes, INPUT_BYTES)?);
        let response = self
            .client
            .post(
                &self.options.execution_endpoint,
                authorization(&self.options.service_credential)?,
                "application/json",
                trace,
                serde_json::to_vec(
                    &json!({"token":token,"credential_id":principal.credential_id,
                    "client_id":principal.client_id,"request":{"operation":operation,"input":input}}),
                )
                .map_err(Failure::redact(Kind::Unavailable))?,
            )
            .await
            .map_err(Failure::redact(Kind::Unavailable))?;
        if !bounded_headers(&response) {
            return Err(Kind::Unavailable.into());
        }
        if response.status() != 200 {
            return Err(response_failure(&response));
        }
        let bytes = bounded_response(response, OUTPUT_BYTES).await?;
        strict_json::object(&bytes, OUTPUT_BYTES).map_err(Failure::redact(Kind::InvalidOutput))
    }
}

/// Validate a canonical HTTPS authority without credentials, queries, or fragments.
///
/// # Errors
/// Rejects unsupported, ambiguous, or oversized service locations.
pub fn canonical_https(value: &str) -> Result<Url, Failure> {
    let url = Url::parse(value).map_err(Failure::redact(Kind::Configuration))?;
    let root_identifier = url.path() == "/" && url.as_str().strip_suffix('/') == Some(value);
    if value.len() > 2048
        || url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || (url.as_str() != value && !root_identifier)
        || url.path().contains('%')
    {
        return Err(Kind::Configuration.into());
    }
    Ok(url)
}
