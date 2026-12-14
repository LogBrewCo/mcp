//! Signed webhook requests to public HTTPS endpoints (Standard Webhooks).
//!
//! Each request resolves the host name and refuses it when any address is not
//! globally routable (IANA special-purpose registries), then connects only to
//! the addresses it checked, with the original name in `Host` and TLS SNI. A
//! name that later resolves to an internal address therefore cannot reach it.
//! A URL must use `https` on port 443 without user info. Requests never use a
//! proxy, never follow a redirect, read at most 4 KiB of the response, and
//! stop after 5 seconds.

use alloc::sync::Arc;
use core::{
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use std::{
    io,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    body::Bytes,
    http::{Request, StatusCode, header},
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use hmac::{Hmac, KeyInit as _, Mac as _};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{
        Client,
        connect::{HttpConnector, dns::Name},
    },
    rt::{TokioExecutor, TokioTimer},
};
use rustls::{crypto::SecureRandom, pki_types::CertificateDer};
use sha2::Sha256;
use tower_service::Service;
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::{Failure, deadline, error::Kind};

/// Largest request body (SEP-3415 delivery profile).
pub const BODY_BYTES: usize = 256 << 10;
/// Largest response body read, for a verification answer.
const RESPONSE_BYTES: usize = 4 << 10;
/// Longest callback URL, in bytes.
const URL_BYTES: usize = 2048;

/// A Standard Webhooks signing secret: `whsec_` and base64 of 24 to 64 bytes.
#[derive(Clone)]
pub struct Secret(Arc<Zeroizing<Vec<u8>>>);

impl Secret {
    /// Parse a client-supplied secret; any other form is refused.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let bytes = Zeroizing::new(STANDARD.decode(value.strip_prefix("whsec_")?).ok()?);
        (24..=64)
            .contains(&bytes.len())
            .then(|| Self(Arc::new(bytes)))
    }

    /// Whether both hold the same key.
    #[must_use]
    pub fn matches(&self, other: &Self) -> bool {
        self.0.as_slice() == other.0.as_slice()
    }
}

/// Why an endpoint did not accept a request. The names are the SEP-3415
/// `lastError` categories, so no endpoint response text reaches a client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// No connection: refused, unresolved, or an address that is not public.
    ConnectionRefused,
    /// No answer within 5 seconds.
    Timeout,
    /// The TLS handshake failed.
    TlsError,
    /// A `4xx` answer.
    Http4xx,
    /// A `5xx` answer, or a broken exchange after the connection.
    Http5xx,
    /// An answer without the expected challenge, a redirect included.
    ChallengeFailed,
}

impl Refusal {
    /// The category name that a client sees.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::ConnectionRefused => "connection_refused",
            Self::Timeout => "timeout",
            Self::TlsError => "tls_error",
            Self::Http4xx => "http_4xx",
            Self::Http5xx => "http_5xx",
            Self::ChallengeFailed => "challenge_failed",
        }
    }
}

/// The outcome of one delivery attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// `2xx`: the endpoint accepted the event.
    Accepted,
    /// `410` or `413`, or a body over [`BODY_BYTES`]: never retried.
    Final,
    /// Any other answer, a redirect included, or no answer: retried later.
    Retry,
}

/// How often a subscription reads new events and how long a retry waits.
#[derive(Clone, Copy)]
pub struct Pace {
    /// The wait between 2 reads of new events.
    pub poll: Duration,
    /// The wait before the first retry; each later retry waits 4 times longer.
    pub retry: Duration,
}

type Connector = HttpsConnector<HttpConnector<PublicResolver>>;

/// The HTTPS client for callback URLs.
pub struct Webhooks {
    client: Client<Connector, Full<Bytes>>,
    random: &'static dyn SecureRandom,
    loopback: bool,
    pace: Pace,
}

impl Webhooks {
    /// The production client: system trust, public addresses on port 443 only.
    ///
    /// # Errors
    /// Rejects TLS verifier or protocol configuration failures.
    pub fn new() -> Result<Self, Failure> {
        Self::build(
            None,
            false,
            Pace {
                poll: Duration::from_secs(15),
                retry: Duration::from_secs(30),
            },
        )
    }

    /// A client for isolated local HTTPS tests: it also trusts `certificate`,
    /// reaches loopback addresses on any port, and polls and retries quickly.
    ///
    /// # Errors
    /// Rejects an empty certificate and TLS configuration failures.
    pub fn loopback(certificate: CertificateDer<'static>) -> Result<Self, Failure> {
        Self::build(
            Some(certificate),
            true,
            Pace {
                poll: Duration::from_millis(50),
                retry: Duration::from_millis(20),
            },
        )
    }

    /// A client that trusts `certificate` as well, if given.
    ///
    /// # Errors
    /// Rejects an empty certificate and TLS configuration failures.
    fn build(
        certificate: Option<CertificateDer<'static>>,
        loopback: bool,
        pace: Pace,
    ) -> Result<Self, Failure> {
        if certificate
            .as_ref()
            .is_some_and(|certificate| certificate.as_ref().is_empty())
        {
            return Err(Kind::Configuration.into());
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let random = provider.secure_random;
        let verifier = certificate
            .map_or_else(
                || rustls_platform_verifier::Verifier::new(Arc::clone(&provider)),
                |certificate| {
                    rustls_platform_verifier::Verifier::new_with_extra_roots(
                        vec![certificate],
                        Arc::clone(&provider),
                    )
                },
            )
            .map_err(Failure::redact(Kind::Configuration))?;
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(Failure::redact(Kind::Configuration))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        let mut http = HttpConnector::new_with_resolver(PublicResolver { loopback });
        http.enforce_http(false);
        http.set_connect_timeout(Some(Duration::from_secs(5)));
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_only()
            .enable_http1()
            .wrap_connector(http);
        let client = Client::builder(TokioExecutor::new())
            .timer(TokioTimer::new())
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(Duration::from_secs(10))
            .pool_max_idle_per_host(4)
            .http1_max_buf_size(16 << 10)
            .http1_max_headers(64)
            .retry_canceled_requests(false)
            .build(connector);
        Ok(Self {
            client,
            random,
            loopback,
            pace,
        })
    }

    /// How often subscriptions read and retry.
    #[must_use]
    pub const fn pace(&self) -> Pace {
        self.pace
    }

    /// A callback URL this client may reach: `https`, a host, port 443 (any
    /// port for loopback tests), no user info or fragment, and a public IP
    /// address when the host is one. Host names are checked on each request.
    #[must_use]
    pub fn callback(&self, value: &str) -> Option<Url> {
        let url = Url::parse(value).ok()?;
        let public_ip = match url.host()? {
            Host::Domain(_) => true,
            Host::Ipv4(address) => self.reachable(IpAddr::V4(address)),
            Host::Ipv6(address) => self.reachable(IpAddr::V6(address)),
        };
        (value.len() <= URL_BYTES
            && url.scheme() == "https"
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && (url.port().is_none() || self.loopback)
            && public_ip)
            .then_some(url)
    }

    fn reachable(&self, address: IpAddr) -> bool {
        public(address) || (self.loopback && address.is_loopback())
    }

    /// A new message ID: `msg_`, an optional kind, and 18 random bytes as
    /// base64url, so it holds only letters, digits, `_`, and `-`.
    #[must_use]
    pub fn message_id(&self, kind: &str) -> Option<String> {
        let mut bytes = [0_u8; 18];
        self.random.fill(&mut bytes).ok()?;
        let separator = if kind.is_empty() { "" } else { "_" };
        Some(format!(
            "msg_{kind}{separator}{}",
            URL_SAFE_NO_PAD.encode(bytes)
        ))
    }

    /// A single-use challenge nonce.
    #[must_use]
    pub fn nonce(&self) -> Option<String> {
        let mut bytes = [0_u8; 32];
        self.random.fill(&mut bytes).ok()?;
        Some(URL_SAFE_NO_PAD.encode(bytes))
    }

    /// Scale `base` by a uniform random factor in `[0.8, 1.2]`.
    #[must_use]
    pub fn jitter(&self, base: Duration) -> Duration {
        const MIN_SCALE: u128 = 262_140;
        const DENOM: u128 = 327_675;
        let mut bytes = [0_u8; 2];
        if self.random.fill(&mut bytes).is_err() {
            return base;
        }
        let scale =
            MIN_SCALE.saturating_add(u128::from(u16::from_be_bytes(bytes)).saturating_mul(2));
        let nanos = base
            .as_nanos()
            .saturating_mul(scale)
            .checked_div(DENOM)
            .unwrap_or_else(|| base.as_nanos());
        let secs =
            u64::try_from(nanos.checked_div(1_000_000_000).unwrap_or_default()).unwrap_or(u64::MAX);
        let subsec =
            u32::try_from(nanos.checked_rem(1_000_000_000).unwrap_or_default()).unwrap_or_default();
        Duration::new(secs, subsec)
    }

    /// POST one signed message. Each call signs with a fresh timestamp, with
    /// every secret in `secrets`.
    ///
    /// # Errors
    /// Returns the refusal category, never the endpoint's response.
    pub async fn post(
        &self,
        url: &Url,
        subscription: &str,
        message: &str,
        secrets: &[Secret],
        body: &[u8],
    ) -> Result<(StatusCode, Bytes), Refusal> {
        let address = match url.host() {
            Some(Host::Ipv4(address)) => Some(IpAddr::V4(address)),
            Some(Host::Ipv6(address)) => Some(IpAddr::V6(address)),
            Some(Host::Domain(_)) | None => None,
        };
        // A literal address never reaches the resolver, so check it here.
        if address.is_some_and(|address| !self.reachable(address)) {
            return Err(Refusal::ConnectionRefused);
        }
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_unavailable| Refusal::ConnectionRefused)?
            .as_secs()
            .to_string();
        let signature = secrets
            .iter()
            .filter_map(|secret| sign(secret, message, &timestamp, body))
            .collect::<Vec<_>>()
            .join(" ");
        let request = Request::builder()
            .method("POST")
            .uri(url.as_str())
            .header(header::CONTENT_TYPE, "application/json")
            .header("webhook-id", message)
            .header("webhook-timestamp", timestamp)
            .header("webhook-signature", signature)
            .header("X-MCP-Subscription-Id", subscription)
            .body(Full::new(Bytes::copy_from_slice(body)))
            .map_err(|_invalid| Refusal::ConnectionRefused)?;
        let exchange = async {
            let response = self
                .client
                .request(request)
                .await
                .map_err(|error| refusal(&error))?;
            let status = response.status();
            let bytes = Limited::new(response.into_body(), RESPONSE_BYTES)
                .collect()
                .await
                .map_or_default(http_body_util::Collected::to_bytes);
            Ok((status, bytes))
        };
        deadline::within(Duration::from_secs(5), exchange)
            .await
            .unwrap_or(Err(Refusal::Timeout))
    }

    /// Deliver one event body and classify the answer.
    pub async fn deliver(
        &self,
        url: &Url,
        subscription: &str,
        message: &str,
        secrets: &[Secret],
        body: &[u8],
    ) -> Outcome {
        self.deliver_outcome(url, subscription, message, secrets, body)
            .await
            .0
    }

    /// Deliver one event body and return both the retry decision and failure category.
    pub(crate) async fn deliver_outcome(
        &self,
        url: &Url,
        subscription: &str,
        message: &str,
        secrets: &[Secret],
        body: &[u8],
    ) -> (Outcome, Option<Refusal>) {
        if body.len() > BODY_BYTES {
            return (Outcome::Final, None);
        }
        match self.post(url, subscription, message, secrets, body).await {
            Ok((status, _)) if status.is_success() => (Outcome::Accepted, None),
            Ok((StatusCode::GONE | StatusCode::PAYLOAD_TOO_LARGE, _)) => {
                (Outcome::Final, Some(Refusal::Http4xx))
            }
            Ok((status, _)) if status.is_client_error() => (Outcome::Retry, Some(Refusal::Http4xx)),
            Ok(_) => (Outcome::Retry, Some(Refusal::Http5xx)),
            Err(refusal) => (Outcome::Retry, Some(refusal)),
        }
    }
}

/// `v1,` and the base64 HMAC-SHA256 of `id.timestamp.body` under the secret.
fn sign(secret: &Secret, message: &str, timestamp: &str, body: &[u8]) -> Option<String> {
    let mut mac = Hmac::<Sha256>::new_from_slice(&secret.0).ok()?;
    mac.update(message.as_bytes());
    mac.update(b".");
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(body);
    Some(format!(
        "v1,{}",
        STANDARD.encode(mac.finalize().into_bytes())
    ))
}

/// The category of a failed exchange, from its cause chain.
fn refusal(error: &hyper_util::client::legacy::Error) -> Refusal {
    let mut cause: Option<&(dyn core::error::Error + 'static)> = Some(error);
    while let Some(current) = cause {
        if current.downcast_ref::<rustls::Error>().is_some() {
            return Refusal::TlsError;
        }
        if let Some(io) = current.downcast_ref::<io::Error>() {
            if io.kind() == io::ErrorKind::TimedOut {
                return Refusal::Timeout;
            }
            if let Some(inner) = io.get_ref() {
                cause = Some(inner);
                continue;
            }
        }
        cause = current.source();
    }
    if error.is_connect() {
        Refusal::ConnectionRefused
    } else {
        Refusal::Http5xx
    }
}

/// Answer only with addresses that are all reachable, so a name that mixes a
/// public and an internal address is refused as a whole.
#[derive(Clone, Copy)]
struct PublicResolver {
    loopback: bool,
}

impl Service<Name> for PublicResolver {
    type Response = alloc::vec::IntoIter<SocketAddr>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, io::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Name) -> Self::Future {
        let loopback = self.loopback;
        let allowed = move |address: &SocketAddr| {
            public(address.ip()) || (loopback && address.ip().is_loopback())
        };
        Box::pin(async move {
            let addresses: Vec<SocketAddr> =
                tokio::net::lookup_host((req.as_str(), 0)).await?.collect();
            let reachable = !addresses.is_empty() && addresses.iter().all(allowed);
            reachable
                .then(|| addresses.into_iter())
                .ok_or_else(|| io::Error::from(io::ErrorKind::PermissionDenied))
        })
    }
}

/// IPv4 blocks that are not globally reachable (IANA IPv4 Special-Purpose
/// Address Registry), as network and mask.
const BLOCKED_V4: [(u32, u32); 15] = [
    (0x0000_0000, 0xFF00_0000), // 0.0.0.0/8 this network
    (0x0A00_0000, 0xFF00_0000), // 10.0.0.0/8 private
    (0x6440_0000, 0xFFC0_0000), // RFC 6598 shared address space
    (0x7F00_0000, 0xFF00_0000), // 127.0.0.0/8 loopback
    (0xA9FE_0000, 0xFFFF_0000), // 169.254.0.0/16 link local
    (0xAC10_0000, 0xFFF0_0000), // 172.16.0.0/12 private
    (0xC000_0000, 0xFFFF_FF00), // 192.0.0.0/24 IETF protocol assignments
    (0xC000_0200, 0xFFFF_FF00), // 192.0.2.0/24 documentation
    (0xC058_6300, 0xFFFF_FF00), // 192.88.99.0/24 6to4 relay anycast
    (0xC0A8_0000, 0xFFFF_0000), // 192.168.0.0/16 private
    (0xC612_0000, 0xFFFE_0000), // 198.18.0.0/15 benchmarking
    (0xC633_6400, 0xFFFF_FF00), // 198.51.100.0/24 documentation
    (0xCB00_7100, 0xFFFF_FF00), // 203.0.113.0/24 documentation
    (0xE000_0000, 0xF000_0000), // 224.0.0.0/4 multicast
    (0xF000_0000, 0xF000_0000), // 240.0.0.0/4 reserved and broadcast
];

/// IPv6 blocks inside global unicast `2000::/3` that are not globally
/// reachable or that embed another address, as network and prefix mask.
const BLOCKED_V6: [(u128, u128); 4] = [
    // 2001::/23 IETF protocol assignments
    (
        0x2001_0000_0000_0000_0000_0000_0000_0000,
        0xFFFF_FE00_0000_0000_0000_0000_0000_0000,
    ),
    // 2001:db8::/32 documentation
    (
        0x2001_0DB8_0000_0000_0000_0000_0000_0000,
        0xFFFF_FFFF_0000_0000_0000_0000_0000_0000,
    ),
    // 2002::/16 6to4
    (
        0x2002_0000_0000_0000_0000_0000_0000_0000,
        0xFFFF_0000_0000_0000_0000_0000_0000_0000,
    ),
    // 3fff::/20 documentation
    (
        0x3FFF_0000_0000_0000_0000_0000_0000_0000,
        0xFFFF_F000_0000_0000_0000_0000_0000_0000,
    ),
];

/// Global unicast `2000::/3`, as network and mask.
const GLOBAL_V6: (u128, u128) = (
    0x2000_0000_0000_0000_0000_0000_0000_0000,
    0xE000_0000_0000_0000_0000_0000_0000_0000,
);

fn public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => public_v4(address),
        IpAddr::V6(address) => address
            .to_ipv4_mapped()
            .map_or_else(|| public_v6(address), public_v4),
    }
}

fn public_v4(address: Ipv4Addr) -> bool {
    let bits = address.to_bits();
    BLOCKED_V4
        .iter()
        .all(|&(network, mask)| bits & mask != network)
}

/// Only global unicast `2000::/3` is public; everything else (loopback,
/// unique local, link local, multicast, NAT64, discard) is not.
fn public_v6(address: Ipv6Addr) -> bool {
    let bits = address.to_bits();
    bits & GLOBAL_V6.1 == GLOBAL_V6.0
        && BLOCKED_V6
            .iter()
            .all(|&(network, mask)| bits & mask != network)
}

#[cfg(test)]
mod tests;
