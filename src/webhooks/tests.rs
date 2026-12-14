//! Callback URL and address checks, signatures, and answer classification.

use alloc::sync::Arc;
use core::{
    net::{IpAddr, Ipv4Addr},
    str::FromStr as _,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
use std::net::TcpListener;

use axum::{
    Router,
    http::{StatusCode, header},
    response::IntoResponse as _,
    routing::post,
};
use hyper_util::client::legacy::connect::dns::Name;
use rustls::pki_types::{CertificateDer, pem::PemObject as _};
use tower_service::Service as _;

use super::{BODY_BYTES, Outcome, Pace, PublicResolver, Refusal, Secret, Webhooks, public, sign};

/// # Panics
/// Panics if the signature differs from the Standard Webhooks reference vector.
#[test]
fn signatures_match_the_standard_webhooks_reference() {
    let secret = Secret::parse("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw").expect("secret");
    assert_eq!(
        sign(
            &secret,
            "msg_p5jXN8AQM9LWM0D4loKWxJek",
            "1614265330",
            br#"{"test": 2432232314}"#
        )
        .as_deref(),
        Some("v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=")
    );
}

/// # Panics
/// Panics if an address in an IANA special-purpose block, or one that embeds
/// such an address, counts as public, or a global unicast address does not.
#[test]
fn only_globally_routable_addresses_are_public() {
    for blocked in [
        "0.1.2.3",
        "10.1.2.3",
        "127.0.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "172.31.255.255",
        "192.0.0.9",
        "192.0.2.1",
        "192.88.99.1",
        "192.168.1.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "::ffff:10.0.0.1",
        "::ffff:127.0.0.1",
        "64:ff9b::a00:1",
        "100::1",
        "2001::1",
        "2001:db8::1",
        "2002:a00:1::1",
        "3fff::1",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "ff02::1",
    ] {
        assert!(
            !public(IpAddr::from_str(blocked).expect("address")),
            "{blocked}"
        );
    }
    // The first and last RFC 6598 shared addresses, in hex because the public
    // guard refuses that range in dotted form.
    for blocked in [0x6440_0001_u32, 0x647F_FFFE] {
        assert!(!public(IpAddr::V4(Ipv4Addr::from(blocked))), "{blocked:#x}");
    }
    for allowed in [
        "1.1.1.1",
        "8.8.8.8",
        "100.63.255.255",
        "100.128.0.1",
        "172.32.0.1",
        "::ffff:8.8.8.8",
        "2606:4700:4700::1111",
        "2a00:1450:4001::200e",
    ] {
        assert!(
            public(IpAddr::from_str(allowed).expect("address")),
            "{allowed}"
        );
    }
}

/// # Panics
/// Panics if the production client accepts a callback that is not `https` on
/// port 443 without user info, or whose literal address is not public.
#[test]
fn production_callbacks_need_public_https_on_port_443() {
    let webhooks = Webhooks::new().expect("client");
    for refused in [
        "http://hooks.example.com/mcp",
        "https://hooks.example.com:8443/mcp",
        "https://user:pass@hooks.example.com/mcp",
        "https://hooks.example.com/mcp#fragment",
        "https://127.0.0.1/mcp",
        "https://[::1]/mcp",
        "https://169.254.169.254/latest",
        "mailto:hooks@example.com",
    ] {
        assert!(webhooks.callback(refused).is_none(), "{refused}");
    }
    for accepted in [
        "https://hooks.example.com/mcp?route=1",
        "https://hooks.example.com:443/mcp",
        "https://8.8.8.8/mcp",
    ] {
        assert!(webhooks.callback(accepted).is_some(), "{accepted}");
    }
}

/// # Panics
/// Panics if the production resolver answers for a name that resolves to a
/// loopback address, which a request would then connect to.
#[tokio::test]
async fn names_that_resolve_to_internal_addresses_are_refused() {
    let mut resolver = PublicResolver { loopback: false };
    let refused = resolver
        .call(Name::from_str("localhost").expect("name"))
        .await
        .expect_err("loopback name");
    assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
    let mut loopback = PublicResolver { loopback: true };
    assert!(
        loopback
            .call(Name::from_str("localhost").expect("name"))
            .await
            .expect("loopback tests")
            .all(|address| address.ip().is_loopback())
    );
}

/// # Panics
/// Panics if a redirect is followed or counts as accepted, or an oversized
/// body is sent.
#[tokio::test]
async fn redirects_are_not_followed_and_oversized_bodies_are_not_sent() {
    let certificate =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("certificate");
    let pem = certificate.cert.pem();
    let tls = axum_server::tls_rustls::RustlsConfig::from_pem(
        pem.as_bytes().to_vec(),
        certificate.signing_key.serialize_pem().into_bytes(),
    )
    .await
    .expect("tls");
    let (moved, target) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (moved_hits, target_hits) = (Arc::clone(&moved), Arc::clone(&target));
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    listener.set_nonblocking(true).expect("nonblocking");
    let port = listener.local_addr().expect("address").port();
    let app = Router::new()
        .route(
            "/moved",
            post(async move || {
                let _previous = moved_hits.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::TEMPORARY_REDIRECT,
                    [(header::LOCATION, format!("https://localhost:{port}/target"))],
                )
                    .into_response()
            }),
        )
        .route(
            "/target",
            post(async move || {
                let _previous = target_hits.fetch_add(1, Ordering::SeqCst);
                StatusCode::OK
            }),
        );
    let handle = axum_server::Handle::new();
    drop(tokio::spawn(
        axum_server::from_tcp_rustls(listener, tls)
            .expect("server")
            .handle(handle.clone())
            .serve(app.into_make_service()),
    ));
    let _address: Option<core::net::SocketAddr> =
        tokio::time::timeout(Duration::from_secs(3), handle.listening())
            .await
            .expect("listening");
    let webhooks =
        Webhooks::loopback(CertificateDer::from_pem_slice(pem.as_bytes()).expect("certificate"))
            .expect("client");
    let secret = Secret::parse("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw").expect("secret");
    let url = webhooks
        .callback(&format!("https://localhost:{port}/moved"))
        .expect("callback");
    assert_eq!(
        webhooks
            .deliver(
                &url,
                "sub_1",
                "msg_1",
                core::slice::from_ref(&secret),
                b"{}"
            )
            .await,
        Outcome::Retry
    );
    assert_eq!(
        webhooks
            .deliver(
                &url,
                "sub_1",
                "msg_2",
                &[secret],
                &vec![b' '; BODY_BYTES + 1]
            )
            .await,
        Outcome::Final
    );
    assert_eq!(
        (moved.load(Ordering::SeqCst), target.load(Ordering::SeqCst)),
        (1, 0)
    );
    let system_only = Webhooks::build(
        None,
        true,
        Pace {
            poll: Duration::from_secs(1),
            retry: Duration::from_secs(1),
        },
    )
    .expect("system trust client");
    assert_eq!(
        system_only
            .post(
                &url,
                "sub_1",
                "msg_tls",
                &[Secret::parse("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw").expect("secret")],
                b"{}",
            )
            .await,
        Err(Refusal::TlsError)
    );
    let base = Duration::from_secs(30);
    for _ in 0_u32..64_u32 {
        let jittered = webhooks.jitter(base);
        assert!(
            jittered >= Duration::from_secs(24) && jittered <= Duration::from_secs(36),
            "jitter out of [0.8, 1.2]: {jittered:?}"
        );
    }
    handle.shutdown();
}
