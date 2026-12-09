//! Issuer scope lists grant only complete, case-sensitive RFC 6749 tokens.

use core::sync::atomic::Ordering;

use axum::http::{HeaderMap, StatusCode};
use serde_json::json;

use super::http::{Fixture, TOKEN};

#[tokio::test]
/// # Panics
///
/// Panics if token order changes access, a partial or case-folded grant permits
/// execution, fresh authority does not recover, or private scopes are disclosed.
async fn scope_grants_require_complete_case_sensitive_tokens() {
    let fixture = Fixture::new().await.expect("fixture");
    let base = fixture.authority().expect("issuer claims");
    let params = json!({"name":"execute",
        "arguments":{"operation":"logs.read.v1","input":{}}});
    // RFC 6749 section 3.3: %x21 / %x23-5B / %x5D-7E, plus exact 8192-byte token.
    let alphabet = concat!(
        "!#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[",
        "]^_`abcdefghijklmnopqrstuvwxyz{|}~"
    );
    let boundary = "s".repeat(8192);
    let allowed = [
        "read".to_owned(),
        "read extra:scope".to_owned(),
        "extra:scope read".to_owned(),
        "extra:scope read another:scope".to_owned(),
        "read read".to_owned(),
        format!("read {alphabet}"),
        format!("{alphabet} read another:scope"),
        format!("{alphabet} read"),
        format!("read {boundary}"),
        format!("{boundary} read another:scope"),
        format!("{boundary} read"),
    ];
    for scope in &allowed {
        let mut claims = base.clone();
        *claims.get_mut("scope").expect("scope claim") = json!(scope);
        fixture
            .introspection_reply(StatusCode::OK, claims.to_string(), HeaderMap::new())
            .expect("complete scope grant");
        let (status, result) = fixture
            .request("tools/call", params.clone(), TOKEN)
            .await
            .expect("authorized execution");
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            result.pointer("/result/structuredContent/data/count"),
            Some(&json!(3_i32))
        );
    }
    let mut executions = allowed.len();
    for scope in [
        "reader",
        "prefix:read",
        "read,extra:scope",
        "READ",
        "reaD",
        "offline_access",
        "SYNTHETIC_PRIVATE_SCOPE reader",
    ] {
        let mut claims = base.clone();
        *claims.get_mut("scope").expect("scope claim") = json!(scope);
        fixture
            .introspection_reply(StatusCode::OK, claims.to_string(), HeaderMap::new())
            .expect("different scope grant");
        let (status, result) = fixture
            .request("tools/call", params.clone(), TOKEN)
            .await
            .expect("scope denial");
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(!result.to_string().contains("SYNTHETIC_PRIVATE"));
        assert_eq!(fixture.state().calls().load(Ordering::SeqCst), executions);
        fixture
            .introspection_reply(StatusCode::OK, base.to_string(), HeaderMap::new())
            .expect("fresh complete grant");
        assert_eq!(
            fixture
                .request("tools/call", params.clone(), TOKEN)
                .await
                .expect("scope recovery")
                .0,
            StatusCode::OK
        );
        executions = executions.checked_add(1).expect("execution count");
        assert_eq!(fixture.state().calls().load(Ordering::SeqCst), executions);
    }
    assert_eq!(executions, 18);
    assert_eq!(fixture.state().verifies().load(Ordering::SeqCst), 25);
    let observations =
        serde_json::to_string(&fixture.telemetry().snapshot().expect("observations"))
            .expect("telemetry JSON");
    assert!(!observations.contains(TOKEN));
    assert!(!observations.contains("SYNTHETIC_PRIVATE"));
}

#[tokio::test]
/// # Panics
///
/// Panics if a complete token rescues malformed scope syntax, rejection starts
/// execution, private authority is disclosed, or repaired authority cannot recover.
async fn malformed_scope_lists_cannot_be_rescued_by_complete_tokens() {
    let fixture = Fixture::new().await.expect("fixture");
    let base = fixture.authority().expect("issuer claims");
    let params = json!({"name":"execute",
        "arguments":{"operation":"logs.read.v1","input":{}}});
    for scope in [
        "",
        " read",
        "read ",
        "read  SYNTHETIC_PRIVATE_SCOPE",
        "read SYNTHETIC_PRIVATE\tSCOPE",
        "read SYNTHETIC_PRIVATE\nSCOPE",
        "read SYNTHETIC_PRIVATE\rSCOPE",
        "read SYNTHETIC_PRIVATE\u{000b}SCOPE",
        "read SYNTHETIC_PRIVATE\0SCOPE",
        "read SYNTHETIC_PRIVATE\u{007f}SCOPE",
        "read SYNTHETIC_PRIVATE\"SCOPE",
        "read SYNTHETIC_PRIVATE\\SCOPE",
        "read SYNTHETIC_PRIVATE\u{00a0}SCOPE",
        "read SYNTHETIC_PRIVATE\u{00e9}SCOPE",
    ]
    .map(str::to_owned)
    .into_iter()
    .chain(core::iter::once(format!("read {}", "s".repeat(8193))))
    {
        let mut claims = base.clone();
        *claims.get_mut("scope").expect("scope claim") = json!(scope);
        fixture
            .introspection_reply(StatusCode::OK, claims.to_string(), HeaderMap::new())
            .expect("malformed issuer grant");
        let (status, result) = fixture
            .request("tools/call", params.clone(), TOKEN)
            .await
            .expect("invalid grant rejection");
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(!result.to_string().contains("SYNTHETIC_PRIVATE"));
        assert_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
    }
    fixture
        .introspection_reply(StatusCode::OK, base.to_string(), HeaderMap::new())
        .expect("repaired issuer grant");
    assert_eq!(
        fixture
            .request("tools/call", params, TOKEN)
            .await
            .expect("scope recovery")
            .0,
        StatusCode::OK
    );
    assert_eq!(fixture.state().calls().load(Ordering::SeqCst), 1);
    assert_eq!(fixture.state().verifies().load(Ordering::SeqCst), 16);
}
