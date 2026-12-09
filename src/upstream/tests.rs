//! Retry advice preserves the supplied deadline and the public delay bound.

use core::time::Duration;
use std::time::UNIX_EPOCH;

use super::{MachineCredential, exchange::retry_after_at};
use crate::error::Kind;
use zeroize::Zeroizing;

/// # Panics
/// Panics if printable machine IDs or secrets fail validation or leak in
/// diagnostics, or if empty, control-bearing, non-ASCII or oversized values
/// are accepted.
#[test]
fn machine_credentials_enforce_printable_ascii_and_redaction() {
    for id in ["synthetic client,one".to_owned(), " ,".repeat(4096)] {
        let credential = MachineCredential::new(
            id.clone(),
            Zeroizing::new("SYNTHETIC_MACHINE_SECRET".to_owned()),
        )
        .expect("printable machine client ID");
        assert_eq!(credential.id, id);
        assert_eq!(format!("{credential:?}"), "machine credential [redacted]");
    }
    for secret in [
        " SYNTHETIC_MACHINE_SECRET !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~ ".to_owned(),
        " ".repeat(8192),
    ] {
        let credential = MachineCredential::new(
            "synthetic-client".to_owned(),
            Zeroizing::new(secret.clone()),
        )
        .expect("printable machine secret");
        assert_eq!(credential.secret.as_str(), secret);
        assert_eq!(format!("{credential:?}"), "machine credential [redacted]");
    }
    for id in [
        "",
        "client\tname",
        "client\nname",
        "client\rname",
        "client\0name",
        "client\x1fname",
        "client\x7fname",
        "client\u{00e9}",
    ]
    .map(str::to_owned)
    .into_iter()
    .chain(core::iter::once("x".repeat(8193)))
    {
        let failure =
            MachineCredential::new(id, Zeroizing::new("SYNTHETIC_MACHINE_SECRET".to_owned()))
                .expect_err("invalid machine client ID");
        assert_eq!(failure.kind, Kind::Configuration);
    }
    for secret in [
        "",
        "SYNTHETIC_PRIVATE_SECRET\t",
        "SYNTHETIC_PRIVATE_SECRET\n",
        "SYNTHETIC_PRIVATE_SECRET\r",
        "SYNTHETIC_PRIVATE_SECRET\0",
        "SYNTHETIC_PRIVATE_SECRET\x1f",
        "SYNTHETIC_PRIVATE_SECRET\x7f",
        "SYNTHETIC_PRIVATE_SECRET\u{00e9}",
        "SYNTHETIC_PRIVATE_SECRET\u{1f512}",
    ]
    .map(str::to_owned)
    .into_iter()
    .chain(core::iter::once("x".repeat(8193)))
    {
        let failure = MachineCredential::new("synthetic-client".to_owned(), Zeroizing::new(secret))
            .expect_err("invalid machine secret");
        assert_eq!(failure.kind, Kind::Configuration);
        assert!(!format!("{failure:?} {failure}").contains("SYNTHETIC_PRIVATE"));
    }
}

/// # Panics
/// Panics if HTTP-date rounding, delay bounds, numeric units or invalid advice
/// handling differ from the public retry contract.
#[test]
fn retry_after_bounds_numeric_and_http_date_delays() {
    for (nanoseconds, expected) in [
        (0, 2000),
        (1_250_000_000, 750),
        (1_250_000_001, 750),
        (1_249_999_999, 751),
        (1_999_000_000, 1),
        (1_999_000_001, 1),
        (1_998_999_999, 2),
        (1_999_999_999, 1),
        (2_000_000_000, 0),
        (2_000_000_001, 0),
        (3_000_000_000, 0),
    ] {
        let now = UNIX_EPOCH
            .checked_add(Duration::from_nanos(nanoseconds))
            .expect("synthetic clock");
        assert_eq!(
            retry_after_at("Thu, 01 Jan 1970 00:00:02 GMT", now),
            Some(expected),
            "clock offset {nanoseconds} ns"
        );
    }
    let date = "Tue, 19 Jan 2038 03:14:07 GMT";
    assert_eq!(retry_after_at(date, UNIX_EPOCH), Some(2_147_483_647_000));
    let after_epoch = UNIX_EPOCH
        .checked_add(Duration::from_nanos(1))
        .expect("synthetic clock");
    assert_eq!(retry_after_at(date, after_epoch), Some(2_147_483_647_000));
    let before_epoch = UNIX_EPOCH
        .checked_sub(Duration::from_nanos(1))
        .expect("synthetic clock");
    assert_eq!(retry_after_at(date, before_epoch), None);
    for (header, expected) in [
        ("0", Some(0)),
        ("00", Some(0)),
        ("1", Some(1000)),
        ("0001", Some(1000)),
        ("2147483647", Some(2_147_483_647_000)),
        ("2147483648", None),
        ("18446744073709551615", None),
        ("", None),
        ("-1", None),
        ("+1", None),
        ("0.5", None),
        ("1, 2", None),
        ("SYNTHETIC_PRIVATE_MARKER", None),
    ] {
        assert_eq!(retry_after_at(header, UNIX_EPOCH), expected);
    }
    assert_eq!(retry_after_at(&"0".repeat(128), UNIX_EPOCH), Some(0));
    assert_eq!(retry_after_at(&"0".repeat(129), UNIX_EPOCH), None);
}
