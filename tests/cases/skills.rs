//! The Skills extension (SEP-2640): a client on MCP 2026-07-28 lists the
//! published skills and reads each pinned file, and nothing outside those files.

use core::{fmt::Write as _, sync::atomic::Ordering};

use axum::http::StatusCode;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::{
    apps::send_anonymous,
    http::{Fixture, TOKEN},
};
use crate::checks::{ensure, ensure_eq};

type TestResult<T> = Result<T, Box<dyn core::error::Error + Send + Sync>>;

/// The commit and file digests that `scripts/sync-skills.sh` recorded.
const LOCK: &str = include_str!("../../plugins/logbrew/skills.lock");

const NAMES: [&str; 4] = [
    "debug-production",
    "instrument-app",
    "product-analytics",
    "verify-release",
];

/// # Errors
/// Returns a formatting error.
fn digest(bytes: &[u8]) -> TestResult<String> {
    let mut text = "sha256:".to_owned();
    for byte in Sha256::digest(bytes) {
        write!(text, "{byte:02x}")?;
    }
    Ok(text)
}

/// # Errors
/// Returns an error if the field is absent or not a string.
fn text<'value>(value: &'value Value, pointer: &str) -> TestResult<&'value str> {
    Ok(value
        .pointer(pointer)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing {pointer}"))?)
}

/// Read one skill file without a token and return its `digest path` lock line.
///
/// # Errors
/// Returns an error if the read fails or the content differs from the manifest
/// entry in URI, media type, size, or digest.
async fn read_file(fixture: &Fixture, file: &Value) -> TestResult<(String, String)> {
    let uri = text(file, "/uri")?;
    let (status, read) = send_anonymous(fixture, "resources/read", json!({"uri":uri})).await?;
    ensure_eq!(status, StatusCode::OK);
    ensure_eq!(
        read.pointer("/result/contents")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(1)
    );
    ensure_eq!(text(&read, "/result/contents/0/uri")?, uri);
    ensure_eq!(text(&read, "/result/contents/0/mimeType")?, "text/markdown");
    let content = text(&read, "/result/contents/0/text")?;
    ensure_eq!(
        file.get("size").and_then(Value::as_u64),
        Some(u64::try_from(content.len())?)
    );
    ensure_eq!(digest(content.as_bytes())?, text(file, "/digest")?);
    let path = uri.strip_prefix("skill://").ok_or("skill scheme")?;
    Ok((
        format!("{} {path}", text(file, "/digest")?),
        content.to_owned(),
    ))
}

/// Get one listed skill and read its files without a token. Return the lock
/// line of each file.
///
/// # Errors
/// Returns an error if the skill's URI, frontmatter, or `skills/get` answer
/// differs from its listing or its `SKILL.md`, or a file fails [`read_file`].
async fn read_skill(fixture: &Fixture, skill: &Value, name: &str) -> TestResult<Vec<String>> {
    let uri = text(skill, "/uri")?;
    ensure_eq!(uri, format!("skill://{name}/SKILL.md"));
    ensure_eq!(text(skill, "/frontmatter/name")?, name);
    ensure_eq!(text(skill, "/frontmatter/license")?, "MIT");
    let (status, got) = send_anonymous(fixture, "skills/get", json!({"uri":uri})).await?;
    ensure_eq!(status, StatusCode::OK);
    ensure_eq!(got.pointer("/result/skill"), Some(skill));
    ensure_eq!(got.pointer("/result/cacheScope"), Some(&json!("public")));
    let files = skill
        .get("resources")
        .and_then(Value::as_array)
        .ok_or("resources")?;
    let mut served = Vec::with_capacity(files.len());
    for file in files {
        let (line, content) = read_file(fixture, file).await?;
        let description = text(skill, "/frontmatter/description")?;
        let compatibility = text(skill, "/frontmatter/compatibility")?;
        let author = text(skill, "/frontmatter/metadata/author")?;
        let version = text(skill, "/frontmatter/metadata/version")?;
        let homepage = text(skill, "/frontmatter/metadata/homepage")?;
        ensure!(
            text(file, "/uri")? != uri
                || content.starts_with(&format!(
                    "---\nname: {name}\ndescription: {description}\nlicense: MIT\n\
                     compatibility: {compatibility}\nmetadata:\n  author: {author}\n  \
                     version: \"{version}\"\n  homepage: {homepage}\n---\n"
                ))
        );
        served.push(line);
    }
    ensure!(
        served
            .first()
            .is_some_and(|line| line.ends_with("/SKILL.md"))
    );
    Ok(served)
}

#[tokio::test]
/// # Errors
///
/// Returns an error if a client without a token lists other skills than a
/// signed-in client, a skill's frontmatter differs from its `SKILL.md`, a
/// file's bytes differ from its manifest entry, the files served differ from
/// the pinned files, or any request calls the API.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn clients_on_2026_07_28_list_the_skills_and_read_every_pinned_file() -> TestResult<()> {
    let fixture = Fixture::new().await?;
    let (status, anonymous) = send_anonymous(&fixture, "skills/list", json!({})).await?;
    ensure_eq!(status, StatusCode::OK);
    let (_, listed) = fixture.request("skills/list", json!({}), TOKEN).await?;
    ensure_eq!(anonymous.get("result"), listed.get("result"));
    ensure_eq!(listed.pointer("/result/ttlMs"), Some(&json!(300_000_u64)));
    ensure_eq!(listed.pointer("/result/cacheScope"), Some(&json!("public")));
    ensure!(listed.pointer("/result/nextCursor").is_none());
    let skills = listed
        .pointer("/result/skills")
        .and_then(Value::as_array)
        .ok_or("skills")?;
    ensure_eq!(skills.len(), NAMES.len());

    let mut served = Vec::new();
    for (skill, name) in skills.iter().zip(NAMES) {
        served.extend(read_skill(&fixture, skill, name).await?);
    }
    let pinned: Vec<&str> = LOCK
        .lines()
        .filter(|line| line.starts_with("sha256:"))
        .collect();
    ensure_eq!(pinned.len(), 15);
    ensure_eq!(served, pinned);
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
/// # Errors
///
/// Returns an error if an unknown skill, a path that leaves a skill, a file
/// that is not pinned, a differently spelled URI, a cursor, or malformed
/// parameters get any answer but invalid parameters, or if an answer from the
/// server's own handlers repeats the rejected value.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn skill_requests_outside_the_pinned_files_are_rejected() -> TestResult<()> {
    let fixture = Fixture::new().await?;
    let outside = [
        "skill://SYNTHETIC_UNKNOWN/SKILL.md",
        "skill://debug-production/../instrument-app/SKILL.md",
        "skill://debug-production/references/../SKILL.md",
        "skill://debug-production/%2E%2E/instrument-app/SKILL.md",
        "skill://debug%2Dproduction/SKILL.md",
        "skill://DEBUG-PRODUCTION/SKILL.md",
        "file:///SYNTHETIC_PRIVATE_PATH/SKILL.md",
    ];
    for uri in outside {
        let (status, got) = fixture
            .request("skills/get", json!({"uri":uri}), TOKEN)
            .await?;
        ensure!(
            status == StatusCode::OK
                && got.get("error") == Some(&json!({"code":-32602_i32,"message":"unknown skill"})),
            "{uri}: {status} {got}"
        );
    }
    for uri in outside.into_iter().chain([
        "skill://debug-production//SKILL.md",
        "skill://debug-production/references/SYNTHETIC_MISSING.md",
        "skill://debug-production/references/../../../Cargo.toml",
        "skill://debug-production/references/cli.md/",
        "skill://debug-production/references/cli.md?SYNTHETIC",
        "skill://debug-production/references",
        "skill://debug-production/",
        "skill://",
    ]) {
        let (status, read) = fixture
            .request("resources/read", json!({"uri":uri}), TOKEN)
            .await?;
        ensure!(
            status == StatusCode::OK
                && read.get("error")
                    == Some(&json!({"code":-32602_i32,"message":"unknown resource"})),
            "{uri}: {status} {read}"
        );
    }
    for (method, params) in [
        (
            "skills/get",
            json!({"uri":"skill://debug-production/references/cli.md"}),
        ),
        (
            "skills/get",
            json!({"uri":"skill://debug-production//SKILL.md"}),
        ),
        ("skills/get", json!({})),
        ("skills/get", json!({"uri":["SYNTHETIC_PRIVATE_URI"]})),
        ("skills/list", json!({"cursor":"SYNTHETIC_PRIVATE_CURSOR"})),
        (
            "skills/list",
            json!({"cursor":["SYNTHETIC_PRIVATE_CURSOR"]}),
        ),
    ] {
        let (_, rejected) = fixture.request(method, params.clone(), TOKEN).await?;
        ensure!(
            rejected.pointer("/error/code") == Some(&json!(-32602_i32))
                && rejected.get("result").is_none()
                && !rejected.to_string().contains("SYNTHETIC"),
            "{method} {params}: {rejected}"
        );
    }
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
    Ok(())
}
