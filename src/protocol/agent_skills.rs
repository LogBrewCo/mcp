//! The published agent skills, served through the MCP Skills extension (SEP-2640).
//!
//! `scripts/sync-skills.sh` copies the files under `plugins/logbrew/skills`
//! from <https://github.com/LogBrewCo/observability> at the commit that
//! `plugins/logbrew/skills.lock` names. The files are compiled into the
//! server, so it reads no file and opens no connection to serve them. A
//! request selects a file only when its URI equals a URI in this table byte
//! for byte, so no path is resolved and nothing else can be read.

use core::fmt::Write as _;

use rmcp::model::{
    CacheScope, GetSkillResult, ListSkillsResult, ProtocolVersion, ResourceContents, SKILL_MD,
    Skill, SkillFrontmatter, SkillResource, SkillResources, validate_skills,
};
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};

use crate::{Failure, error::Kind};

const MARKDOWN_MIME_TYPE: &str = "text/markdown";

/// How long a client may reuse a skills answer. The skills change only when
/// the server does, and every client gets the same ones.
const TTL_MS: u64 = 300_000;

struct File {
    skill: &'static str,
    path: &'static str,
    uri: &'static str,
    text: &'static str,
}

macro_rules! file {
    ($skill:literal, $path:literal) => {
        File {
            skill: $skill,
            path: $path,
            uri: concat!("skill://", $skill, "/", $path),
            text: include_str!(concat!("../../plugins/logbrew/skills/", $skill, "/", $path)),
        }
    };
}

/// Every served file, in the order of `plugins/logbrew/skills.lock`.
const FILES: [File; 15] = [
    file!("debug-production", "SKILL.md"),
    file!("debug-production", "references/cli.md"),
    file!("debug-production", "references/mcp.md"),
    file!("debug-production", "references/report-bug.md"),
    file!("debug-production", "references/worked-example.md"),
    file!("instrument-app", "SKILL.md"),
    file!("instrument-app", "references/frameworks.md"),
    file!("instrument-app", "references/logging-rules.md"),
    file!("instrument-app", "references/report-bug.md"),
    file!("product-analytics", "SKILL.md"),
    file!("product-analytics", "references/operations.md"),
    file!("product-analytics", "references/report-bug.md"),
    file!("verify-release", "SKILL.md"),
    file!("verify-release", "references/operations.md"),
    file!("verify-release", "references/report-bug.md"),
];

/// Whether a request on this protocol version gets the Skills extension.
/// Versions before 2026-07-28 predate it and keep their earlier answers.
pub(super) fn served(version: Option<&str>) -> bool {
    version.is_some_and(|version| version >= ProtocolVersion::V_2026_07_28.as_str())
}

fn is_plain_scalar(value: &str) -> bool {
    value.starts_with(|first: char| first.is_ascii_alphanumeric())
        && !value.contains(": ")
        && !value.contains(" #")
        && value.trim_end() == value
}

fn metadata_string(value: &str) -> Option<&str> {
    if let Some(quoted) = value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    {
        let valid = !quoted.is_empty() && !quoted.contains(['"', '\\']);
        return valid.then_some(quoted);
    }
    let plain_word = value.starts_with(|first: char| first.is_ascii_alphabetic())
        && is_plain_scalar(value)
        && !value.eq_ignore_ascii_case("true")
        && !value.eq_ignore_ascii_case("false")
        && !value.eq_ignore_ascii_case("null");
    plain_word.then_some(value)
}

/// The frontmatter of a `SKILL.md` whose top-level fields are one-line plain
/// strings, with an optional flat string `metadata:` mapping. Any other YAML
/// form returns `None`, so a skill this cannot describe exactly stops the
/// server at startup.
fn frontmatter(manifest: &str) -> Option<SkillFrontmatter> {
    let (block, _body) = manifest.strip_prefix("---\n")?.split_once("\n---\n")?;
    let mut name = None;
    let mut description = None;
    let mut others: Vec<(&str, Value)> = Vec::new();
    let mut metadata: Option<Map<String, Value>> = None;
    let mut in_metadata = false;
    for line in block.lines() {
        if in_metadata {
            if let Some(entry) = line.strip_prefix("  ") {
                if entry.starts_with(' ') {
                    return None;
                }
                let (key, raw) = entry.split_once(": ")?;
                if key.is_empty()
                    || !key
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
                {
                    return None;
                }
                let parsed = metadata_string(raw)?;
                let map = metadata.as_mut()?;
                if map.contains_key(key) {
                    return None;
                }
                drop(map.insert(key.to_owned(), Value::String(parsed.to_owned())));
                continue;
            }
            in_metadata = false;
        }
        if line == "metadata:" {
            if metadata.is_some() {
                return None;
            }
            metadata = Some(Map::new());
            in_metadata = true;
            continue;
        }
        let (key, value) = line.split_once(": ")?;
        let plain = is_plain_scalar(value);
        match (key, plain) {
            ("name", true) if name.is_none() => name = Some(value),
            ("description", true) if description.is_none() => description = Some(value),
            ("license" | "compatibility", true)
                if !others.iter().any(|(existing, _)| *existing == key) =>
            {
                others.push((key, Value::String(value.to_owned())));
            }
            _ => return None,
        }
    }
    if let Some(map) = metadata {
        if map.is_empty() {
            return None;
        }
        others.push(("metadata", Value::Object(map)));
    }
    Some(others.into_iter().fold(
        SkillFrontmatter::new(name?, description?),
        |fields, (key, value)| fields.with_field(key, value),
    ))
}

fn skill_resource(file: &File) -> Option<SkillResource> {
    let bytes = file.text.as_bytes();
    let size = u64::try_from(bytes.len()).ok()?;
    let mut digest = String::with_capacity(71);
    digest.push_str("sha256:");
    for byte in Sha256::digest(bytes) {
        write!(digest, "{byte:02x}").ok()?;
    }
    Some(SkillResource::new(file.uri, digest, size))
}

/// The manifest of every skill, with the digest and size of each file.
///
/// # Errors
/// Rejects a `SKILL.md` whose frontmatter is not one-line plain strings and a
/// manifest that breaks a rule of the extension.
pub(super) fn skills() -> Result<Vec<Skill>, Failure> {
    let skills = FILES
        .iter()
        .filter(|manifest| manifest.path == SKILL_MD)
        .map(|manifest| {
            let files = FILES
                .iter()
                .filter(|file| file.skill == manifest.skill)
                .map(skill_resource)
                .collect::<Option<Vec<SkillResource>>>()?;
            Some(Skill::new(
                manifest.uri,
                frontmatter(manifest.text)?,
                SkillResources::Files(files),
            ))
        })
        .collect::<Option<Vec<Skill>>>()
        .ok_or(Kind::Configuration)?;
    validate_skills(&skills).map_err(Failure::redact(Kind::Configuration))?;
    Ok(skills)
}

/// The answer to `skills/list`: every skill on one page.
pub(super) fn list(skills: &[Skill]) -> ListSkillsResult {
    ListSkillsResult::with_all_items(skills.to_vec())
        .with_ttl_ms(TTL_MS)
        .with_cache_scope(CacheScope::Public)
}

/// The answer to `skills/get` for the skill whose `SKILL.md` has this URI.
pub(super) fn get(skills: &[Skill], uri: &str) -> Option<GetSkillResult> {
    let skill = skills.iter().find(|skill| skill.uri == uri)?;
    Some(
        GetSkillResult::new(skill.clone())
            .with_ttl_ms(TTL_MS)
            .with_cache_scope(CacheScope::Public),
    )
}

/// The content of the skill file at this URI.
pub(super) fn read(uri: &str) -> Option<ResourceContents> {
    let file = FILES.iter().find(|file| file.uri == uri)?;
    Some(ResourceContents::text(file.text, file.uri).with_mime_type(MARKDOWN_MIME_TYPE))
}

#[cfg(test)]
mod tests;
