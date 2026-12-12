//! The published agent skills, served through the MCP Skills extension (SEP-2640).
//!
//! `scripts/sync-skills.sh` copies the files under `plugins/logbrew/skills`
//! from <https://github.com/LogBrewCo/observability> at the commit that
//! `plugins/logbrew/skills.lock` names. The files are compiled into the
//! server, so it reads no file and opens no connection to serve them. A
//! request selects a file only when its URI equals a URI in this table byte
//! for byte, so no path is resolved and nothing else can be read.

use rmcp::model::{
    CacheScope, GetSkillResult, ListSkillsResult, ProtocolVersion, ResourceContents, SKILL_MD,
    Skill, SkillFrontmatter, SkillResource, SkillResources, validate_skills,
};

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

/// The frontmatter of a `SKILL.md` whose fields are one-line plain strings.
/// Any other YAML form returns `None`, so a skill this cannot describe exactly
/// stops the server at startup.
fn frontmatter(manifest: &str) -> Option<SkillFrontmatter> {
    let (block, _body) = manifest.strip_prefix("---\n")?.split_once("\n---\n")?;
    let mut name = None;
    let mut description = None;
    let mut others = Vec::new();
    for line in block.lines() {
        let (key, value) = line.split_once(": ")?;
        let plain = value.starts_with(|first: char| first.is_ascii_alphanumeric())
            && !value.contains(": ")
            && !value.contains(" #")
            && value.trim_end() == value;
        match (key, plain) {
            ("name", true) => name = Some(value),
            ("description", true) => description = Some(value),
            ("license" | "compatibility", true) => others.push((key, value)),
            _ => return None,
        }
    }
    Some(others.into_iter().fold(
        SkillFrontmatter::new(name?, description?),
        |fields, (key, value)| fields.with_field(key, value),
    ))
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
                .map(|file| SkillResource::from_bytes(file.uri, file.text.as_bytes()))
                .collect();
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
