//! Frontmatter that the parser cannot describe exactly is refused.

use super::frontmatter;

/// # Panics
/// Fails if one-line plain strings stop parsing, or if a `SKILL.md` without a
/// closed frontmatter block, without a name or description, or with a quoted,
/// folded, commented, nested, mapped, padded, or unknown field is accepted.
#[test]
fn frontmatter_accepts_only_one_line_plain_strings() {
    let parsed = frontmatter(
        "---\nname: a-skill\ndescription: Does 1 thing.\nlicense: MIT\n\
         compatibility: Works with any client.\nmetadata:\n  author: LogBrew\n  \
         version: \"0.3.24\"\n  homepage: https://logbrew.co\n---\nBody",
    )
    .expect("plain frontmatter with metadata");
    assert_eq!(parsed.name, "a-skill");
    assert_eq!(parsed.description, "Does 1 thing.");
    assert_eq!(
        parsed
            .extra
            .get("license")
            .and_then(|license| license.as_str()),
        Some("MIT")
    );
    assert_eq!(
        parsed
            .extra
            .get("compatibility")
            .and_then(|compat| compat.as_str()),
        Some("Works with any client.")
    );
    let metadata = parsed
        .extra
        .get("metadata")
        .and_then(|value| value.as_object())
        .expect("metadata map");
    assert_eq!(
        metadata.get("author").and_then(|v| v.as_str()),
        Some("LogBrew")
    );
    assert_eq!(
        metadata.get("version").and_then(|v| v.as_str()),
        Some("0.3.24")
    );
    assert_eq!(
        metadata.get("homepage").and_then(|v| v.as_str()),
        Some("https://logbrew.co")
    );
    assert_eq!(metadata.len(), 3);
    assert_eq!(parsed.extra.len(), 3);
    for refused in [
        "name: a-skill\ndescription: Text\n---\nBody",
        "---\nname: a-skill\ndescription: Text\nBody",
        "---\ndescription: Text\n---\nBody",
        "---\nname: a-skill\n---\nBody",
        "---\nname: a-skill\ndescription: \"Text\"\n---\nBody",
        "---\nname: a-skill\ndescription: >\n  Text\n---\nBody",
        "---\nname: a-skill\ndescription: Text # note\n---\nBody",
        "---\nname: a-skill\ndescription: Text: more\n---\nBody",
        "---\nname: a-skill\ndescription: Text \n---\nBody",
        "---\nname: a-skill\ndescription:  Text\n---\nBody",
        "---\nname: a-skill\ndescription: Text\nmetadata:\n---\nBody",
        "---\nname: a-skill\ndescription: Text\nmetadata:\n  version: 1\n---\nBody",
        "---\nname: a-skill\ndescription: Text\nmetadata:\n  nested:\n    a: b\n---\nBody",
        "---\nname: a-skill\ndescription: Text\nmetadata:\n  author: A\n  author: B\n---\nBody",
        "---\nname: a-skill\ndescription: Text\nallowed-tools: Read\n---\nBody",
    ] {
        assert!(frontmatter(refused).is_none(), "{refused}");
    }
}
