//! The Microsoft 365 and Copilot package in `microsoft/` must describe the
//! hosted server as it is: its URL, name, description and tools.

use std::io;

use axum::http::StatusCode;
use serde_json::{Value, json};

use super::http::{Fixture, TOKEN};

type TestResult<T> = Result<T, Box<dyn core::error::Error + Send + Sync>>;

/// # Errors
///
/// Returns a read or JSON error, or an error if the file holds non-ASCII text.
fn read_json(path: &str) -> TestResult<Value> {
    let bytes = std::fs::read(path)?;
    if !bytes.is_ascii() {
        return Err(io::Error::other(format!("{path} must hold only ASCII text")).into());
    }
    Ok(serde_json::from_slice(&bytes)?)
}

/// Width and height from the IHDR chunk of a PNG file.
///
/// # Errors
///
/// Returns a read error, or an error if the file does not start with a PNG IHDR chunk.
fn png_size(path: &str) -> TestResult<(u32, u32)> {
    let bytes = std::fs::read(path)?;
    let header = (bytes.get(..8), bytes.get(12..16));
    if header
        != (
            Some(b"\x89PNG\r\n\x1a\n".as_slice()),
            Some(b"IHDR".as_slice()),
        )
    {
        return Err(io::Error::other(format!("{path} is not a PNG file")).into());
    }
    let word = |range: core::ops::Range<usize>| -> TestResult<u32> {
        let slice = bytes
            .get(range)
            .ok_or_else(|| io::Error::other("short IHDR"))?;
        Ok(u32::from_be_bytes(slice.try_into()?))
    };
    Ok((word(16..20)?, word(20..24)?))
}

#[test]
/// # Panics
///
/// Panics if the manifest names another URL, title or description than the
/// registry entry in `server.json`, or if an icon has the wrong size.
fn manifest_matches_the_registry_entry() {
    let manifest = read_json("microsoft/manifest.json").expect("manifest");
    let registry = read_json("server.json").expect("server.json");
    let connector = manifest
        .pointer("/agentConnectors/0")
        .expect("one agent connector");
    assert_eq!(
        connector.pointer("/toolSource/remoteMcpServer/mcpServerUrl"),
        registry.pointer("/remotes/0/url")
    );
    assert_eq!(manifest.pointer("/name/short"), registry.get("title"));
    assert_eq!(connector.get("displayName"), registry.get("title"));
    assert_eq!(connector.get("description"), registry.get("description"));
    assert_eq!(
        connector.pointer("/toolSource/remoteMcpServer/mcpToolDescription/file"),
        Some(&json!("mcptools.json"))
    );
    assert_eq!(manifest.pointer("/icons/color"), Some(&json!("color.png")));
    assert_eq!(
        manifest.pointer("/icons/outline"),
        Some(&json!("outline.png"))
    );
    assert_eq!(png_size("microsoft/color.png").expect("color"), (192, 192));
    assert_eq!(
        png_size("microsoft/outline.png").expect("outline"),
        (32, 32)
    );
}

#[tokio::test]
/// Writes the `tools/list` result to `microsoft/mcptools.json` first when
/// `LOGBREW_MCP_WRITE_MCPTOOLS` is set.
///
/// # Panics
///
/// Panics if `microsoft/mcptools.json` differs from the `tools/list` result
/// that the shipped catalog gives a token with `read` and `write`, or if `microsoft/README.md` names another
/// tool count.
async fn tool_file_matches_tools_list() {
    let catalog = std::fs::read("catalog/operations.json").expect("catalog");
    let fixture = Fixture::with_catalog(catalog).await.expect("fixture");
    fixture.grant("read write").expect("grant");
    let (status, response) = fixture
        .request("tools/list", json!({}), TOKEN)
        .await
        .expect("tools/list");
    assert_eq!(status, StatusCode::OK, "{response}");
    let listed = json!({"tools": response.pointer("/result/tools").expect("tools")});
    if std::env::var_os("LOGBREW_MCP_WRITE_MCPTOOLS").is_some() {
        std::fs::write("microsoft/mcptools.json", format!("{listed:#}\n")).expect("write");
    }
    assert!(
        read_json("microsoft/mcptools.json").expect("mcptools.json") == listed,
        "microsoft/mcptools.json differs from tools/list. Rewrite it with \
         LOGBREW_MCP_WRITE_MCPTOOLS=1 cargo test --test http_protocol microsoft::"
    );
    let count = listed
        .get("tools")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let readme = std::fs::read_to_string("microsoft/README.md").expect("README");
    assert!(
        readme.contains(&format!("The server has {count} tools")),
        "microsoft/README.md must say: The server has {count} tools"
    );
}
