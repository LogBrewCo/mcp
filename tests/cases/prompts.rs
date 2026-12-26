//! Static MCP prompts: discovery, listing, rendering, cursor rejection, and
//! private error handling across current and legacy protocol versions.

use core::sync::atomic::Ordering;

use axum::http::StatusCode;
use serde_json::{Value, json};

use super::{
    apps::send_anonymous,
    http::{Fixture, TOKEN},
    legacy,
};
use crate::checks::{ensure, ensure_eq};

type TestResult<T> = Result<T, Box<dyn core::error::Error + Send + Sync>>;

const EXPECTED_PROMPTS: [&str; 4] = [
    "debug_production_issue",
    "investigate_slow_trace",
    "verify_release_health",
    "analyze_product_funnel",
];

#[tokio::test]
/// # Errors
///
/// Returns an error if `prompts/list` or `prompts/get` fails for anonymous or
/// authenticated clients across `2026-07-28`, `2025-11-25`, and `2025-06-18`,
/// omits advertised prompt metadata, or triggers upstream API calls.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn prompts_list_and_get_serve_static_workflows_without_upstream_calls() -> TestResult<()> {
    let fixture = Fixture::new().await?;
    let (anon_status, anon_list) = send_anonymous(&fixture, "prompts/list", json!({})).await?;
    ensure_eq!(anon_status, StatusCode::OK);
    let (auth_status, auth_list) = fixture.request("prompts/list", json!({}), TOKEN).await?;
    ensure_eq!(auth_status, StatusCode::OK);
    ensure_eq!(anon_list.get("result"), auth_list.get("result"));
    ensure_eq!(fixture.state().verifies().load(Ordering::SeqCst), 1);

    let prompts = auth_list
        .pointer("/result/prompts")
        .and_then(Value::as_array)
        .ok_or("prompts array")?;
    let names: Vec<&str> = prompts
        .iter()
        .filter_map(|prompt| prompt.get("name").and_then(Value::as_str))
        .collect();
    ensure_eq!(names, EXPECTED_PROMPTS);
    for prompt in prompts {
        ensure!(
            prompt
                .get("title")
                .and_then(Value::as_str)
                .is_some_and(|text| !text.is_empty())
        );
        ensure!(
            prompt
                .get("description")
                .and_then(Value::as_str)
                .is_some_and(|text| !text.is_empty())
        );
        let args = prompt
            .get("arguments")
            .and_then(Value::as_array)
            .ok_or("prompt arguments")?;
        ensure!(!args.is_empty());
    }

    for (name, args, expected_tool, expected_value) in [
        (
            "debug_production_issue",
            json!({"issue_id":"iss_123","project_id":"00000000-0000-4000-8000-000000000001"}),
            "issues_investigate",
            "iss_123",
        ),
        (
            "investigate_slow_trace",
            json!({"trace_id":"trc_456"}),
            "traces_investigate",
            "trc_456",
        ),
        (
            "verify_release_health",
            json!({"project_id":"00000000-0000-4000-8000-000000000001","release":"1.2.3","environment":"production"}),
            "releases_investigate",
            "1.2.3",
        ),
        (
            "analyze_product_funnel",
            json!({"project_id":"00000000-0000-4000-8000-000000000001","since":"2026-12-01T00:00:00Z"}),
            "analytics_funnel",
            "2026-12-01T00:00:00Z",
        ),
    ] {
        let (status, reply) = send_anonymous(
            &fixture,
            "prompts/get",
            json!({"name": name, "arguments": args}),
        )
        .await?;
        ensure_eq!(status, StatusCode::OK);
        let text = reply
            .pointer("/result/messages/0/content/text")
            .and_then(Value::as_str)
            .ok_or("prompt message text")?;
        ensure_eq!(
            reply.pointer("/result/messages/0/role"),
            Some(&json!("user"))
        );
        ensure!(text.contains(expected_tool), "{name}: {text}");
        ensure!(text.contains(expected_value), "{name}: {text}");
        ensure!(text.is_ascii(), "{name}: non-ASCII text");
    }

    for version in ["2025-06-18", "2025-11-25"] {
        let (list_status, legacy_list, _) = legacy::send(
            &fixture,
            Some(version),
            None,
            &json!({"jsonrpc":"2.0","id":10_u32,"method":"prompts/list","params":{}}),
        )
        .await?;
        ensure_eq!(list_status, StatusCode::OK);
        ensure_eq!(
            legacy_list
                .pointer("/result/prompts")
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(EXPECTED_PROMPTS.len())
        );
        let (get_status, legacy_get, _) = legacy::send(
            &fixture,
            Some(version),
            None,
            &json!({"jsonrpc":"2.0","id":11_u32,"method":"prompts/get",
                "params":{"name":"investigate_slow_trace","arguments":{"trace_id":"trc_789"}}}),
        )
        .await?;
        ensure_eq!(get_status, StatusCode::OK);
        ensure!(
            legacy_get
                .pointer("/result/messages/0/content/text")
                .and_then(Value::as_str)
                .is_some_and(|text| text.contains("trc_789"))
        );
    }

    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
/// # Errors
///
/// Returns an error if invalid cursors, unknown prompt names, missing required
/// arguments, unknown arguments, or malformed parameters succeed, echo private
/// values, or trigger upstream API calls.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot start.
async fn prompt_errors_reject_invalid_inputs_without_echoing_private_values() -> TestResult<()> {
    let fixture = Fixture::new().await?;
    for (method, params) in [
        ("prompts/list", json!({"cursor":"SYNTHETIC_PRIVATE_CURSOR"})),
        (
            "prompts/list",
            json!({"cursor":["SYNTHETIC_PRIVATE_CURSOR"]}),
        ),
        ("prompts/list", json!({"cursor":null})),
        ("prompts/get", json!({"name":"SYNTHETIC_UNKNOWN_PROMPT"})),
        ("prompts/get", json!({"name":"debug_production_issue"})),
        (
            "prompts/get",
            json!({"name":"debug_production_issue","arguments":{}}),
        ),
        (
            "prompts/get",
            json!({"name":"debug_production_issue","arguments":{"issue_id":"   "}}),
        ),
        (
            "prompts/get",
            json!({"name":"debug_production_issue","arguments":{"issue_id":"iss_1","extra":"SYNTHETIC_PRIVATE_ARG"}}),
        ),
        (
            "prompts/get",
            json!({"name":"debug_production_issue","arguments":{"issue_id":"iss_1\nSYNTHETIC_PRIVATE_LINE"}}),
        ),
        (
            "prompts/get",
            json!({"name":"debug_production_issue","arguments":{"issue_id":123_u32}}),
        ),
        (
            "prompts/get",
            json!({"name":["SYNTHETIC_PRIVATE_NAME"],"arguments":{}}),
        ),
        (
            "prompts/get",
            json!({"name":"debug_production_issue","arguments":"SYNTHETIC_PRIVATE_ARGS"}),
        ),
    ] {
        let (status, reply) = send_anonymous(&fixture, method, params.clone()).await?;
        ensure_eq!(status, StatusCode::OK);
        ensure_eq!(reply.pointer("/error/code"), Some(&json!(-32_602_i32)));
        ensure!(reply.get("result").is_none());
        ensure!(reply.pointer("/error/data").is_none());
        ensure!(
            !reply.to_string().contains("SYNTHETIC_"),
            "{method} {params}: {reply}"
        );
    }
    ensure_eq!(fixture.state().verifies().load(Ordering::SeqCst), 0);
    ensure_eq!(fixture.state().calls().load(Ordering::SeqCst), 0);
    Ok(())
}
