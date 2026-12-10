//! Deterministic synthetic-incident evaluation for `logbrew-mcp`.

extern crate alloc;

#[path = "synthetic_incident_eval/backend.rs"]
mod backend;
#[path = "support/checks.rs"]
mod checks;
#[path = "synthetic_incident_eval/dataset.rs"]
mod dataset;
#[path = "synthetic_incident_eval/runner.rs"]
mod runner;

use alloc::sync::Arc;

use axum::http::StatusCode;
use serde_json::{Value, json};

use crate::{
    backend::EvalServer,
    checks::{ensure, ensure_eq},
    dataset::{PLANTED, PROD_ENV, RETRY_STORM_ISSUE_ID, TARGET_PROJECT_ID, build_dataset},
    runner::{Diagnosis, MAX_MCP_READS, grade, run_full_eval},
};

type TestResult<T> = Result<T, Box<dyn core::error::Error + Send + Sync>>;

#[tokio::test]
/// Grade all planted synthetic incidents through `logbrew-mcp` against the seeded
/// noisy backend and compare against naive unfiltered direct scans.
///
/// # Errors
/// Returns setup, transport, JSON, filesystem, or failed assertion errors.
///
/// # Panics
/// Panics if the Tokio runtime cannot start.
async fn synthetic_incident_eval_passes_within_read_and_token_budgets() -> TestResult<()> {
    let server = EvalServer::start(Arc::new(build_dataset())).await?;
    server.clear_recorded();
    let report = run_full_eval(&server).await?;
    if let Some(path) = std::env::var_os("LOGBREW_MCP_EVAL_REPORT") {
        let pretty = serde_json::to_string_pretty(&report.json)?;
        std::fs::write(path, format!("{pretty}\n"))?;
    }
    let (iss, tr, sp, lg, releases_n) = report.dataset_counts;
    ensure!(iss >= 75 && tr >= 320 && sp >= 1_600 && lg >= 1_600 && releases_n >= 15);
    ensure!(
        report.mcp.passed == report.mcp.total,
        "MCP failed: {}",
        report.mcp_failures.join(" | ")
    );
    ensure_eq!(report.mcp.pass_rate_bps, 10_000);
    ensure!(report.mcp.reads_p99 <= MAX_MCP_READS && report.mcp.reads_max <= MAX_MCP_READS);
    ensure!(report.naive_capped.passed < report.mcp.passed);
    ensure_eq!(
        report.naive_exhaustive.passed,
        report.naive_exhaustive.total
    );
    ensure!(report.naive_exhaustive.reads_p99 > report.mcp.reads_p99.saturating_mul(2));
    ensure!(report.naive_exhaustive.total_bytes > report.mcp.total_bytes.saturating_mul(10));
    let recorded = server.recorded();
    let tid = "9e3a8b12c4d546f7a8b9c0d1e2f30415";
    for (op, key, val) in [
        ("issues.list.v8", "service_name", json!("checkout-api")),
        ("issues.list.v8", "priority", json!("high")),
        ("releases.list.v1", "service_name", json!("billing-worker")),
        ("traces.list.v1", "min_duration_ms", json!(5_000_i64)),
        ("logs.list.v1", "trace_id", json!(tid)),
    ] {
        ensure!(
            recorded
                .iter()
                .any(|entry| entry.0 == op && entry.1.get(key) == Some(&val)),
            "missing {op}.{key}"
        );
    }
    Ok(())
}

#[tokio::test]
/// Prove that missing filters, invalid filter fields, broken `search` ranking,
/// or red-herring diagnoses fail closed immediately.
///
/// # Errors
/// Returns setup, transport, JSON, or failed assertion errors.
///
/// # Panics
/// Panics if the Tokio runtime cannot start.
async fn synthetic_incident_eval_rejects_noise_and_filtering_regressions() -> TestResult<()> {
    let server = EvalServer::start(Arc::new(build_dataset())).await?;
    let truth = PLANTED.first().ok_or("missing planted checkout incident")?;
    let (st, _, unfiltered) = server
        .mcp_call("issues_list", json!({"limit": 10_u32}))
        .await?;
    ensure_eq!(st, StatusCode::OK);
    let top = unfiltered
        .pointer("/data/issues/0/id")
        .and_then(Value::as_str)
        .unwrap_or_default();
    ensure_eq!(top, RETRY_STORM_ISSUE_ID);
    let wrong = Diagnosis {
        issue_id: top.to_owned(),
        ..Diagnosis::default()
    };
    let exact = Diagnosis {
        issue_id: truth.issue_id.to_owned(),
        trace_id: truth.trace_id.to_owned(),
        failing_span_id: truth.failing_span_id.to_owned(),
        failing_service: truth.failing_service.to_owned(),
        culprit_release: truth.culprit_release.to_owned(),
        root_cause_log_id: truth.root_cause_log_id.to_owned(),
    };
    ensure_eq!(grade(truth, &wrong, 2, Some(MAX_MCP_READS)).len(), 6);
    ensure_eq!(
        grade(
            truth,
            &exact,
            MAX_MCP_READS.saturating_add(1),
            Some(MAX_MCP_READS)
        )
        .len(),
        1
    );
    server.clear_recorded();
    let (bad_st, _, inv) = server.mcp_call("issues_list", json!({"project_id": TARGET_PROJECT_ID, "environment": PROD_ENV, "bogus_filter": "checkout-api"})).await?;
    ensure_eq!(bad_st, StatusCode::OK);
    ensure_eq!(inv.pointer("/error/code"), Some(&json!("invalid_input")));
    ensure_eq!(
        inv.pointer("/error/fields/0/field"),
        Some(&json!("/bogus_filter"))
    );
    ensure_eq!(server.recorded().len(), 0);
    for (q, op) in [
        ("issues list", "issues.list.v8"),
        ("traces list", "traces.list.v1"),
        ("logs list", "logs.list.v1"),
        ("releases list", "releases.list.v1"),
    ] {
        let (code, _, res) = server.mcp_call("search", json!({"query": q})).await?;
        ensure_eq!(code, StatusCode::OK);
        ensure!(
            res.pointer("/data/operations/0/id") == Some(&json!(op)),
            "search `{q}` missed {op}"
        );
    }
    let (_, _, empty) = server
        .mcp_call("search", json!({"query": "nonexistent_signal_filter"}))
        .await?;
    ensure_eq!(empty.pointer("/data/operations"), Some(&json!([])));
    Ok(())
}
