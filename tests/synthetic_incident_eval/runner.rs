//! Synthetic-incident investigation runner, naive direct baseline, and grader.

use axum::http::StatusCode;
use serde_json::{Value, json};

use crate::{
    TestResult,
    backend::EvalServer,
    checks::{ensure, ensure_eq},
    dataset::{IncidentTruth, PLANTED, PROD_ENV, TARGET_PROJECT_ID, i64_at, p_str, rows, u64_at},
};

pub const MAX_MCP_READS: usize = 4;

#[derive(Default, Eq, PartialEq)]
pub struct Diagnosis {
    pub issue_id: String,
    pub trace_id: String,
    pub failing_span_id: String,
    pub failing_service: String,
    pub culprit_release: String,
    pub root_cause_log_id: String,
}

pub struct StrategySummary {
    pub passed: usize,
    pub total: usize,
    pub pass_rate_bps: usize,
    pub reads_p99: usize,
    pub reads_max: usize,
    pub total_bytes: usize,
}

pub struct EvalReport {
    pub dataset_counts: (usize, usize, usize, usize, usize),
    pub mcp: StrategySummary,
    pub naive_capped: StrategySummary,
    pub naive_exhaustive: StrategySummary,
    pub mcp_failures: Vec<String>,
    pub json: Value,
}

struct Meter<'srv> {
    server: &'srv EvalServer,
    direct: bool,
    reads: usize,
    bytes: usize,
}

impl<'srv> Meter<'srv> {
    const fn new(server: &'srv EvalServer, direct: bool) -> Self {
        Self {
            server,
            direct,
            reads: 0,
            bytes: 0,
        }
    }

    /// # Errors
    /// Propagates MCP errors or fails on error envelopes or missing provenance.
    async fn mcp(&mut self, tool: &str, args: Value) -> TestResult<Value> {
        let (st, n, body) = self.server.mcp_call(tool, args).await?;
        self.reads = self.reads.saturating_add(1);
        self.bytes = self.bytes.saturating_add(n);
        ensure_eq!(st, StatusCode::OK);
        ensure!(
            body.get("error") == Some(&Value::Null),
            "MCP tool {tool} failed: {body}"
        );
        let sha_ok = body
            .pointer("/provenance/definition_sha256")
            .and_then(Value::as_str)
            .is_some_and(|s| s.len() == 64);
        ensure!(sha_ok, "missing provenance on {tool}");
        Ok(body.get("data").cloned().unwrap_or(Value::Null))
    }

    /// # Errors
    /// Propagates direct operation or JSON serialization errors.
    fn direct(&mut self, op: &str, input: &Value) -> TestResult<Value> {
        let (n, data) = self.server.direct_execute(op, input)?;
        self.reads = self.reads.saturating_add(1);
        self.bytes = self.bytes.saturating_add(n);
        Ok(data)
    }

    /// # Errors
    /// Propagates MCP or direct operation execution errors.
    async fn call(&mut self, tool: &str, op: &str, input: Value) -> TestResult<Value> {
        if self.direct {
            self.direct(op, &input)
        } else {
            self.mcp(tool, input).await
        }
    }

    /// # Errors
    /// Propagates MCP or direct operation execution errors.
    async fn follow_issue(&mut self, id: &str) -> TestResult<Diagnosis> {
        if id.is_empty() {
            return Ok(Diagnosis::default());
        }
        let d = self
            .call(
                "issues_investigate",
                "issues.investigate.v18",
                json!({"issue_id": id}),
            )
            .await?;
        self.follow_trace(p_str(&d, "/correlations/trace/trace_id"))
            .await
    }

    /// # Errors
    /// Propagates MCP or direct operation execution errors.
    async fn follow_release(&mut self, row: &Value) -> TestResult<Diagnosis> {
        let rel = p_str(row, "/release");
        if rel.is_empty() {
            return Ok(Diagnosis::default());
        }
        let r = self.call("releases_investigate", "releases.investigate.v5", json!({"project_id": p_str(row, "/project_id"), "environment": p_str(row, "/environment"), "service_name": p_str(row, "/service_name"), "release": rel})).await?;
        self.follow_trace(p_str(&r, "/signals/traces/items/0/trace_id"))
            .await
    }

    /// # Errors
    /// Propagates MCP or direct operation execution errors.
    async fn follow_trace(&mut self, tid: &str) -> TestResult<Diagnosis> {
        if tid.is_empty() {
            return Ok(Diagnosis::default());
        }
        let t = self
            .call(
                "traces_investigate",
                "traces.investigate.v3",
                json!({"trace_id": tid, "project_id": TARGET_PROJECT_ID, "environment": PROD_ENV}),
            )
            .await?;
        Ok(from_trace(&t, tid.to_owned()))
    }

    fn finish(self, t: &IncidentTruth, diag: &Diagnosis, cap: Option<usize>) -> Run {
        Run(self.reads, self.bytes, grade(t, diag, self.reads, cap))
    }
}

fn page_input(op: &str, cap: u32, cur: &Value) -> Value {
    if cur.is_null() {
        return json!({"limit": cap});
    }
    match op {
        "traces.list.v1" => {
            json!({"limit": cap, "cursor_trace_id": cur.get("trace_id"), "cursor_time": cur.get("time")})
        }
        "releases.list.v1" => {
            json!({"limit": cap, "cursor_release": cur.get("release"), "cursor_time": cur.get("time"), "cursor_project_id": cur.get("project_id"), "cursor_environment": cur.get("environment"), "cursor_service_name": cur.get("service_name")})
        }
        _ => json!({"limit": cap, "cursor_id": cur.get("id"), "cursor_time": cur.get("time")}),
    }
}

/// # Errors
/// Propagates direct operation or JSON serialization errors.
fn scan_direct<F>(
    meter: &mut Meter<'_>,
    op: &str,
    key: &str,
    cap: u32,
    pred: F,
) -> TestResult<Value>
where
    F: Fn(&Value) -> bool,
{
    let mut cur = Value::Null;
    loop {
        let page = meter.direct(op, &page_input(op, cap, &cur))?;
        if let Some(hit) = rows(&page, key).iter().find(|r| pred(r)) {
            return Ok(hit.clone());
        }
        cur = page.get("next_cursor").cloned().unwrap_or(Value::Null);
        if cur.is_null() {
            return Ok(Value::Null);
        }
    }
}

struct Run(usize, usize, Vec<String>);

fn tokens(bytes: usize) -> usize {
    bytes.saturating_add(3).checked_div(4).unwrap_or(0)
}

#[must_use]
pub fn grade(t: &IncidentTruth, d: &Diagnosis, reads: usize, cap: Option<usize>) -> Vec<String> {
    let checks = [
        ("issue_id", d.issue_id.as_str(), t.issue_id),
        ("trace_id", d.trace_id.as_str(), t.trace_id),
        ("failing_span_id", &d.failing_span_id, t.failing_span_id),
        ("failing_service", &d.failing_service, t.failing_service),
        ("culprit_release", &d.culprit_release, t.culprit_release),
        (
            "root_cause_log_id",
            &d.root_cause_log_id,
            t.root_cause_log_id,
        ),
    ];
    let mut out = Vec::new();
    for (k, actual, expected) in checks {
        if actual != expected {
            out.push(format!("{k}: expected '{expected}', got '{actual}'"));
        }
    }
    if let Some(lim) = cap
        && reads > lim
    {
        out.push(format!("reads: {reads} exceeded limit {lim}"));
    }
    out
}

/// # Errors
/// Propagates MCP transport, HTTP client, or JSON decoding errors.
pub async fn run_full_eval(server: &EvalServer) -> TestResult<EvalReport> {
    let (mut mcp_v, mut cap_v, mut exh_v) = (Vec::new(), Vec::new(), Vec::new());
    let (mut mcp_failures, mut rows_json) = (Vec::new(), Vec::new());
    for t in &PLANTED {
        let (mode, a, b, c) = run_scenario(server, t).await?;
        if !a.2.is_empty() {
            mcp_failures.push(format!("{}: {}", t.id, a.2.join("; ")));
        }
        rows_json.push(json!({"id": t.id, "mcp_mode": mode, "mcp": run_json(&a), "naive_capped": run_json(&b), "naive_exhaustive": run_json(&c)}));
        mcp_v.push(a);
        cap_v.push(b);
        exh_v.push(c);
    }
    let (mcp, naive_capped, naive_exhaustive) =
        (summarize(&mcp_v), summarize(&cap_v), summarize(&exh_v));
    let counts = server.counts();
    let json = json!({"dataset_counts": {"issues": counts.0, "traces": counts.1, "spans": counts.2, "logs": counts.3, "releases": counts.4}, "scenarios": rows_json, "mcp": sum_json(&mcp), "naive_capped": sum_json(&naive_capped), "naive_exhaustive": sum_json(&naive_exhaustive)});
    Ok(EvalReport {
        dataset_counts: counts,
        mcp,
        naive_capped,
        naive_exhaustive,
        mcp_failures,
        json,
    })
}

fn run_json(r: &Run) -> Value {
    json!({"reads": r.0, "response_bytes": r.1, "estimated_tokens": tokens(r.1), "passed": r.2.is_empty(), "failures": r.2})
}

fn sum_json(s: &StrategySummary) -> Value {
    json!({"passed": s.passed, "total": s.total, "pass_rate_bps": s.pass_rate_bps, "reads_p99": s.reads_p99, "reads_max": s.reads_max, "total_response_bytes": s.total_bytes, "total_estimated_tokens": tokens(s.total_bytes)})
}

fn summarize(runs: &[Run]) -> StrategySummary {
    let (total, passed) = (runs.len(), runs.iter().filter(|r| r.2.is_empty()).count());
    let mut reads: Vec<usize> = runs.iter().map(|r| r.0).collect();
    reads.sort_unstable();
    let rank = reads
        .len()
        .saturating_mul(99)
        .saturating_add(99)
        .checked_div(100)
        .unwrap_or(1)
        .max(1);
    let total_bytes: usize = runs.iter().map(|r| r.1).sum();
    StrategySummary {
        passed,
        total,
        pass_rate_bps: passed
            .saturating_mul(10_000)
            .checked_div(total)
            .unwrap_or(0),
        reads_p99: reads
            .get(rank.saturating_sub(1))
            .copied()
            .unwrap_or_default(),
        reads_max: reads.last().copied().unwrap_or_default(),
        total_bytes,
    }
}

/// # Errors
/// Propagates MCP or direct operation execution errors.
async fn run_scenario(
    server: &EvalServer,
    t: &IncidentTruth,
) -> TestResult<(&'static str, Run, Run, Run)> {
    let (mut mcp_m, mut cap_m, mut exh_m) = (
        Meter::new(server, false),
        Meter::new(server, true),
        Meter::new(server, true),
    );
    let (mode, mcp_d, cap_d, exh_d) = match t.id {
        "checkout_502_db_lock_timeout" => {
            let p1 = mcp_m.mcp("issues_list", json!({"project_id": TARGET_PROJECT_ID, "environment": PROD_ENV, "service_name": t.entry_service, "status": "unresolved", "priority": "high", "limit": 10_u32})).await?;
            let p2 = cap_m.direct("issues.list.v8", &json!({"limit": 50_u32}))?;
            let top = rows(&p2, "issues")
                .iter()
                .filter(|r| eq(r, "status", "unresolved"))
                .max_by_key(|r| i64_at(r, "/occurrence_count"))
                .map_or("", |r| p_str(r, "/id"));
            let p3 = scan_direct(&mut exh_m, "issues.list.v8", "issues", 25, |x| {
                eq(x, "status", "unresolved")
                    && eq(x, "priority", "high")
                    && eq(x, "project_id", TARGET_PROJECT_ID)
                    && p_str(x, "/title").contains("502")
            })?;
            (
                "operation_tools",
                mcp_m.follow_issue(p_str(&p1, "/issues/0/id")).await?,
                cap_m.follow_issue(top).await?,
                exh_m.follow_issue(p_str(&p3, "/id")).await?,
            )
        }
        "billing_release_regression" => {
            let p1 = mcp_m.mcp("releases_list", json!({"project_id": TARGET_PROJECT_ID, "environment": PROD_ENV, "service_name": t.entry_service, "limit": 10_u32})).await?;
            let r1 = rows(&p1, "releases")
                .iter()
                .max_by_key(|x| u64_at(x, "/trace_health/error_rate_basis_points"))
                .map_or(Value::Null, Clone::clone);
            let p2 = cap_m.direct("releases.list.v1", &json!({"limit": 50_u32}))?;
            let r2 = rows(&p2, "releases")
                .iter()
                .find(|x| u64_at(x, "/trace_health/error_trace_count") > 0)
                .map_or(Value::Null, Clone::clone);
            let r3 = scan_direct(&mut exh_m, "releases.list.v1", "releases", 5, |x| {
                eq(x, "service_name", "billing-worker")
                    && eq(x, "environment", PROD_ENV)
                    && u64_at(x, "/trace_health/error_trace_count") > 0
            })?;
            (
                "operation_tools",
                mcp_m.follow_release(&r1).await?,
                cap_m.follow_release(&r2).await?,
                exh_m.follow_release(&r3).await?,
            )
        }
        "auth_jwks_timeout_cascade" => {
            let d1 = run_auth_mcp(&mut mcp_m, t.entry_service).await?;
            let p2 = cap_m.direct("traces.list.v1", &json!({"limit": 50_u32}))?;
            let t2 = rows(&p2, "traces")
                .iter()
                .find(|x| u64_at(x, "/error_span_count") > 0)
                .map_or("", |x| p_str(x, "/trace_id"));
            let r3 = scan_direct(&mut exh_m, "traces.list.v1", "traces", 50, |x| {
                eq(x, "root_service_name", "auth-gateway")
                    && u64_at(x, "/error_span_count") > 0
                    && i64_at(x, "/duration_ms") >= 5_000
            })?;
            let tid = p_str(&r3, "/trace_id").to_owned();
            let mut d3 = exh_m.follow_trace(&tid).await?;
            let log = scan_direct(&mut exh_m, "logs.list.v1", "logs", 100, |x| {
                eq(x, "trace_id", &tid) && eq(x, "severity", "error")
            })?;
            d3.root_cause_log_id = p_str(&log, "/id").to_owned();
            ("search_and_execute", d1, cap_m.follow_trace(t2).await?, d3)
        }
        other => return Err(format!("unknown scenario id: {other}").into()),
    };
    Ok((
        mode,
        mcp_m.finish(t, &mcp_d, Some(MAX_MCP_READS)),
        cap_m.finish(t, &cap_d, Some(MAX_MCP_READS)),
        exh_m.finish(t, &exh_d, None),
    ))
}

/// # Errors
/// Propagates MCP `search` / `execute` errors.
async fn run_auth_mcp(m: &mut Meter<'_>, svc: &str) -> TestResult<Diagnosis> {
    let f = m.mcp("search", json!({"query": "traces list"})).await?;
    let l = m.mcp("execute", json!({"operation": p_str(&f, "/operations/0/id"), "input": {"project_id": TARGET_PROJECT_ID, "environment": PROD_ENV, "service_name": svc, "status": "error", "min_duration_ms": 5_000_i64, "limit": 10_u32}})).await?;
    let tid = p_str(&l, "/traces/0/trace_id").to_owned();
    let d = m.mcp("execute", json!({"operation": "traces.investigate.v3", "input": {"trace_id": tid, "project_id": TARGET_PROJECT_ID, "environment": PROD_ENV}})).await?;
    let logs = m.mcp("execute", json!({"operation": "logs.list.v1", "input": {"project_id": TARGET_PROJECT_ID, "trace_id": tid, "severity": "error", "limit": 10_u32}})).await?;
    let mut diag = from_trace(&d, tid);
    let log_id = p_str(&logs, "/logs/0/id");
    if !log_id.is_empty() {
        diag.root_cause_log_id = log_id.to_owned();
    }
    Ok(diag)
}

fn from_trace(t: &Value, trace_id: String) -> Diagnosis {
    Diagnosis {
        issue_id: p_str(t, "/correlations/issues/items/0/issue_id").to_owned(),
        trace_id,
        culprit_release: p_str(t, "/subject/releases/0").to_owned(),
        failing_span_id: p_str(t, "/analysis/first_error_span/span_id").to_owned(),
        failing_service: p_str(t, "/analysis/first_error_span/service_name").to_owned(),
        root_cause_log_id: p_str(t, "/correlations/logs/items/0/id").to_owned(),
    }
}

fn eq(v: &Value, k: &str, e: &str) -> bool {
    v.get(k).and_then(Value::as_str) == Some(e)
}
