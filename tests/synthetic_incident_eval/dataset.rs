//! Deterministic synthetic telemetry store and schema-valid API builders.

use serde_json::{Value, json};

pub const TARGET_PROJECT_ID: &str = "11111111-1111-4111-8111-111111111111";
const NOISE_PROJECT_ID: &str = "11111111-1111-4111-8111-111111111199";
pub const RETRY_STORM_ISSUE_ID: &str = "22222222-2222-4222-8222-222222229001";
const RETRY_TRACE: &str = "10000000000000000000000000000001";
const RETRY_SPAN: &str = "f000000100000005";
pub const PROD_ENV: &str = "production";
const STAGING_ENV: &str = "staging";
const NOISE_SVC: [&str; 6] = [
    "catalog-api",
    "search-worker",
    "email-relay",
    "inventory-sync",
    "session-cleaner",
    "webhook-dispatcher",
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IncidentTruth {
    pub id: &'static str,
    pub entry_service: &'static str,
    pub issue_id: &'static str,
    pub trace_id: &'static str,
    pub failing_span_id: &'static str,
    pub failing_service: &'static str,
    pub culprit_release: &'static str,
    pub root_cause_log_id: &'static str,
    pub msg: &'static str,
    pub leaf_name: &'static str,
    pub leaf_op: &'static str,
    pub ms: i64,
    pub bps: u16,
}

pub const PLANTED: [IncidentTruth; 3] = [
    IncidentTruth {
        id: "checkout_502_db_lock_timeout",
        entry_service: "checkout-api",
        issue_id: "22222222-2222-4222-8222-222222220001",
        trace_id: "4bf92f3577b34da6a3ce929d0e0e4736",
        failing_span_id: "a100000000000003",
        failing_service: "payments-db",
        culprit_release: "checkout-api@2026.10.4",
        root_cause_log_id: "44444444-4444-4444-8444-444444440001",
        msg: "HTTP 502: connection pool exhausted waiting for ledger_locks row lock after 5000ms",
        leaf_name: "SELECT ledger_locks FOR UPDATE",
        leaf_op: "db.query",
        ms: 5_140,
        bps: 1_716,
    },
    IncidentTruth {
        id: "billing_release_regression",
        entry_service: "billing-worker",
        issue_id: "22222222-2222-4222-8222-222222220002",
        trace_id: "7c1d9e4051ab4f82b0c3198e77f2a104",
        failing_span_id: "b200000000000002",
        failing_service: "billing-worker",
        culprit_release: "billing-worker@2026.10.5",
        root_cause_log_id: "44444444-4444-4444-8444-444444440002",
        msg: "Decimal overflow while computing tax line for enterprise invoice",
        leaf_name: "invoice.tax_engine.compute",
        leaf_op: "job.step",
        ms: 720,
        bps: 3_850,
    },
    IncidentTruth {
        id: "auth_jwks_timeout_cascade",
        entry_service: "auth-gateway",
        issue_id: "22222222-2222-4222-8222-222222220003",
        trace_id: "9e3a8b12c4d546f7a8b9c0d1e2f30415",
        failing_span_id: "c300000000000003",
        failing_service: "token-verifier",
        culprit_release: "auth-gateway@2026.10.6",
        root_cause_log_id: "44444444-4444-4444-8444-444444440003",
        msg: "Upstream JWKS endpoint timeout after 8210ms on key rotation refresh",
        leaf_name: "GET /.well-known/jwks.json",
        leaf_op: "http.client",
        ms: 8_340,
        bps: 293,
    },
];

pub struct TelemetryDataset {
    issues: Vec<(u32, &'static str, &'static str, Value)>,
    traces: Vec<(u32, u32, Value)>,
    logs: Vec<(u32, Value)>,
    releases: Vec<(u32, Value)>,
}

fn ts(off: u32) -> String {
    let m = off.checked_div(60).unwrap_or(0);
    let h = 10_u32.saturating_add(m.checked_div(60).unwrap_or(0));
    format!(
        "2026-10-15T{h:02}:{:02}:{:02}Z",
        m.checked_rem(60).unwrap_or(0),
        off.checked_rem(60).unwrap_or(0)
    )
}
fn uuid(p: &str, i: u32) -> String {
    format!("{p}-{i:012}")
}
fn noise_svc(i: u32) -> &'static str {
    NOISE_SVC
        .get(usize::try_from(i.checked_rem(6).unwrap_or(0)).unwrap_or(0))
        .copied()
        .unwrap_or("catalog-api")
}
fn p_seen(idx: usize) -> u32 {
    1_850_u32.saturating_sub(u32::try_from(idx).unwrap_or(0).saturating_mul(10))
}
fn by_issue(id: &str) -> Option<&'static IncidentTruth> {
    PLANTED.iter().find(|p| p.issue_id == id)
}
fn by_trace(tid: &str) -> Option<&'static IncidentTruth> {
    PLANTED.iter().find(|p| p.trace_id == tid)
}
fn issue_rel(id: &str, svc: &str) -> String {
    by_issue(id).map_or_else(
        || format!("{svc}@2026.10.2"),
        |p| p.culprit_release.to_owned(),
    )
}

#[must_use]
pub fn build_dataset() -> TelemetryDataset {
    let (mut issues, mut traces, mut logs, mut releases) =
        (seed_issues(), seed_traces(), seed_logs(), seed_releases());
    issues.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| s(&a.3, "id").cmp(s(&b.3, "id"))));
    traces.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| s(&a.2, "trace_id").cmp(s(&b.2, "trace_id")))
    });
    logs.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| s(&a.1, "id").cmp(s(&b.1, "id"))));
    releases.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| s(&a.1, "release").cmp(s(&b.1, "release")))
    });
    TelemetryDataset {
        issues,
        traces,
        logs,
        releases,
    }
}

fn seed_issues() -> Vec<(u32, &'static str, &'static str, Value)> {
    let mut out = vec![(
        7_199,
        PROD_ENV,
        "webhook-dispatcher",
        json!({"id": RETRY_STORM_ISSUE_ID, "project_id": TARGET_PROJECT_ID, "title": "Partner webhook delivery timeout, retrying", "severity": "warning", "status": "unresolved", "priority": "medium", "occurrence_count": 14_820_i64, "last_seen_at": ts(7_199), "next_action": {"code": "investigate_issue", "target": "issue_investigation"}}),
    )];
    for (idx, p) in PLANTED.iter().enumerate() {
        let seen = p_seen(idx);
        out.push((seen, PROD_ENV, p.entry_service, json!({"id": p.issue_id, "project_id": TARGET_PROJECT_ID, "title": p.msg, "severity": "error", "status": "unresolved", "priority": "high", "occurrence_count": i64::from(p.bps), "last_seen_at": ts(seen), "next_action": {"code": "investigate_issue", "target": "issue_investigation"}})));
    }
    for i in 1_u32..=71_u32 {
        let done_st = if i.checked_rem(2) == Some(0) {
            "resolved"
        } else {
            "archived"
        };
        let bg_pri = if i.checked_rem(3) == Some(0) {
            "medium"
        } else {
            "low"
        };
        let (env, svc, pri, sev, st) = match i {
            1..=12 => (STAGING_ENV, "checkout-api", "high", "error", "unresolved"),
            56..=71 => (PROD_ENV, "checkout-api", "high", "error", done_st),
            _ => (PROD_ENV, noise_svc(i), bg_pri, "warning", "unresolved"),
        };
        let proj = if (13..=22).contains(&i) {
            NOISE_PROJECT_ID
        } else {
            TARGET_PROJECT_ID
        };
        let seen = 2_000_u32.saturating_add(i.saturating_mul(65));
        out.push((seen, env, svc, json!({"id": uuid("22222222-2222-4222-8222", 1_000_u32.saturating_add(i)), "project_id": proj, "title": format!("Noise issue #{i} on {svc}"), "severity": sev, "status": st, "priority": pri, "occurrence_count": i64::from(i.saturating_mul(17).saturating_add(50)), "last_seen_at": ts(seen), "next_action": {"code": "investigate_issue", "target": "issue_investigation"}})));
    }
    out
}

fn seed_traces() -> Vec<(u32, u32, Value)> {
    let mut out = Vec::with_capacity(323);
    for (idx, p) in PLANTED.iter().enumerate() {
        let svcs: Vec<&str> = if p.entry_service == p.failing_service {
            vec![p.entry_service]
        } else {
            vec![p.entry_service, p.failing_service]
        };
        let seen = p_seen(idx);
        out.push((seen, u32::try_from(idx.saturating_add(1)).unwrap_or(1), json!({"trace_id": p.trace_id, "project_ids": [TARGET_PROJECT_ID], "environments": [PROD_ENV], "releases": [p.culprit_release], "services": svcs, "service_count": svcs.len(), "root_service_name": p.entry_service, "root_span_name": format!("POST /v1/{}", p.entry_service), "root_operation": "http.server", "started_at": ts(seen), "duration_ms": p.ms, "span_count": 5_u32, "error_span_count": 2_u64, "next_action": {"code": "inspect_trace", "target": "trace_summary"}})));
    }
    for i in 1_u32..=320_u32 {
        let low = i64::from(i.checked_rem(90).unwrap_or(10).saturating_add(12));
        let w_ms = i64::from(i.saturating_mul(7).saturating_add(120));
        let slow_ok = i64::from(i.saturating_mul(35).saturating_add(2_000));
        let (svc, ms, errs, env) = match i {
            1..=40 => ("webhook-dispatcher", w_ms, 1_u64, PROD_ENV),
            41..=60 => ("auth-gateway", i64::from(i.saturating_add(15)), 1, PROD_ENV),
            61..=100 => ("auth-gateway", slow_ok, 0, PROD_ENV),
            101..=120 => ("checkout-api", 6_100, 1, STAGING_ENV),
            _ => (noise_svc(i), low, 0, PROD_ENV),
        };
        let seen = if i <= 40 {
            7_190_u32.saturating_sub(i)
        } else {
            2_100_u32.saturating_add(i.saturating_mul(15))
        };
        out.push((seen, 100_u32.saturating_add(i), json!({"trace_id": format!("100000000000000000000000{i:08x}"), "project_ids": [TARGET_PROJECT_ID], "environments": [env], "releases": [format!("{svc}@2026.10.2")], "services": [svc], "service_count": 1_usize, "root_service_name": svc, "root_span_name": format!("GET /v1/{svc}/health"), "root_operation": "http.server", "started_at": ts(seen), "duration_ms": ms, "span_count": 5_u32, "error_span_count": errs, "next_action": {"code": "inspect_trace", "target": "trace_summary"}})));
    }
    out
}

fn seed_logs() -> Vec<(u32, Value)> {
    let mut out = Vec::with_capacity(1_619);
    for (idx, p) in PLANTED.iter().enumerate() {
        let seen = p_seen(idx);
        out.push((seen, json!({"id": p.root_cause_log_id, "project_id": TARGET_PROJECT_ID, "environment": PROD_ENV, "service_name": p.failing_service, "release": p.culprit_release, "level": "error", "severity": "error", "source": "sdk", "sdk_name": "logbrew-rust", "sdk_version": "0.9.0", "message": p.msg, "occurred_at": ts(seen), "trace_id": p.trace_id, "span_id": p.failing_span_id, "attributes": {"component": p.failing_service}, "next_action": {"code": "inspect_trace", "target": "trace_summary"}})));
    }
    for i in 1_u32..=1_616_u32 {
        let retry = i <= 160;
        let bg_sev = if i.checked_rem(5) == Some(0) {
            "warn"
        } else {
            "info"
        };
        let (svc, env, sev) = match i {
            1..=160 => ("webhook-dispatcher", PROD_ENV, "error"),
            161..=210 => ("auth-gateway", STAGING_ENV, "error"),
            _ => (noise_svc(i), PROD_ENV, bg_sev),
        };
        let seen = if retry {
            7_190_u32.saturating_sub(i)
        } else {
            2_000_u32.saturating_add(i.saturating_mul(3))
        };
        let msg = if retry {
            format!("webhook retry attempt {i}")
        } else {
            format!("background log #{i} for {svc}")
        };
        out.push((seen, json!({"id": uuid("44444444-4444-4444-8444", 1_000_u32.saturating_add(i)), "project_id": TARGET_PROJECT_ID, "environment": env, "service_name": svc, "release": format!("{svc}@2026.10.2"), "level": sev, "severity": sev, "source": "sdk", "sdk_name": "logbrew-rust", "sdk_version": "0.9.0", "message": msg, "occurred_at": ts(seen), "trace_id": retry.then_some(RETRY_TRACE), "span_id": retry.then_some(RETRY_SPAN), "attributes": {"component": svc}, "next_action": {"code": "inspect_trace", "target": "trace_summary"}})));
    }
    out
}

fn mk_rel(env: &str, svc: &str, rel: &str, bps: u16, seen: u32) -> (u32, Value) {
    let err = u64::from(bps);
    let iss = i64::from(bps > 0);
    let st = if bps > 0 {
        "errors_observed"
    } else {
        "no_errors_observed"
    };
    (
        seen,
        json!({"project_id": TARGET_PROJECT_ID, "environment": env, "service_name": svc, "release": rel, "issue_count": iss, "log_count": 500_i64, "trace_span_count": 50_000_i64, "action_count": 0_i64, "metric_count": 0_i64, "first_seen_at": ts(seen.saturating_sub(600)), "last_seen_at": ts(seen), "trace_health": {"status": st, "trace_count": 10_000_u64, "error_trace_count": err, "error_rate_basis_points": bps}, "next_action": {"code": "inspect_release_issues", "target": "telemetry_issues"}}),
    )
}

fn seed_releases() -> Vec<(u32, Value)> {
    let stg = "billing-worker@2026.10.6-rc1";
    let mut out = vec![mk_rel(STAGING_ENV, "billing-worker", stg, 3_333, 7_180)];
    for (idx, p) in PLANTED.iter().enumerate() {
        let seen = p_seen(idx);
        let prev = format!("{}@2026.10.3", p.entry_service);
        out.push(mk_rel(
            PROD_ENV,
            p.entry_service,
            p.culprit_release,
            p.bps,
            seen,
        ));
        out.push(mk_rel(
            PROD_ENV,
            p.entry_service,
            &prev,
            0,
            seen.saturating_sub(700),
        ));
    }
    for (i, svc) in NOISE_SVC.into_iter().enumerate() {
        let r = svc == "webhook-dispatcher";
        let offset = u32::try_from(i).unwrap_or(0).saturating_mul(60);
        let seen = if r {
            7_199
        } else {
            7_100_u32.saturating_sub(offset)
        };
        let (r2, r3) = (format!("{svc}@2026.10.2"), format!("{svc}@2026.10.3"));
        out.push(mk_rel(PROD_ENV, svc, &r2, if r { 42 } else { 0 }, seen));
        if i < 2 {
            out.push(mk_rel(PROD_ENV, svc, &r3, 0, seen.saturating_add(50)));
        }
    }
    out
}

impl TelemetryDataset {
    #[must_use]
    pub const fn counts(&self) -> (usize, usize, usize, usize, usize) {
        (
            self.issues.len(),
            self.traces.len(),
            self.traces.len().saturating_mul(5),
            self.logs.len(),
            self.releases.len(),
        )
    }

    /// Dispatch a versioned `LogBrew` API operation against the seeded dataset.
    ///
    /// # Errors
    /// Returns an error when an unknown operation or missing subject is requested.
    pub fn execute_operation(&self, op: &str, input: &Value) -> Result<Value, String> {
        match op {
            "issues.list.v8" => Ok(self.issues_list(input)),
            "issues.investigate.v18" => self.issues_investigate(input),
            "traces.list.v1" => Ok(self.traces_list(input)),
            "traces.investigate.v3" => self.traces_investigate(input),
            "logs.list.v1" => Ok(self.logs_list(input)),
            "releases.list.v1" => Ok(self.releases_list(input)),
            "releases.investigate.v5" => self.releases_investigate(input),
            other => Err(format!("unsupported operation: {other}")),
        }
    }

    fn issues_list(&self, input: &Value) -> Value {
        let list: Vec<&Value> = self
            .issues
            .iter()
            .filter(|i| {
                match_row(
                    input,
                    &i.3,
                    &["project_id", "status", "priority", "severity"],
                ) && opt_eq(input, "environment", i.1)
                    && opt_eq(input, "service_name", i.2)
                    && opt_eq(input, "release", &issue_rel(s(&i.3, "id"), i.2))
            })
            .map(|i| &i.3)
            .collect();
        let (rows_out, tail) = paginate(&list, input, "cursor_id", "id");
        json!({"issues": rows_out, "next_cursor": tail.map_or(Value::Null, |r| json!({"id": r.get("id"), "time": r.get("last_seen_at")}))})
    }

    /// # Errors
    /// Returns an error if `issue_id` is absent or unknown.
    fn issues_investigate(&self, input: &Value) -> Result<Value, String> {
        let id = field(input, "issue_id").ok_or_else(|| "missing issue_id".to_owned())?;
        let i = self
            .issues
            .iter()
            .find(|r| s(&r.3, "id") == id)
            .ok_or_else(|| format!("issue not found: {id}"))?;
        let rel = issue_rel(id, i.2);
        let tid = by_issue(id)
            .map(|p| p.trace_id)
            .or_else(|| (id == RETRY_STORM_ISSUE_ID).then_some(RETRY_TRACE));
        let trace = tid.and_then(|t_id| self.traces.iter().find(|t| s(&t.2, "trace_id") == t_id));
        let logs: Vec<Value> = self.logs.iter().filter(|row| tid.is_some() && field(&row.1, "trace_id") == tid).take(5).map(|row| json!({"id": row.1.get("id"), "occurred_at": row.1.get("occurred_at"), "service_name": row.1.get("service_name"), "severity": row.1.get("severity"), "source": "sdk", "message": row.1.get("message"), "span_id": row.1.get("span_id")})).collect();
        let (first, last, msg) = (
            ts(i.0.saturating_sub(600)),
            s(&i.3, "last_seen_at"),
            s(&i.3, "title"),
        );
        let t_blk = trace.map_or_else(|| json!({"status": "not_linked", "trace_id": Value::Null, "summary": Value::Null, "truncated": false}), trace_summary);
        Ok(json!({
            "schema_version": 18_u8,
            "subject": {"kind": "issue", "id": id, "project_id": i.3.get("project_id"), "fingerprint": format!("fp-{id}"), "title": msg, "message": msg, "severity": i.3.get("severity"), "status": i.3.get("status"), "occurrence_count": i.3.get("occurrence_count"), "first_seen_at": first, "last_seen_at": last},
            "event": {"id": uuid("55555555-5555-4555-8555", 1), "occurred_at": last, "sdk": {"name": "logbrew-rust", "version": "0.9.0"}, "exception": {"type": "RuntimeFailure"}, "stack_frames": [{"index": 0_u32, "file": format!("src/{}/handler.rs", i.2), "function": "handle_request", "module": i.2, "line": 142_u32, "column": 12_u32, "in_app": true, "source": "captured"}], "breadcrumbs": [{"category": "http", "timestamp": last}], "breadcrumbs_truncated": false, "context": {"schema_version": 1_u8, "resource": Value::Null, "session": Value::Null, "subject": Value::Null, "trace": Value::Null, "tags": {"environment": i.1, "release": rel}}},
            "cause": {"status": "evidence_only", "provenance": "backend_observed", "summary": msg, "signals": ["error_trace_span", "error_log"]},
            "fix": {"status": "observed_application_frame", "provenance": "backend_observed", "location": {"file": format!("src/{}/handler.rs", i.2), "function": "handle_request", "module": i.2, "component": i.2, "line": 142_u32, "column": 12_u32, "in_app": true}},
            "impact": {"occurrence_count": i.3.get("occurrence_count"), "first_seen_at": first, "last_seen_at": last, "affected_users": 84_u64, "reported": Value::Null, "user_impact": {"status": "complete", "known_affected_users": 84_u64, "count_method": "approximate_distinct", "coverage": Value::Null, "limitations": ["approximate_distinct_count"]}},
            "correlations": {"release": {"environment": i.1, "release": rel, "service_name": i.2}, "trace": t_blk, "logs": {"status": avail(!logs.is_empty(), "not_linked"), "items": logs, "truncated": false}, "actions": {"status": "not_linked", "items": [], "truncated": false}, "metrics": {"status": "not_linked", "items": [], "truncated": false}},
            "evidence": {"status": "complete", "captured_fields": ["trace_id", "release", "stack_frames", "logs"], "missing_fields": [], "redacted_fields": [], "truncated_fields": []},
            "next_actions": [{"code": "inspect_trace", "priority": 1_u8, "reason": "linked_trace_available", "target": "trace_summary"}]
        }))
    }

    fn traces_list(&self, input: &Value) -> Value {
        let (min_dur, st, svc) = (
            input.get("min_duration_ms").and_then(Value::as_i64),
            field(input, "status"),
            field(input, "service_name"),
        );
        let list: Vec<&Value> = self
            .traces
            .iter()
            .map(|t| &t.2)
            .filter(|r| {
                let errs = u64_at(r, "/error_span_count");
                let svc_ok =
                    svc.is_none_or(|x| rows(r, "services").iter().any(|v| v.as_str() == Some(x)));
                opt_eq(input, "project_id", TARGET_PROJECT_ID)
                    && opt_eq(input, "environment", p_str(r, "/environments/0"))
                    && opt_eq(input, "release", p_str(r, "/releases/0"))
                    && svc_ok
                    && match st {
                        Some("error") => errs > 0,
                        Some("ok") => errs == 0,
                        _ => true,
                    }
                    && min_dur.is_none_or(|m| i64_at(r, "/duration_ms") >= m)
            })
            .collect();
        let (rows_out, tail) = paginate(&list, input, "cursor_trace_id", "trace_id");
        let n = u64::try_from(rows_out.len()).unwrap_or(0);
        json!({"traces": rows_out, "next_cursor": tail.map_or(Value::Null, |r| json!({"time": r.get("started_at"), "trace_id": r.get("trace_id")})), "naming_quality": {"evaluated_traces": n, "meaningful_name_traces": n, "generic_name_traces": 0_u64, "generic_operation_traces": 0_u64, "unmatched_route_traces": 0_u64, "truncated": false, "next_action": Value::Null}})
    }

    /// # Errors
    /// Returns an error if `trace_id` is absent or unknown.
    fn traces_investigate(&self, input: &Value) -> Result<Value, String> {
        let tid = field(input, "trace_id").ok_or_else(|| "missing trace_id".to_owned())?;
        let t = self
            .traces
            .iter()
            .find(|r| s(&r.2, "trace_id") == tid)
            .ok_or_else(|| format!("trace not found: {tid}"))?;
        let planted = by_trace(tid);
        let issue_id = planted.map(|p| p.issue_id).or_else(|| {
            (s(&t.2, "root_service_name") == "webhook-dispatcher").then_some(RETRY_STORM_ISSUE_ID)
        });
        let leaf_id = planted.map_or_else(
            || format!("f{:07x}00000005", t.1.saturating_sub(100)),
            |p| p.failing_span_id.to_owned(),
        );
        let (started, env, rel, errs) = (
            s(&t.2, "started_at"),
            p_str(&t.2, "/environments/0"),
            p_str(&t.2, "/releases/0"),
            u64_at(&t.2, "/error_span_count"),
        );
        let issues: Vec<Value> = self.issues.iter().filter(|i| issue_id == Some(s(&i.3, "id"))).map(|i| json!({"id": uuid("66666666-6666-4666-8666", 1), "issue_id": i.3.get("id"), "project_id": i.3.get("project_id"), "environment": i.1, "release": rel, "service_name": i.2, "severity": i.3.get("severity"), "title": i.3.get("title"), "message": i.3.get("title"), "occurred_at": i.3.get("last_seen_at")})).collect();
        let logs: Vec<Value> = self.logs.iter().filter(|row| field(&row.1, "trace_id") == Some(tid)).take(10).map(|row| json!({"id": row.1.get("id"), "project_id": TARGET_PROJECT_ID, "environment": row.1.get("environment"), "release": row.1.get("release"), "service_name": row.1.get("service_name"), "severity": row.1.get("severity"), "source": "sdk", "message": row.1.get("message"), "occurred_at": row.1.get("occurred_at"), "span_id": row.1.get("span_id")})).collect();
        let (root_r, leaf_r, spans, timeline) = build_spans(t);
        let (err_r, path, st) = if errs > 0 {
            (
                leaf_r.clone(),
                vec![root_r.clone(), leaf_r],
                "errors_observed",
            )
        } else {
            (Value::Null, Vec::new(), "no_error_observed")
        };
        Ok(json!({
            "schema_version": 3_u8,
            "subject": {"kind": "trace", "trace_id": tid, "started_at": started, "duration_ms": t.2.get("duration_ms"), "analyzed_span_count": 5_u32, "error_span_count": errs, "project_count": 1_u32, "service_count": t.2.get("service_count"), "environments": [env], "releases": [rel]},
            "analysis": {"status": st, "causality": "evidence_only", "root_span": root_r, "first_error_span": err_r, "first_error_path": path, "bottleneck_span": err_r, "bottleneck_path": path},
            "spans": {"items": spans, "truncated": false},
            "correlations": {"window": {"since": started, "until": started, "scopes": [{"project_id": TARGET_PROJECT_ID, "environment": env, "release": rel}], "truncated": false}, "issues": {"status": avail(!issues.is_empty(), "not_found"), "items": issues, "truncated": false}, "logs": {"status": avail(!logs.is_empty(), "not_found"), "items": logs, "truncated": false}, "actions": {"status": "not_found", "items": [], "truncated": false}, "metrics": {"status": "not_found", "items": [], "truncated": false}},
            "timeline": {"items": timeline, "truncated": false},
            "evidence": {"status": "complete", "captured_fields": ["spans", "issues", "logs", "release"], "missing_fields": [], "redacted_fields": [], "truncated_fields": []},
            "next_actions": [{"code": "inspect_first_error_span", "priority": 1_u8, "reason": "error_span_observed", "target": "trace_span", "span_id": (errs > 0).then_some(leaf_id), "issue_id": issue_id}]
        }))
    }

    fn logs_list(&self, input: &Value) -> Value {
        let (sev, needle) = (
            field(input, "severity").or_else(|| field(input, "level")),
            field(input, "search").map(str::to_lowercase),
        );
        let list: Vec<&Value> = self
            .logs
            .iter()
            .map(|row| &row.1)
            .filter(|l| {
                match_row(
                    input,
                    l,
                    &[
                        "project_id",
                        "environment",
                        "service_name",
                        "release",
                        "trace_id",
                    ],
                ) && sev.is_none_or(|x| x == s(l, "severity"))
                    && needle
                        .as_deref()
                        .is_none_or(|q| s(l, "message").to_lowercase().contains(q))
            })
            .collect();
        let (rows_out, tail) = paginate(&list, input, "cursor_id", "id");
        json!({"logs": rows_out, "next_cursor": tail.map_or(Value::Null, |r| json!({"id": r.get("id"), "time": r.get("occurred_at")}))})
    }

    fn releases_list(&self, input: &Value) -> Value {
        let list: Vec<&Value> = self
            .releases
            .iter()
            .map(|row| &row.1)
            .filter(|r| {
                match_row(
                    input,
                    r,
                    &["project_id", "environment", "service_name", "release"],
                )
            })
            .collect();
        let (rows_out, tail) = paginate(&list, input, "cursor_release", "release");
        json!({"releases": rows_out, "next_cursor": tail.map_or(Value::Null, |r| json!({"project_id": TARGET_PROJECT_ID, "environment": r.get("environment"), "service_name": r.get("service_name"), "release": r.get("release"), "time": r.get("last_seen_at")}))})
    }

    /// # Errors
    /// Returns an error if required scope fields are absent or no release matches.
    fn releases_investigate(&self, input: &Value) -> Result<Value, String> {
        let (env, svc, rel) = (
            field(input, "environment").ok_or("missing environment")?,
            field(input, "service_name").ok_or("missing service_name")?,
            field(input, "release").ok_or("missing release")?,
        );
        let r = self
            .releases
            .iter()
            .map(|row| &row.1)
            .find(|x| {
                s(x, "environment") == env && s(x, "service_name") == svc && s(x, "release") == rel
            })
            .ok_or_else(|| format!("release not found: {rel}"))?;
        let issues: Vec<Value> = self.issues.iter().filter(|i| i.1 == env && i.2 == svc && issue_rel(s(&i.3, "id"), i.2) == rel).map(|i| json!({"issue_id": i.3.get("id"), "title": i.3.get("title"), "message": i.3.get("title"), "severity": i.3.get("severity"), "occurrence_count": i.3.get("occurrence_count"), "first_seen_at": ts(i.0.saturating_sub(600)), "last_seen_at": i.3.get("last_seen_at"), "trace_id": by_issue(s(&i.3, "id")).map(|p| p.trace_id)})).collect();
        let traces: Vec<Value> = self.traces.iter().filter(|t| p_str(&t.2, "/environments/0") == env && p_str(&t.2, "/releases/0") == rel).take(5).map(|t| json!({"trace_id": t.2.get("trace_id"), "root_span_name": t.2.get("root_span_name"), "duration_ms": t.2.get("duration_ms"), "span_count": 5_u32, "error_span_count": t.2.get("error_span_count"), "started_at": t.2.get("started_at")})).collect();
        let logs: Vec<Value> = self.logs.iter().filter(|row| s(&row.1, "environment") == env && s(&row.1, "release") == rel && s(&row.1, "severity") == "error").take(5).map(|row| json!({"id": row.1.get("id"), "level": row.1.get("severity"), "message": row.1.get("message"), "occurred_at": row.1.get("occurred_at"), "source": "sdk", "span_id": row.1.get("span_id"), "trace_id": row.1.get("trace_id")})).collect();
        let (first_issue, first_trace) = (
            first_key(&issues, "issue_id"),
            first_key(&traces, "trace_id"),
        );
        let analysis = if u64_at(r, "/trace_health/error_trace_count") > 0 {
            "failures_observed"
        } else {
            "no_failures_observed"
        };
        Ok(json!({
            "schema_version": 5_u8,
            "subject": {"kind": "release", "project_id": TARGET_PROJECT_ID, "environment": env, "service_name": svc, "release": rel, "issue_count": r.get("issue_count"), "log_count": 500_i64, "trace_span_count": r.get("trace_span_count"), "action_count": 0_i64, "metric_count": 0_i64, "first_seen_at": r.get("first_seen_at"), "last_seen_at": r.get("last_seen_at"), "trace_health_status": "available", "trace_health": r.get("trace_health")},
            "analysis": {"status": analysis, "causality": "evidence_only"},
            "sdk_coverage": {"status": "available", "items": [{"stream": "traces", "name": "logbrew-rust", "version": "0.9.0", "item_count": r.pointer("/trace_health/trace_count"), "first_seen_at": r.get("first_seen_at"), "last_seen_at": r.get("last_seen_at")}], "truncated": false},
            "signals": {"issues": {"status": avail(!issues.is_empty(), "not_found"), "items": issues, "truncated": false}, "traces": {"status": avail(!traces.is_empty(), "not_found"), "items": traces, "truncated": false}, "logs": {"status": avail(!logs.is_empty(), "not_found"), "selection": "warning_error_critical", "items": logs, "truncated": false}, "actions": {"status": "not_found", "items": [], "truncated": false}, "metrics": {"status": "not_found", "items": [], "truncated": false}},
            "timeline": {"items": [{"kind": "release_first_seen", "occurred_at": r.get("first_seen_at"), "summary": format!("Release {rel} first observed"), "issue_id": first_issue, "trace_id": first_trace}], "truncated": false},
            "comparison": {"status": "available", "reason": "deployment_comparison_available"},
            "evidence": {"status": "complete", "captured_fields": ["issues", "traces", "logs", "trace_health"], "missing_fields": [], "redacted_fields": [], "truncated_fields": []},
            "next_actions": [{"code": "inspect_release_trace", "reason": "trace_observed", "target": "trace_investigation", "issue_id": first_issue, "trace_id": first_trace}]
        }))
    }
}

fn build_spans(t: &(u32, u32, Value)) -> (Value, Value, Vec<Value>, Vec<Value>) {
    let (v, root_id) = (&t.2, format!("a{:07x}00000001", t.1));
    let (started, env, rel) = (
        s(v, "started_at"),
        p_str(v, "/environments/0"),
        p_str(v, "/releases/0"),
    );
    let (root_svc, root_name) = (s(v, "root_service_name"), s(v, "root_span_name"));
    let (dur, errs) = (i64_at(v, "/duration_ms"), u64_at(v, "/error_span_count"));
    let (leaf_svc, leaf_id, leaf_name, leaf_op) = by_trace(s(v, "trace_id")).map_or_else(
        || {
            (
                root_svc,
                format!("f{:07x}00000005", t.1.saturating_sub(100)),
                format!("{root_svc}.step_5"),
                "app.internal",
            )
        },
        |p| {
            (
                p.failing_service,
                p.failing_span_id.to_owned(),
                p.leaf_name.to_owned(),
                p.leaf_op,
            )
        },
    );
    let (mut items, mut timeline) = (Vec::with_capacity(5), Vec::with_capacity(5));
    let mut add = |pos: u32, id: &str, svc: &str, name: &str| -> Value {
        let (op, ms) = match pos {
            1 => ("http.server", dur),
            5 => (leaf_op, dur.saturating_sub(80).max(10)),
            _ => ("app.internal", 10),
        };
        let err = (pos == 1 && errs > 1) || (pos == 5 && errs > 0);
        let parent = (pos > 1).then_some(root_id.as_str());
        let st = if err { "error" } else { "ok" };
        let rec = uuid(
            "33333333-3333-4333-8333",
            t.1.saturating_mul(10).saturating_add(pos),
        );
        let roles: &[&str] = match (pos, err) {
            (1, true) => &["root", "error"],
            (1, false) => &["root"],
            (5, true) => &["first_error", "bottleneck"],
            _ => &[],
        };
        items.push(json!({"id": rec, "project_id": TARGET_PROJECT_ID, "environment": env, "release": rel, "service_name": svc, "span_id": id, "parent_span_id": parent, "name": name, "operation": op, "started_at": started, "duration_ms": ms, "status": st, "roles": roles, "sdk": {"name": "logbrew-rust", "version": "0.9.0"}, "context": Value::Null}));
        timeline.push(json!({"kind": "span", "id": rec, "name": name, "occurred_at": started, "service_name": svc, "duration_ms": ms, "span_id": id, "status": st, "severity": Value::Null}));
        json!({"span_id": id, "parent_span_id": parent, "service_name": svc, "name": name, "operation": op, "started_at": started, "duration_ms": ms, "status": st})
    };
    let root_ref = add(1, &root_id, root_svc, root_name);
    for pos in 2_u32..=4_u32 {
        let mid = format!("e{:07x}0000000{pos}", t.1);
        drop(add(pos, &mid, root_svc, "middleware.step"));
    }
    let leaf_ref = add(5, &leaf_id, leaf_svc, &leaf_name);
    (root_ref, leaf_ref, items, timeline)
}

fn trace_summary(t: &(u32, u32, Value)) -> Value {
    let errs = u64_at(&t.2, "/error_span_count");
    let (root, leaf, _, _) = build_spans(t);
    let (slow, path, err_list) = if errs > 0 {
        (leaf.clone(), vec![root.clone(), leaf.clone()], vec![leaf])
    } else {
        (Value::Null, Vec::new(), Vec::new())
    };
    let svcs: Vec<Value> = rows(&t.2, "services")
        .iter()
        .filter_map(Value::as_str)
        .map(|name| json!({"service_name": name, "span_count": 5_u32, "error_span_count": errs, "max_duration_ms": t.2.get("duration_ms")}))
        .collect();
    json!({"status": "available", "trace_id": t.2.get("trace_id"), "truncated": false, "summary": {"trace_id": t.2.get("trace_id"), "started_at": t.2.get("started_at"), "duration_ms": t.2.get("duration_ms"), "span_count": 5_u32, "error_span_count": errs, "project_count": 1_u32, "service_count": t.2.get("service_count"), "services": svcs, "environments": t.2.get("environments"), "releases": t.2.get("releases"), "root_span": root, "error_spans": err_list, "slowest_child_span": slow, "slowest_path": path}})
}

const fn avail(present: bool, empty: &'static str) -> &'static str {
    if present { "available" } else { empty }
}
fn first_key(items: &[Value], k: &str) -> Value {
    items
        .first()
        .and_then(|v| v.get(k))
        .map_or(Value::Null, Clone::clone)
}
pub fn rows<'val>(v: &'val Value, k: &str) -> &'val [Value] {
    v.get(k)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}
fn field<'val>(v: &'val Value, k: &str) -> Option<&'val str> {
    v.get(k).and_then(Value::as_str)
}
fn s<'val>(v: &'val Value, k: &str) -> &'val str {
    field(v, k).unwrap_or_default()
}
pub fn p_str<'val>(v: &'val Value, p: &str) -> &'val str {
    v.pointer(p).and_then(Value::as_str).unwrap_or_default()
}
pub fn u64_at(v: &Value, p: &str) -> u64 {
    v.pointer(p).and_then(Value::as_u64).unwrap_or(0)
}
pub fn i64_at(v: &Value, p: &str) -> i64 {
    v.pointer(p).and_then(Value::as_i64).unwrap_or(0)
}
fn opt_eq(input: &Value, key: &str, actual: &str) -> bool {
    field(input, key).is_none_or(|v| v == actual)
}
fn match_row(input: &Value, row: &Value, keys: &[&str]) -> bool {
    keys.iter()
        .all(|k| field(input, k).is_none_or(|e| field(row, k) == Some(e)))
}

fn paginate<'val>(
    items: &[&'val Value],
    input: &Value,
    cur_key: &str,
    id_key: &str,
) -> (Vec<Value>, Option<&'val Value>) {
    let cap = input
        .get("limit")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .map_or(25, |v| v.clamp(1, 500));
    let start = field(input, cur_key).map_or(0, |key| {
        items
            .iter()
            .position(|r| s(r, id_key) == key)
            .map_or(items.len(), |pos| pos.saturating_add(1))
    });
    let page: Vec<&'val Value> = items.iter().skip(start).take(cap).copied().collect();
    let tail = (start.saturating_add(cap) < items.len())
        .then(|| page.last().copied())
        .flatten();
    (page.into_iter().cloned().collect(), tail)
}
