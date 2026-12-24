use std::collections::{BTreeMap, BTreeSet};

use duckdb::params;
use serde::{Deserialize, Serialize};

use crate::analytics::exclusions::{
    is_batch_ci_execution_span, is_user_ci_failure_span, MonitoringExclusions,
};
use crate::analytics::regression::{
    compute_active_failing_tests_with_min_ts, evaluate_benchmark_regressions,
    DEFAULT_MAX_MAD_Z_SCORE,
};
use crate::error::MuObserveError;
use crate::server::sanitize::PrivacyRedactor;
use crate::storage::hot_duckdb::HotDuckDbStore;

/// Default Smartscape and Problems evaluation window in seconds (`1 hour`).
pub const DEFAULT_SMARTSCAPE_WINDOW_SECS: u64 = 3600;

/// Service-layer node in the 3-layer vertical Smartscape topology graph (`M6.2`, `#30`–`#32`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SmartscapeServiceNode {
    pub id: String,
    pub name: String,
    pub layer: String,
    pub health_state: String,
    pub request_rate_rps: f64,
    pub error_rate_pct: f64,
    pub p50_latency_ms: f64,
    pub p95_latency_ms: f64,
    pub p99_latency_ms: f64,
    pub span_count: u64,
    pub error_count: u64,
}

/// Process-layer node (`service@host`) in the 3-layer vertical Smartscape topology graph.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SmartscapeProcessNode {
    pub id: String,
    pub name: String,
    pub service_name: String,
    pub host_id: String,
    pub layer: String,
    pub health_state: String,
    pub request_rate_rps: f64,
    pub error_rate_pct: f64,
    pub p95_latency_ms: f64,
    pub span_count: u64,
    pub error_count: u64,
}

/// Host-layer node in the 3-layer vertical Smartscape topology graph.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SmartscapeHostNode {
    pub id: String,
    pub name: String,
    pub arch: String,
    pub cpu_cluster: Option<String>,
    pub vlen_bits: Option<u32>,
    pub layer: String,
    pub health_state: String,
    pub request_rate_rps: f64,
    pub error_rate_pct: f64,
    pub p95_latency_ms: f64,
    pub span_count: u64,
    pub error_count: u64,
}

/// Directed edge in the Smartscape graph (`calls`, `runs_on_process`, or `runs_on_host`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SmartscapeEdge {
    pub source: String,
    pub target: String,
    pub relation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caller_service: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callee_service: Option<String>,
    pub call_count: u64,
    pub request_rate_rps: f64,
    pub error_rate_pct: f64,
    pub p50_latency_ms: f64,
    pub p95_latency_ms: f64,
    pub p99_latency_ms: f64,
}

/// Sanitized 3-layer vertical Smartscape topology response (`GET /api/v1/smartscape`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SmartscapeTopology {
    pub window_secs: u64,
    pub generated_at_ms: i64,
    pub services: Vec<SmartscapeServiceNode>,
    pub processes: Vec<SmartscapeProcessNode>,
    pub hosts: Vec<SmartscapeHostNode>,
    pub edges: Vec<SmartscapeEdge>,
}

/// Deterministic SLO problem card (`GET /api/v1/problems`, issues `#33`–`#35`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProblemCard {
    pub problem_id: String,
    pub title: String,
    pub severity: String,
    pub status: String,
    pub category: String,
    pub impacted_entity: String,
    pub slo_metric: String,
    pub root_cause_trace_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact_digest: Option<String>,
    pub detected_at_ms: i64,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintenance_suppressed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintenance_subsystem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintenance_state: Option<String>,
}

/// Alias matching issue `#34` naming (`ProblemSummary`).
pub type ProblemSummary = ProblemCard;

/// Sanitized problems feed payload (`GET /api/v1/problems`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProblemsFeedResponse {
    pub window_secs: u64,
    pub open_count: usize,
    pub total: usize,
    #[serde(default)]
    pub suppressed_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_maintenance_subsystems: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suppressed_problems: Vec<ProblemCard>,
    pub problems: Vec<ProblemCard>,
}

/// Computes the sanitized 3-layer vertical Smartscape topology (`services`, `processes`, `hosts`,
/// and directed `edges`) over `v_traces` and `v_metrics` within `window_secs`, applying
/// resolved [`MonitoringExclusions`].
pub fn compute_smartscape_topology(
    store: &HotDuckDbStore,
    window_secs: u64,
    now_unix_nano: Option<i64>,
) -> Result<SmartscapeTopology, MuObserveError> {
    let exclusions = MonitoringExclusions::resolve(store);
    compute_smartscape_topology_with_exclusions(store, window_secs, now_unix_nano, &exclusions)
}

/// Computes the sanitized 3-layer vertical Smartscape topology with explicit [`MonitoringExclusions`],
/// filtering retired services and spans before `monitoring_since_unix_nano` without mutating
/// underlying storage views.
pub fn compute_smartscape_topology_with_exclusions(
    store: &HotDuckDbStore,
    window_secs: u64,
    now_unix_nano: Option<i64>,
    exclusions: &MonitoringExclusions,
) -> Result<SmartscapeTopology, MuObserveError> {
    let bounded_window = window_secs.clamp(1, 604_800);
    let redactor = PrivacyRedactor::new();
    let conn = store.lock_conn()?;

    let anchor_ts: i64 = match now_unix_nano {
        Some(ts) => ts,
        None => HotDuckDbStore::query_max_timestamp_hot_first(
            &conn,
            "otel_spans",
            "end_time_unix_nano",
            "v_traces",
        ),
    };

    let raw_cutoff = if anchor_ts > 0 {
        anchor_ts.saturating_sub((bounded_window as i64).saturating_mul(1_000_000_000))
    } else {
        0
    };
    let cutoff_ts = exclusions.apply_cutoff_floor(raw_cutoff);
    let trace_src = HotDuckDbStore::select_time_range_source(
        &conn,
        "otel_spans",
        "end_time_unix_nano",
        "v_traces",
        cutoff_ts,
    );

    #[derive(Clone)]
    struct SpanRow {
        trace_id: String,
        span_id: String,
        parent_span_id: Option<String>,
        service_name: String,
        node_id: String,
        duration_ms: f64,
        is_error: bool,
        is_batch_ci: bool,
    }

    #[derive(Default)]
    struct MetricBucket {
        interactive_durations_ms: Vec<f64>,
        span_count: u64,
        error_count: u64,
    }

    impl MetricBucket {
        fn push(&mut self, sp: &SpanRow) {
            self.span_count += 1;
            if sp.is_error {
                self.error_count += 1;
            }
            if !sp.is_batch_ci {
                self.interactive_durations_ms.push(sp.duration_ms);
            }
        }

        fn summarize(mut self, win_f64: f64) -> (u64, u64, f64, f64, f64, f64, f64) {
            let count = self.span_count;
            let err_cnt = self.error_count;
            let rps = (count as f64) / win_f64;
            let err_pct = if count > 0 {
                (err_cnt as f64 * 100.0) / (count as f64)
            } else {
                0.0
            };
            let p50 = percentile(&mut self.interactive_durations_ms, 0.50);
            let p95 = percentile(&mut self.interactive_durations_ms, 0.95);
            let p99 = percentile(&mut self.interactive_durations_ms, 0.99);
            (count, err_cnt, rps, err_pct, p50, p95, p99)
        }
    }

    let trace_query = format!(
        r#"
        SELECT
            trace_id, span_id, parent_span_id, service_name, node_id, duration_ns, status_code, span_name,
            COALESCE(attributes_json, '')
        FROM {trace_src}
        WHERE end_time_unix_nano >= ?1
        ORDER BY start_time_unix_nano ASC
        "#
    );
    let mut stmt = conn.prepare(&trace_query)?;

    let rows = stmt.query_map(params![cutoff_ts], |r| {
        let dur_ns: i64 = r.get(5)?;
        let status: String = r.get(6)?;
        let raw_svc: String = r.get(3)?;
        let raw_node: String = r.get(4)?;
        let span_name: String = r.get(7)?;
        let attrs_json: String = r.get(8)?;
        let clean_svc = redactor.redact_str(&raw_svc);
        let is_attr_excluded = exclusions.is_attributes_excluded_from_slo(&attrs_json);
        Ok((
            raw_svc,
            is_attr_excluded,
            SpanRow {
                trace_id: r.get(0)?,
                span_id: r.get(1)?,
                parent_span_id: r.get(2)?,
                service_name: clean_svc,
                node_id: redactor.redact_host(&raw_node),
                duration_ms: (dur_ns.max(0) as f64) / 1_000_000.0,
                is_error: status.eq_ignore_ascii_case("ERROR")
                    && !is_user_ci_failure_span(&span_name, &attrs_json),
                is_batch_ci: is_batch_ci_execution_span(&span_name),
            },
        ))
    })?;

    let mut all_spans = Vec::new();
    for r in rows {
        let (raw_svc, is_attr_excluded, sp) = r?;
        if exclusions.is_service_excluded(&raw_svc)
            || exclusions.is_service_excluded(&sp.service_name)
            || is_attr_excluded
        {
            continue;
        }
        all_spans.push(sp);
    }
    drop(stmt);

    // Query host hardware metadata from hot otel_metrics (falling back to v_metrics)
    let metric_meta_src = HotDuckDbStore::select_time_range_source(
        &conn,
        "otel_metrics",
        "timestamp_unix_nano",
        "v_metrics",
        cutoff_ts,
    );
    let mut host_meta: BTreeMap<String, (String, Option<String>, Option<u32>)> = BTreeMap::new();
    let host_meta_sql = format!(
        r#"
        SELECT node_id, arch, cpu_cluster, vlen_bits, service_name, COALESCE(attributes_json, '')
        FROM {metric_meta_src}
        WHERE timestamp_unix_nano >= ?1
        ORDER BY timestamp_unix_nano DESC
        LIMIT 500
        "#
    );
    if let Ok(mut m_stmt) = conn.prepare(&host_meta_sql) {
        if let Ok(m_rows) = m_stmt.query_map(params![cutoff_ts], |r| {
            let raw_node: String = r.get(0)?;
            let arch: String = r.get(1)?;
            let cluster: Option<String> = r.get(2)?;
            let vlen: Option<i32> = r.get(3)?;
            let raw_svc: String = r.get(4)?;
            let attrs_json: String = r.get(5)?;
            Ok((
                redactor.redact_host(&raw_node),
                arch,
                cluster,
                vlen.map(|v| v.max(0) as u32),
                raw_svc,
                attrs_json,
            ))
        }) {
            for mr in m_rows.flatten() {
                let clean_svc = redactor.redact_str(&mr.4);
                if exclusions.is_service_excluded(&mr.4)
                    || exclusions.is_service_excluded(&clean_svc)
                    || exclusions.is_attributes_excluded_from_slo(&mr.5)
                {
                    continue;
                }
                host_meta.entry(mr.0).or_insert((mr.1, mr.2, mr.3));
            }
        }
    }

    // Aggregate per service, per process (service@host), and per host
    let mut svc_buckets: BTreeMap<String, MetricBucket> = BTreeMap::new();
    let mut proc_buckets: BTreeMap<(String, String), MetricBucket> = BTreeMap::new();
    let mut host_buckets: BTreeMap<String, MetricBucket> = BTreeMap::new();
    let mut span_lookup: BTreeMap<(String, String), String> = BTreeMap::new();

    for sp in &all_spans {
        span_lookup.insert(
            (sp.trace_id.clone(), sp.span_id.clone()),
            sp.service_name.clone(),
        );

        svc_buckets
            .entry(sp.service_name.clone())
            .or_default()
            .push(sp);

        proc_buckets
            .entry((sp.service_name.clone(), sp.node_id.clone()))
            .or_default()
            .push(sp);

        host_buckets.entry(sp.node_id.clone()).or_default().push(sp);
    }

    let win_f64 = bounded_window as f64;

    let mut services = Vec::new();
    for (svc_name, bucket) in svc_buckets {
        let (count, err_cnt, rps, err_pct, p50, p95, p99) = bucket.summarize(win_f64);
        services.push(SmartscapeServiceNode {
            id: format!("svc:{svc_name}"),
            name: svc_name,
            layer: "service".into(),
            health_state: classify_health(err_pct, p95),
            request_rate_rps: round_metric(rps),
            error_rate_pct: round_metric(err_pct),
            p50_latency_ms: round_metric(p50),
            p95_latency_ms: round_metric(p95),
            p99_latency_ms: round_metric(p99),
            span_count: count,
            error_count: err_cnt,
        });
    }

    let mut processes = Vec::new();
    let mut vertical_edges = Vec::new();
    for ((svc_name, host_name), bucket) in proc_buckets {
        let (count, err_cnt, rps, err_pct, p50, p95, p99) = bucket.summarize(win_f64);
        let proc_id = format!("proc:{svc_name}@{host_name}");
        let svc_id = format!("svc:{svc_name}");
        let host_id = format!("host:{host_name}");

        processes.push(SmartscapeProcessNode {
            id: proc_id.clone(),
            name: format!("{svc_name}@{host_name}"),
            service_name: svc_name,
            host_id: host_id.clone(),
            layer: "process".into(),
            health_state: classify_health(err_pct, p95),
            request_rate_rps: round_metric(rps),
            error_rate_pct: round_metric(err_pct),
            p95_latency_ms: round_metric(p95),
            span_count: count,
            error_count: err_cnt,
        });

        vertical_edges.push(SmartscapeEdge {
            source: svc_id,
            target: proc_id.clone(),
            relation: "runs_on_process".into(),
            caller_service: None,
            callee_service: None,
            call_count: count,
            request_rate_rps: round_metric(rps),
            error_rate_pct: round_metric(err_pct),
            p50_latency_ms: round_metric(p50),
            p95_latency_ms: round_metric(p95),
            p99_latency_ms: round_metric(p99),
        });

        vertical_edges.push(SmartscapeEdge {
            source: proc_id,
            target: host_id,
            relation: "runs_on_host".into(),
            caller_service: None,
            callee_service: None,
            call_count: count,
            request_rate_rps: round_metric(rps),
            error_rate_pct: round_metric(err_pct),
            p50_latency_ms: round_metric(p50),
            p95_latency_ms: round_metric(p95),
            p99_latency_ms: round_metric(p99),
        });
    }

    let mut hosts = Vec::new();
    for (host_name, bucket) in host_buckets {
        let (count, err_cnt, rps, err_pct, _p50, p95, _p99) = bucket.summarize(win_f64);
        let default_arch = if host_name.contains("riscv64") {
            "riscv64gc".to_string()
        } else {
            "x86_64".to_string()
        };
        let (arch, cpu_cluster, vlen_bits) =
            host_meta
                .get(&host_name)
                .cloned()
                .unwrap_or((default_arch, None, None));

        hosts.push(SmartscapeHostNode {
            id: format!("host:{host_name}"),
            name: host_name,
            arch,
            cpu_cluster,
            vlen_bits,
            layer: "host".into(),
            health_state: classify_health(err_pct, p95),
            request_rate_rps: round_metric(rps),
            error_rate_pct: round_metric(err_pct),
            p95_latency_ms: round_metric(p95),
            span_count: count,
            error_count: err_cnt,
        });
    }

    // Aggregate parent -> child service call edges
    let mut call_buckets: BTreeMap<(String, String), MetricBucket> = BTreeMap::new();
    for sp in &all_spans {
        if let Some(parent_id) = &sp.parent_span_id {
            if !parent_id.is_empty() {
                if let Some(caller_svc) = span_lookup.get(&(sp.trace_id.clone(), parent_id.clone()))
                {
                    call_buckets
                        .entry((caller_svc.clone(), sp.service_name.clone()))
                        .or_default()
                        .push(sp);
                }
            }
        }
    }

    let mut edges = Vec::new();
    for ((caller, callee), bucket) in call_buckets {
        let (count, _err_cnt, rps, err_pct, p50, p95, p99) = bucket.summarize(win_f64);
        edges.push(SmartscapeEdge {
            source: format!("svc:{caller}"),
            target: format!("svc:{callee}"),
            relation: "calls".into(),
            caller_service: Some(caller),
            callee_service: Some(callee),
            call_count: count,
            request_rate_rps: round_metric(rps),
            error_rate_pct: round_metric(err_pct),
            p50_latency_ms: round_metric(p50),
            p95_latency_ms: round_metric(p95),
            p99_latency_ms: round_metric(p99),
        });
    }
    edges.extend(vertical_edges);

    let generated_at_ms = if anchor_ts > 0 {
        anchor_ts / 1_000_000
    } else {
        chrono::Utc::now().timestamp_millis()
    };

    Ok(SmartscapeTopology {
        window_secs: bounded_window,
        generated_at_ms,
        services,
        processes,
        hosts,
        edges,
    })
}

/// Evaluates deterministic SLO rules (latency p95 breach, error rate breach, canary taint,
/// heartbeat staleness, benchmark regression, and flaky test spikes) and returns sanitized
/// [`ProblemCard`] items with `root_cause_trace_id` deep-links (`M6.2`, `#33`–`#35`),
/// applying resolved [`MonitoringExclusions`].
pub fn evaluate_deterministic_problems(
    store: &HotDuckDbStore,
    window_secs: u64,
    now_unix_nano: Option<i64>,
) -> Result<ProblemsFeedResponse, MuObserveError> {
    let exclusions = MonitoringExclusions::resolve(store);
    evaluate_deterministic_problems_with_exclusions(store, window_secs, now_unix_nano, &exclusions)
}

/// Evaluates deterministic SLO rules with explicit [`MonitoringExclusions`], filtering
/// excluded `service_name`s, excluded `bench_repos` and `test_repos`, and telemetry older
/// than `monitoring_since_unix_nano`.
pub fn evaluate_deterministic_problems_with_exclusions(
    store: &HotDuckDbStore,
    window_secs: u64,
    now_unix_nano: Option<i64>,
    exclusions: &MonitoringExclusions,
) -> Result<ProblemsFeedResponse, MuObserveError> {
    let bounded_window = window_secs.clamp(1, 604_800);
    let redactor = PrivacyRedactor::new();
    let topology = compute_smartscape_topology_with_exclusions(
        store,
        bounded_window,
        now_unix_nano,
        exclusions,
    )?;
    let conn = store.lock_conn()?;

    let anchor_ts: i64 = match now_unix_nano {
        Some(ts) => ts,
        None => {
            let max_span = HotDuckDbStore::query_max_timestamp_hot_first(
                &conn,
                "otel_spans",
                "end_time_unix_nano",
                "v_traces",
            );
            let max_log = HotDuckDbStore::query_max_timestamp_hot_first(
                &conn,
                "otel_logs",
                "timestamp_unix_nano",
                "v_logs",
            );
            let max_metric = HotDuckDbStore::query_max_timestamp_hot_first(
                &conn,
                "otel_metrics",
                "timestamp_unix_nano",
                "v_metrics",
            );
            max_span.max(max_log).max(max_metric)
        }
    };
    let raw_cutoff = if anchor_ts > 0 {
        anchor_ts.saturating_sub((bounded_window as i64).saturating_mul(1_000_000_000))
    } else {
        0
    };
    let cutoff_ts = exclusions.apply_cutoff_floor(raw_cutoff);
    let detected_at_ms = if anchor_ts > 0 {
        anchor_ts / 1_000_000
    } else {
        chrono::Utc::now().timestamp_millis()
    };

    let mut problems = Vec::new();

    // 1 & 2. Evaluate Latency p95 breach (> 250 ms) and Error rate breach (> 5%) per service
    for svc in &topology.services {
        if svc.p95_latency_ms > 250.0 {
            let root_trace =
                find_slowest_trace_for_service(&conn, &svc.name, cutoff_ts, exclusions);
            problems.push(ProblemCard {
                problem_id: format!("PROB-LATENCY-{}", svc.name),
                title: format!("SLO Latency p95 Breach on {}", svc.name),
                severity: if svc.p95_latency_ms > 500.0 {
                    "critical".into()
                } else {
                    "warning".into()
                },
                status: "OPEN".into(),
                category: "latency_p95_breach".into(),
                impacted_entity: svc.name.clone(),
                slo_metric: format!(
                    "p95_latency_ms={:.2}ms (threshold=250.00ms)",
                    svc.p95_latency_ms
                ),
                root_cause_trace_id: root_trace,
                artifact_digest: None,
                detected_at_ms,
                summary: redactor.redact_str(&format!(
                    "Service '{}' p95 span latency reached {:.2} ms across {} spans",
                    svc.name, svc.p95_latency_ms, svc.span_count
                )),
                maintenance_suppressed: None,
                maintenance_subsystem: None,
                maintenance_state: None,
            });
        }

        if svc.error_rate_pct > 5.0 || svc.error_count > 0 {
            let root_trace = find_error_trace_for_service(&conn, &svc.name, cutoff_ts, exclusions)
                .or_else(|| {
                    find_slowest_trace_for_service(&conn, &svc.name, cutoff_ts, exclusions)
                });
            problems.push(ProblemCard {
                problem_id: format!("PROB-ERRORS-{}", svc.name),
                title: format!("SLO Error Rate Breach on {}", svc.name),
                severity: if svc.error_rate_pct >= 10.0 {
                    "critical".into()
                } else {
                    "error".into()
                },
                status: "OPEN".into(),
                category: "error_rate_breach".into(),
                impacted_entity: svc.name.clone(),
                slo_metric: format!(
                    "error_rate_pct={:.2}% ({}/{} spans)",
                    svc.error_rate_pct, svc.error_count, svc.span_count
                ),
                root_cause_trace_id: root_trace,
                artifact_digest: None,
                detected_at_ms,
                summary: redactor.redact_str(&format!(
                    "Service '{}' recorded {} error spans ({:.2}% error rate)",
                    svc.name, svc.error_count, svc.error_rate_pct
                )),
                maintenance_suppressed: None,
                maintenance_subsystem: None,
                maintenance_state: None,
            });
        }
    }

    // 3. Evaluate Canary Taint / Crash Telemetry from runtime v_logs (excluding CI job console output
    // and child CI / unmonitored fixture telemetry)
    if let Ok(mut crash_stmt) = conn.prepare(
        r#"
        SELECT service_name, trace_id, body, timestamp_unix_nano, COALESCE(attributes_json, '')
        FROM v_logs
        WHERE timestamp_unix_nano >= ?1
          AND COALESCE(job_id, '') = ''
          AND COALESCE(stage_id, '') = ''
          AND line_no = 0
          AND attributes_json NOT LIKE '%"line_no":%'
          AND (
              severity_number >= 21
              OR UPPER(severity_text) IN ('FATAL', 'CRITICAL')
              OR (
                  (severity_number >= 17 OR UPPER(severity_text) = 'ERROR')
                  AND (
                      LOWER(body) LIKE '%panic%'
                      OR LOWER(body) LIKE '%sigsegv%'
                      OR LOWER(body) LIKE '%sigill%'
                      OR LOWER(body) LIKE '%crash%'
                      OR LOWER(body) LIKE '%taint%'
                  )
              )
          )
        ORDER BY timestamp_unix_nano DESC
        LIMIT 50
        "#,
    ) {
        let mut seen_canary_svcs = BTreeMap::new();
        if let Ok(rows) = crash_stmt.query_map(params![cutoff_ts], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, String>(4)?,
            ))
        }) {
            for row in rows.flatten() {
                let clean_svc = redactor.redact_str(&row.0);
                if exclusions.is_service_excluded(&row.0)
                    || exclusions.is_service_excluded(&clean_svc)
                    || exclusions.is_attributes_excluded_from_slo(&row.4)
                {
                    continue;
                }
                seen_canary_svcs
                    .entry(clean_svc)
                    .or_insert((row.1, row.2, row.3));
            }
        }

        for (svc_name, (trace_id, body, ts_ns)) in seen_canary_svcs {
            let clean_body = redactor.redact_str(&body);
            let trace_opt = if trace_id.trim().is_empty() {
                find_slowest_trace_for_service(&conn, &svc_name, cutoff_ts, exclusions)
            } else {
                Some(trace_id)
            };
            problems.push(ProblemCard {
                problem_id: format!("PROB-CANARY-{svc_name}"),
                title: format!("Canary Taint / Crash Telemetry on {svc_name}"),
                severity: "critical".into(),
                status: "OPEN".into(),
                category: "canary_taint".into(),
                impacted_entity: svc_name.clone(),
                slo_metric: "crash_telemetry_count >= 1 (taint_recommended=true)".into(),
                root_cause_trace_id: trace_opt,
                artifact_digest: Some("sha256:canary".into()),
                detected_at_ms: ts_ns / 1_000_000,
                summary: clean_body,
                maintenance_suppressed: None,
                maintenance_subsystem: None,
                maintenance_state: None,
            });
        }
    }

    // 4. Evaluate Heartbeat Staleness across canonical cluster hosts (nodes reporting host-level
    // daemon metrics, bounded to a 24h discovery window on hot otel_metrics when covered)
    if anchor_ts > 0 {
        let staleness_threshold_ns: i64 = 300_000_000_000; // 5 minutes
        let host_discovery_cutoff_ns = exclusions
            .apply_cutoff_floor(anchor_ts.saturating_sub(86_400_i64 * 1_000_000_000))
            .max(0);
        let metric_src = HotDuckDbStore::select_time_range_source(
            &conn,
            "otel_metrics",
            "timestamp_unix_nano",
            "v_metrics",
            host_discovery_cutoff_ns,
        );
        let mut canonical_hosts = BTreeSet::new();
        let ch_sql = format!(
            r#"
            SELECT DISTINCT
                node_id,
                service_name,
                metric_name,
                CASE
                    WHEN COALESCE(attributes_json, '') ILIKE '%ci_stage_child%'
                        THEN COALESCE(attributes_json, '')
                    ELSE ''
                END AS attr_group
            FROM {metric_src}
            WHERE timestamp_unix_nano >= ?1
              AND TRIM(node_id) != ''
            "#
        );
        if let Ok(mut ch_stmt) = conn.prepare(&ch_sql) {
            if let Ok(ch_rows) = ch_stmt.query_map(params![host_discovery_cutoff_ns], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            }) {
                for (raw_node, raw_svc, metric_name, attrs_json) in ch_rows.flatten() {
                    let clean_svc = redactor.redact_str(&raw_svc);
                    if exclusions.is_service_excluded(&raw_svc)
                        || exclusions.is_service_excluded(&clean_svc)
                        || (!attrs_json.is_empty()
                            && exclusions.is_attributes_excluded_from_slo(&attrs_json))
                    {
                        continue;
                    }
                    if !is_host_daemon_metric(&raw_svc, &metric_name)
                        && !is_host_daemon_metric(&clean_svc, &metric_name)
                    {
                        continue;
                    }
                    let clean_node = redactor.redact_host(&raw_node);
                    if !clean_node.trim().is_empty()
                        && !clean_node.eq_ignore_ascii_case("controller")
                    {
                        canonical_hosts.insert(clean_node);
                    }
                }
            }
        }

        if !canonical_hosts.is_empty() {
            // Fast path: prove healthy hosts from the recent 300s window before scanning history.
            let recent_since_ns = exclusions
                .apply_cutoff_floor(anchor_ts.saturating_sub(staleness_threshold_ns))
                .max(0);
            let recent_last_seen = query_heartbeat_last_seen_rows(
                &conn,
                HeartbeatQueryWindow::Recent(recent_since_ns),
                &canonical_hosts,
                exclusions,
                &redactor,
            );
            let missing_hosts: BTreeSet<String> = canonical_hosts
                .iter()
                .filter(|host| {
                    recent_last_seen.get(*host).is_none_or(|(_, last_seen_ns)| {
                        anchor_ts.saturating_sub(*last_seen_ns) > staleness_threshold_ns
                    })
                })
                .cloned()
                .collect();

            if !missing_hosts.is_empty() {
                // Intermediate fast path: check the 24h discovery window (hot tables when covered)
                // before falling back to the full cold+hot history scan for hosts still absent.
                let mut historical_last_seen = query_heartbeat_last_seen_rows(
                    &conn,
                    HeartbeatQueryWindow::Recent(host_discovery_cutoff_ns),
                    &missing_hosts,
                    exclusions,
                    &redactor,
                );
                let still_missing_hosts: BTreeSet<String> = missing_hosts
                    .iter()
                    .filter(|host| !historical_last_seen.contains_key(*host))
                    .cloned()
                    .collect();
                if !still_missing_hosts.is_empty() {
                    let full_last_seen = query_heartbeat_last_seen_rows(
                        &conn,
                        HeartbeatQueryWindow::Full(exclusions.monitoring_since_unix_nano),
                        &still_missing_hosts,
                        exclusions,
                        &redactor,
                    );
                    for (clean_node, entry) in full_last_seen {
                        historical_last_seen
                            .entry(clean_node)
                            .and_modify(|(prev_raw, ts)| {
                                if entry.1 > *ts {
                                    *ts = entry.1;
                                    *prev_raw = entry.0.clone();
                                }
                            })
                            .or_insert(entry);
                    }
                }
                for (clean_node, (raw_node, last_seen_ns)) in historical_last_seen {
                    let lag_ns = anchor_ts.saturating_sub(last_seen_ns);
                    if lag_ns > staleness_threshold_ns {
                        let last_trace = find_latest_trace_for_node(
                            &conn,
                            &raw_node,
                            exclusions.monitoring_since_unix_nano,
                            exclusions,
                        );
                        let lag_secs = lag_ns / 1_000_000_000;
                        problems.push(ProblemCard {
                            problem_id: format!("PROB-HEARTBEAT-{clean_node}"),
                            title: format!("Node Heartbeat Staleness on {clean_node}"),
                            severity: "warning".into(),
                            status: "OPEN".into(),
                            category: "heartbeat_staleness".into(),
                            impacted_entity: clean_node.clone(),
                            slo_metric: format!("heartbeat_lag_secs={lag_secs}s (threshold=300s)"),
                            root_cause_trace_id: last_trace,
                            artifact_digest: None,
                            detected_at_ms,
                            summary: format!(
                                "Host '{clean_node}' last reported telemetry {lag_secs}s ago"
                            ),
                            maintenance_suppressed: None,
                            maintenance_subsystem: None,
                            maintenance_state: None,
                        });
                    }
                }
            }
        }
    }

    // 5. Evaluate hardware-stratified benchmark regressions and 30-day flaky tests (#34)
    let mut bench_repos = Vec::new();
    if let Ok(mut b_stmt) = conn.prepare(
        r#"
        SELECT repo_key, commit_sha, MAX(timestamp_unix_nano) AS max_ts
        FROM v_benchmarks
        WHERE (?1 IS NULL OR timestamp_unix_nano >= ?1)
        GROUP BY repo_key, commit_sha
        ORDER BY max_ts DESC
        "#,
    ) {
        if let Ok(rows) = b_stmt.query_map(params![exclusions.monitoring_since_unix_nano], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        }) {
            for pair in rows.flatten() {
                let clean_repo = redactor.redact_str(&pair.0);
                if !exclusions.is_repo_monitored(&pair.0)
                    || !exclusions.is_repo_monitored(&clean_repo)
                {
                    continue;
                }
                if !bench_repos.iter().any(|(rk, _)| rk == &pair.0) {
                    bench_repos.push(pair);
                    if bench_repos.len() >= 10 {
                        break;
                    }
                }
            }
        }
    }
    let mut test_repos = Vec::new();
    if let Ok(mut t_stmt) = conn.prepare(
        r#"
        SELECT repo_key, MAX(timestamp_unix_nano) AS max_ts
        FROM v_tests
        WHERE (?1 IS NULL OR timestamp_unix_nano >= ?1)
        GROUP BY repo_key
        ORDER BY max_ts DESC
        "#,
    ) {
        if let Ok(rows) = t_stmt.query_map(params![exclusions.monitoring_since_unix_nano], |r| {
            r.get::<_, String>(0)
        }) {
            for rk in rows.flatten() {
                let clean_repo = redactor.redact_str(&rk);
                if !exclusions.is_repo_monitored(&rk) || !exclusions.is_repo_monitored(&clean_repo)
                {
                    continue;
                }
                if !test_repos.contains(&rk) {
                    test_repos.push(rk);
                    if test_repos.len() >= 10 {
                        break;
                    }
                }
            }
        }
    }
    drop(conn);

    for (repo_key, latest_commit) in bench_repos {
        if let Ok(items) = evaluate_benchmark_regressions(
            store,
            &repo_key,
            &latest_commit,
            "main",
            5.0,
            DEFAULT_MAX_MAD_Z_SCORE,
        ) {
            for reg in items.into_iter().filter(|i| i.regressed) {
                let clean_repo = redactor.redact_str(&repo_key);
                problems.push(ProblemCard {
                    problem_id: format!("PROB-BENCH-{}-{}", reg.crate_name, reg.bench_name),
                    title: format!(
                        "Benchmark Regression in {}::{} ({})",
                        reg.crate_name, reg.bench_name, reg.cpu_cluster
                    ),
                    severity: "error".into(),
                    status: "OPEN".into(),
                    category: "benchmark_regression".into(),
                    impacted_entity: clean_repo,
                    slo_metric: format!(
                        "delta_pct=+{:.1}%, mad_z_score={:.2} ({} VLEN={})",
                        reg.delta_pct, reg.mad_z_score, reg.cpu_cluster, reg.vlen_bits
                    ),
                    root_cause_trace_id: None,
                    artifact_digest: Some(latest_commit.clone()),
                    detected_at_ms,
                    summary: format!(
                        "Benchmark '{}' on {} regressed from {:.1} ns to {:.1} ns (+{:.1}%)",
                        reg.bench_name,
                        reg.cpu_cluster,
                        reg.baseline_median_ns,
                        reg.candidate_ns,
                        reg.delta_pct
                    ),
                    maintenance_suppressed: None,
                    maintenance_subsystem: None,
                    maintenance_state: None,
                });
            }
        }
    }

    for repo_key in test_repos {
        if let Ok(failing_items) = compute_active_failing_tests_with_min_ts(
            store,
            &repo_key,
            30,
            now_unix_nano,
            exclusions.monitoring_since_unix_nano,
        ) {
            for (item, commit_sha) in failing_items {
                let clean_repo = redactor.redact_str(&repo_key);
                problems.push(ProblemCard {
                    problem_id: format!(
                        "PROB-TEST-{}-{}-{}",
                        item.crate_name, item.test_binary, item.test_name
                    ),
                    title: format!(
                        "Failing Test {}::{} ({})",
                        item.crate_name, item.test_name, item.test_binary
                    ),
                    severity: "error".into(),
                    status: "OPEN".into(),
                    category: "test_flakiness".into(),
                    impacted_entity: clean_repo,
                    slo_metric: format!(
                        "status={}, flakiness_pct={:.1}%, flip_flops={}",
                        item.status, item.flakiness_pct, item.flip_flop_count
                    ),
                    root_cause_trace_id: None,
                    artifact_digest: Some(commit_sha),
                    detected_at_ms,
                    summary: redactor.redact_str(
                        item.failure_summary
                            .as_deref()
                            .unwrap_or("Latest test execution failed"),
                    ),
                    maintenance_suppressed: None,
                    maintenance_subsystem: None,
                    maintenance_state: None,
                });
            }
        }
    }

    let open_count = problems.len();
    Ok(ProblemsFeedResponse {
        window_secs: bounded_window,
        open_count,
        total: open_count,
        suppressed_count: 0,
        active_maintenance_subsystems: Vec::new(),
        suppressed_problems: Vec::new(),
        problems,
    })
}

#[derive(Clone, Copy)]
enum HeartbeatQueryWindow {
    Recent(i64),
    Full(Option<i64>),
}

fn query_heartbeat_last_seen_rows(
    conn: &duckdb::Connection,
    window: HeartbeatQueryWindow,
    target_hosts: &BTreeSet<String>,
    exclusions: &MonitoringExclusions,
    redactor: &PrivacyRedactor,
) -> BTreeMap<String, (String, i64)> {
    let sql_buf: String;
    let sql: &str = match window {
        HeartbeatQueryWindow::Recent(ts) => {
            let trace_src = HotDuckDbStore::select_time_range_source(
                conn,
                "otel_spans",
                "end_time_unix_nano",
                "v_traces",
                ts,
            );
            let metric_src = HotDuckDbStore::select_time_range_source(
                conn,
                "otel_metrics",
                "timestamp_unix_nano",
                "v_metrics",
                ts,
            );
            let log_src = HotDuckDbStore::select_time_range_source(
                conn,
                "otel_logs",
                "timestamp_unix_nano",
                "v_logs",
                ts,
            );
            sql_buf = format!(
                r#"
            SELECT
                node_id,
                service_name,
                CASE
                    WHEN COALESCE(attributes_json, '') ILIKE '%ci_stage_child%'
                        THEN COALESCE(attributes_json, '')
                    ELSE ''
                END AS attr_group,
                MAX(ts_ns) AS last_seen_ns
            FROM (
                SELECT node_id, service_name, attributes_json, end_time_unix_nano AS ts_ns
                FROM {trace_src}
                WHERE end_time_unix_nano >= ?1
                  AND TRIM(node_id) != ''
                UNION ALL
                SELECT node_id, service_name, attributes_json, timestamp_unix_nano AS ts_ns
                FROM {metric_src}
                WHERE timestamp_unix_nano >= ?1
                  AND TRIM(node_id) != ''
                UNION ALL
                SELECT node_id, service_name, attributes_json, timestamp_unix_nano AS ts_ns
                FROM {log_src}
                WHERE timestamp_unix_nano >= ?1
                  AND TRIM(node_id) != ''
            )
            GROUP BY 1, 2, 3
            "#
            );
            &sql_buf
        }
        HeartbeatQueryWindow::Full(_) => {
            r#"
            SELECT
                node_id,
                service_name,
                CASE
                    WHEN COALESCE(attributes_json, '') ILIKE '%ci_stage_child%'
                        THEN COALESCE(attributes_json, '')
                    ELSE ''
                END AS attr_group,
                MAX(ts_ns) AS last_seen_ns
            FROM (
                SELECT node_id, service_name, attributes_json, end_time_unix_nano AS ts_ns
                FROM v_traces
                WHERE (?1 IS NULL OR end_time_unix_nano >= ?1)
                  AND TRIM(node_id) != ''
                UNION ALL
                SELECT node_id, service_name, attributes_json, timestamp_unix_nano AS ts_ns
                FROM v_metrics
                WHERE (?1 IS NULL OR timestamp_unix_nano >= ?1)
                  AND TRIM(node_id) != ''
                UNION ALL
                SELECT node_id, service_name, attributes_json, timestamp_unix_nano AS ts_ns
                FROM v_logs
                WHERE (?1 IS NULL OR timestamp_unix_nano >= ?1)
                  AND TRIM(node_id) != ''
            )
            GROUP BY 1, 2, 3
            "#
        }
    };

    let mut node_last_seen: BTreeMap<String, (String, i64)> = BTreeMap::new();
    let Ok(mut stmt) = conn.prepare(sql) else {
        return node_last_seen;
    };
    let mapper = |r: &duckdb::Row<'_>| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, i64>(3)?,
        ))
    };
    let rows = match window {
        HeartbeatQueryWindow::Recent(ts) => stmt.query_map(params![ts], mapper),
        HeartbeatQueryWindow::Full(ts_opt) => stmt.query_map(params![ts_opt], mapper),
    };
    let Ok(rows) = rows else {
        return node_last_seen;
    };

    for (raw_node, raw_svc, attrs_json, last_seen_ns) in rows.flatten() {
        let clean_svc = redactor.redact_str(&raw_svc);
        if exclusions.is_service_excluded(&raw_svc)
            || exclusions.is_service_excluded(&clean_svc)
            || (!attrs_json.is_empty() && exclusions.is_attributes_excluded_from_slo(&attrs_json))
        {
            continue;
        }
        let clean_node = redactor.redact_host(&raw_node);
        if !target_hosts.contains(&clean_node) {
            continue;
        }
        node_last_seen
            .entry(clean_node)
            .and_modify(|(prev_raw, ts)| {
                if last_seen_ns > *ts {
                    *ts = last_seen_ns;
                    *prev_raw = raw_node.clone();
                }
            })
            .or_insert((raw_node, last_seen_ns));
    }
    node_last_seen
}

fn is_host_daemon_metric(service_name: &str, metric_name: &str) -> bool {
    let svc = service_name.trim().to_ascii_lowercase();
    let metric = metric_name.trim().to_ascii_lowercase();
    matches!(
        svc.as_str(),
        "musentinel"
            | "mu-sentinel"
            | "mu-observable-sentinel"
            | "mu-observable-collector"
            | "muobserve-collector"
            | "muobservable-collector"
    ) || metric.starts_with("host.")
        || metric.starts_with("system.")
}

fn find_latest_trace_for_node(
    conn: &duckdb::Connection,
    raw_node: &str,
    min_ts: Option<i64>,
    exclusions: &MonitoringExclusions,
) -> Option<String> {
    for source in ["otel_spans", "v_traces"] {
        let sql = format!(
            r#"
            SELECT trace_id, COALESCE(attributes_json, '')
            FROM {source}
            WHERE node_id = ?1
              AND (?2 IS NULL OR end_time_unix_nano >= ?2)
            ORDER BY end_time_unix_nano DESC
            "#
        );
        let Ok(mut stmt) = conn.prepare(&sql) else {
            continue;
        };
        let Ok(mut rows) = stmt.query(params![raw_node, min_ts]) else {
            continue;
        };
        while let Ok(Some(r)) = rows.next() {
            let Ok(tid) = r.get::<_, String>(0) else {
                continue;
            };
            let attrs: String = r.get(1).unwrap_or_default();
            if !exclusions.is_attributes_excluded_from_slo(&attrs) {
                return Some(tid);
            }
        }
    }
    None
}

fn find_slowest_trace_for_service(
    conn: &duckdb::Connection,
    sanitized_service: &str,
    cutoff_ts: i64,
    exclusions: &MonitoringExclusions,
) -> Option<String> {
    let mut stmt = conn
        .prepare(
            r#"
            SELECT trace_id, COALESCE(attributes_json, '')
            FROM v_traces
            WHERE service_name = ?1
              AND end_time_unix_nano >= ?2
              AND NOT (
                  STARTS_WITH(LOWER(TRIM(COALESCE(span_name, ''))), 'ci.pipeline.')
                  OR STARTS_WITH(LOWER(TRIM(COALESCE(span_name, ''))), 'ci.stage.')
              )
            ORDER BY duration_ns DESC
            "#,
        )
        .ok()?;
    let mut rows = stmt.query(params![sanitized_service, cutoff_ts]).ok()?;
    while let Ok(Some(r)) = rows.next() {
        let tid: String = r.get(0).ok()?;
        let attrs: String = r.get(1).unwrap_or_default();
        if !exclusions.is_attributes_excluded_from_slo(&attrs) {
            return Some(tid);
        }
    }
    None
}

fn find_error_trace_for_service(
    conn: &duckdb::Connection,
    sanitized_service: &str,
    cutoff_ts: i64,
    exclusions: &MonitoringExclusions,
) -> Option<String> {
    let mut stmt = conn
        .prepare(
            r#"
            SELECT trace_id, span_name, COALESCE(attributes_json, '')
            FROM v_traces
            WHERE service_name = ?1
              AND end_time_unix_nano >= ?2
              AND UPPER(status_code) = 'ERROR'
            ORDER BY end_time_unix_nano DESC
            "#,
        )
        .ok()?;
    let mut rows = stmt.query(params![sanitized_service, cutoff_ts]).ok()?;
    while let Ok(Some(r)) = rows.next() {
        let tid: String = r.get(0).ok()?;
        let sn: String = r.get(1).unwrap_or_default();
        let attrs: String = r.get(2).unwrap_or_default();
        if !is_user_ci_failure_span(&sn, &attrs)
            && !exclusions.is_attributes_excluded_from_slo(&attrs)
        {
            return Some(tid);
        }
    }
    None
}

fn classify_health(error_rate_pct: f64, p95_latency_ms: f64) -> String {
    if error_rate_pct >= 10.0 || p95_latency_ms > 500.0 {
        "critical".into()
    } else if error_rate_pct > 0.0 || p95_latency_ms > 250.0 {
        "degraded".into()
    } else {
        "healthy".into()
    }
}

fn percentile(values: &mut [f64], q: f64) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = values.len();
    let idx = ((n as f64 - 1.0) * q.clamp(0.0, 1.0)).round() as usize;
    values[idx.min(n - 1)]
}

fn round_metric(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use mu_observable_ipc::{OtelLogEntry, OtelSpanEntry};

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_smartscape_3_layer_topology_and_problems_detection() {
        let store = HotDuckDbStore::open_in_memory().expect("open in memory");
        let now_ts = 1_700_000_100_000_000_000i64;

        // Parent span on node-a.example.invalid calling child span on worker-riscv64.example.invalid
        store
            .insert_spans_batch(&[
                OtelSpanEntry {
                    trace_id: "trace-call-1".into(),
                    span_id: "span-root".into(),
                    parent_span_id: None,
                    service_name: "action-runner-controller".into(),
                    node_id: "node-a.example.invalid".into(),
                    span_name: "dispatch.stage".into(),
                    span_kind: "CLIENT".into(),
                    start_time_unix_nano: now_ts - 600_000_000,
                    end_time_unix_nano: now_ts,
                    duration_ns: 600_000_000, // 600 ms -> triggers latency_p95_breach
                    status_code: "OK".into(),
                    status_message: None,
                    attributes_json: "{}".into(),
                },
                OtelSpanEntry {
                    trace_id: "trace-call-1".into(),
                    span_id: "span-child".into(),
                    parent_span_id: Some("span-root".into()),
                    service_name: "model-runner".into(), // private service stays visible!
                    node_id: "worker-riscv64.example.invalid".into(),
                    span_name: "k3.execute".into(),
                    span_kind: "SERVER".into(),
                    start_time_unix_nano: now_ts - 550_000_000,
                    end_time_unix_nano: now_ts - 50_000_000,
                    duration_ns: 500_000_000,
                    status_code: "ERROR".into(), // triggers error_rate_breach
                    status_message: Some("failed on 192.0.2.117".into()),
                    attributes_json: "{}".into(),
                },
            ])
            .unwrap();

        store
            .insert_logs_batch(&[OtelLogEntry {
                timestamp_unix_nano: now_ts - 100_000_000,
                trace_id: "trace-call-1".into(),
                span_id: "span-child".into(),
                severity_number: 21,
                severity_text: "FATAL".into(),
                service_name: "model-runner".into(),
                node_id: "worker-riscv64.example.invalid".into(),
                body: "worker panic at /var/lib/muobserve/secret.db on 192.0.2.117".into(),
                attributes_json: "{}".into(),
                job_id: None,
                stage_id: None,
            }])
            .unwrap();

        let topo = compute_smartscape_topology(&store, 3600, Some(now_ts)).unwrap();
        assert_eq!(topo.services.len(), 2);
        assert_eq!(topo.processes.len(), 2);
        assert_eq!(topo.hosts.len(), 2);

        // Verify internal hostnames were aliased to node-a and worker-riscv64
        let host_names: Vec<&str> = topo.hosts.iter().map(|h| h.name.as_str()).collect();
        assert!(host_names.contains(&"node-a"));
        assert!(host_names.contains(&"worker-riscv64"));

        // Verify call edge exists between action-runner-controller -> model-runner
        assert!(topo.edges.iter().any(|e| {
            e.relation == "calls"
                && e.caller_service.as_deref() == Some("action-runner-controller")
                && e.callee_service.as_deref() == Some("model-runner")
        }));

        let problems = evaluate_deterministic_problems(&store, 3600, Some(now_ts)).unwrap();
        assert!(problems.open_count >= 3);
        assert!(problems
            .problems
            .iter()
            .any(|p| p.category == "latency_p95_breach"
                && p.root_cause_trace_id.as_deref() == Some("trace-call-1")));
        assert!(problems
            .problems
            .iter()
            .any(|p| p.category == "error_rate_breach"
                && p.root_cause_trace_id.as_deref() == Some("trace-call-1")));
        assert!(problems
            .problems
            .iter()
            .any(|p| p.category == "canary_taint"
                && p.root_cause_trace_id.as_deref() == Some("trace-call-1")));

        let json_str = serde_json::to_string(&problems).unwrap();
        assert!(!json_str.contains("/var/lib/"));
    }
}
