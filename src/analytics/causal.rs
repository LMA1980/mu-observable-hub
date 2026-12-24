// SPDX-License-Identifier: AGPL-3.0-only
//! AI-Powered Causal Root-Cause Engine for `mu-observable-hub` (Dynatrace replacement).
//!
//! Evaluates dynamic latency anomaly baselines via Median Absolute Deviation (MAD) Z-scores,
//! decomposes trace duration into span self-time vs child-time, traverses the distributed
//! call dependency graph to isolate the originating root-cause service, and correlates
//! contemporaneous error logs from `v_logs`.

use crate::analytics::exclusions::{
    is_batch_ci_execution_span, is_user_ci_failure_span, MonitoringExclusions,
};
use crate::error::MuObserveError;
use crate::server::sanitize::PrivacyRedactor;
use crate::storage::HotDuckDbStore;
use duckdb::params;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// Causal root-cause problem attribution card.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CausalProblemCard {
    pub problem_id: String,
    pub title: String,
    pub severity: String,
    pub status: String,
    pub category: String,
    pub impacted_entity: String,
    pub slo_metric: String,
    pub root_cause_service: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_cause_trace_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_cause_span_id: Option<String>,
    pub causal_chain: Vec<String>,
    pub confidence_score: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_cause_error_message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact_digest: Option<String>,
    pub detected_at_ms: i64,
    pub summary: String,
    pub burn_rate_bp: u32,
    pub affected_services: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ai_diagnosis: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintenance_suppressed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintenance_subsystem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintenance_state: Option<String>,
}

/// Problems feed response matching API contracts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CausalProblemsFeedResponse {
    pub window_secs: u64,
    pub open_count: usize,
    pub total: usize,
    #[serde(default)]
    pub suppressed_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_maintenance_subsystems: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suppressed_problems: Vec<CausalProblemCard>,
    pub problems: Vec<CausalProblemCard>,
}

#[derive(Debug, Clone)]
struct TraceSpanNode {
    span_id: String,
    parent_span_id: Option<String>,
    service_name: String,
    _start_time_unix_nano: i64,
    _end_time_unix_nano: i64,
    duration_ns: u64,
    status_code: String,
}

/// Computes causal root-cause problems across the active trace and log telemetry,
/// applying resolved [`MonitoringExclusions`].
pub fn compute_causal_problems(
    store: &HotDuckDbStore,
    window_secs: u64,
    now_unix_nano: Option<i64>,
) -> Result<Vec<CausalProblemCard>, MuObserveError> {
    let exclusions = MonitoringExclusions::resolve(store);
    compute_causal_problems_with_exclusions(store, window_secs, now_unix_nano, &exclusions)
}

/// Minimum p95 latency (ms) required before zero-error MAD Z-score variance triggers a
/// latency-regression anomaly card. Prevents sub-100ms local cache variance from paging as critical.
pub const MIN_CAUSAL_LATENCY_ANOMALY_MS: f64 = 100.0;

/// Computes causal root-cause problems across the active trace and log telemetry with explicit
/// [`MonitoringExclusions`], skipping retired services and applying `monitoring_since_unix_nano`
/// as a floor on `cutoff_ts` while keeping `v_traces` and `v_logs` historical rows intact.
pub fn compute_causal_problems_with_exclusions(
    store: &HotDuckDbStore,
    window_secs: u64,
    now_unix_nano: Option<i64>,
    exclusions: &MonitoringExclusions,
) -> Result<Vec<CausalProblemCard>, MuObserveError> {
    let bounded_window = window_secs.clamp(1, 604_800);
    let redactor = PrivacyRedactor::new();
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
            let max_ts = max_span.max(max_log);
            if max_ts > 0 {
                max_ts
            } else {
                chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
            }
        }
    };

    let cutoff_ts = exclusions
        .apply_cutoff_floor(anchor_ts.saturating_sub((bounded_window as i64) * 1_000_000_000));
    let detected_at_ms = if anchor_ts > 0 {
        anchor_ts / 1_000_000
    } else {
        chrono::Utc::now().timestamp_millis()
    };
    let trace_src = HotDuckDbStore::select_time_range_source(
        &conn,
        "otel_spans",
        "start_time_unix_nano",
        "v_traces",
        cutoff_ts,
    );
    let log_src = HotDuckDbStore::select_time_range_source(
        &conn,
        "otel_logs",
        "timestamp_unix_nano",
        "v_logs",
        cutoff_ts,
    );

    let stats_sql = format!(
        r#"
        SELECT service_name, duration_ns, UPPER(status_code), span_name, COALESCE(attributes_json, '')
        FROM {trace_src}
        WHERE start_time_unix_nano >= ?1
        "#
    );
    let mut stmt = conn.prepare(&stats_sql)?;

    struct ServiceStats {
        durations: Vec<f64>,
        total_spans: u64,
        error_count: u64,
    }

    let mut service_map: HashMap<String, ServiceStats> = HashMap::new();
    let mut rows = stmt.query(params![cutoff_ts])?;
    while let Some(row) = rows.next()? {
        let raw_svc: String = row.get(0)?;
        let svc = redactor.redact_str(&raw_svc);
        if exclusions.is_service_excluded(&raw_svc) || exclusions.is_service_excluded(&svc) {
            continue;
        }
        let duration_ns: i64 = row.get(1)?;
        let status: String = row.get(2)?;
        let span_name: String = row.get(3)?;
        let attrs_json: String = row.get(4)?;
        if exclusions.is_attributes_excluded_from_slo(&attrs_json) {
            continue;
        }

        let entry = service_map.entry(svc).or_insert_with(|| ServiceStats {
            durations: Vec::new(),
            total_spans: 0,
            error_count: 0,
        });
        entry.total_spans += 1;
        if !is_batch_ci_execution_span(&span_name) {
            entry
                .durations
                .push((duration_ns.max(0) as f64) / 1_000_000.0);
        }
        if status == "ERROR" && !is_user_ci_failure_span(&span_name, &attrs_json) {
            entry.error_count += 1;
        }
    }

    let mut dedup_problems: HashMap<(String, Option<String>), CausalProblemCard> = HashMap::new();
    let mut processed_services = HashSet::new();

    for (service_name, stats) in &service_map {
        if stats.durations.is_empty() && stats.error_count == 0 {
            continue;
        }
        let total = stats.total_spans.max(stats.durations.len() as u64).max(1);
        let error_rate_pct = (stats.error_count as f64 * 100.0) / (total as f64);
        let (median, p95, mad_z) = if stats.durations.is_empty() {
            (0.0, 0.0, 0.0)
        } else {
            let (median, mad) = compute_median_and_mad(&stats.durations);
            let p95 = compute_percentile(&stats.durations, 0.95);
            let effective_mad = if mad > 1e-6 {
                mad
            } else {
                let mean = stats.durations.iter().sum::<f64>() / (stats.durations.len() as f64);
                let variance = stats
                    .durations
                    .iter()
                    .map(|d| (d - mean).powi(2))
                    .sum::<f64>()
                    / (stats.durations.len() as f64);
                let std_dev = variance.sqrt();
                let min_scale = (median.abs() * 0.05).max(1.0);
                if std_dev > 1e-6 {
                    std_dev.min(min_scale)
                } else {
                    min_scale
                }
            };
            let mad_z = 0.6745 * (p95 - median) / effective_mad;
            (median, p95, mad_z)
        };

        // Anomaly threshold: MAD Z-score > 3.0 with p95 >= 100ms floor OR error rate > 5.0% OR errors > 0
        let is_latency_anomaly = mad_z > 3.0 && p95 >= MIN_CAUSAL_LATENCY_ANOMALY_MS;
        let is_anomaly = is_latency_anomaly || error_rate_pct > 5.0 || stats.error_count > 0;
        if !is_anomaly || !processed_services.insert(service_name.clone()) {
            continue;
        }

        // Authentic burn rate in basis points (100 bp = 1.0x burn rate)
        let burn_rate_bp: u32 = if stats.error_count > 0 || error_rate_pct > 0.0 {
            ((error_rate_pct * 100.0).round() as u32).max(100)
        } else {
            let slowdown_ratio = if median > 1e-6 {
                p95 / median
            } else {
                (p95 / 1.0).max(1.0)
            };
            let bp_from_slowdown = (slowdown_ratio * 100.0).round() as u32;
            let bp_from_z = ((mad_z / 3.0) * 100.0).round() as u32;
            bp_from_slowdown.max(bp_from_z).max(100)
        };

        // Find representative anomalous trace for this service
        let trace_id_opt: Option<String> = if stats.error_count > 0 {
            let err_trace_sql = format!(
                r#"
                SELECT trace_id, span_name, COALESCE(attributes_json, '')
                FROM {trace_src}
                WHERE service_name = ?1 AND start_time_unix_nano >= ?2 AND UPPER(status_code) = 'ERROR'
                ORDER BY start_time_unix_nano DESC
                "#
            );
            conn.prepare(&err_trace_sql).ok().and_then(|mut s| {
                let mut found = None;
                if let Ok(mut qrows) = s.query(params![service_name, cutoff_ts]) {
                    while let Ok(Some(r)) = qrows.next() {
                        let tid: String = r.get(0).unwrap_or_default();
                        let sn: String = r.get(1).unwrap_or_default();
                        let attrs: String = r.get(2).unwrap_or_default();
                        if !is_user_ci_failure_span(&sn, &attrs)
                            && !exclusions.is_attributes_excluded_from_slo(&attrs)
                        {
                            found = Some(tid);
                            break;
                        }
                    }
                }
                found
            })
        } else {
            let slow_trace_sql = format!(
                r#"
                SELECT trace_id, COALESCE(attributes_json, '')
                FROM {trace_src}
                WHERE service_name = ?1
                  AND start_time_unix_nano >= ?2
                  AND NOT (
                      STARTS_WITH(LOWER(TRIM(COALESCE(span_name, ''))), 'ci.pipeline.')
                      OR STARTS_WITH(LOWER(TRIM(COALESCE(span_name, ''))), 'ci.stage.')
                  )
                ORDER BY duration_ns DESC
                "#
            );
            conn.prepare(&slow_trace_sql).ok().and_then(|mut s| {
                let mut found = None;
                if let Ok(mut qrows) = s.query(params![service_name, cutoff_ts]) {
                    while let Ok(Some(r)) = qrows.next() {
                        let tid: String = r.get(0).unwrap_or_default();
                        let attrs: String = r.get(1).unwrap_or_default();
                        if !exclusions.is_attributes_excluded_from_slo(&attrs) {
                            found = Some(tid);
                            break;
                        }
                    }
                }
                found
            })
        };

        if let Some(trace_id) = trace_id_opt {
            // Fetch all non-child/monitored spans in this trace to assemble call tree and compute self-times
            let span_sql = format!(
                r#"
                SELECT span_id, parent_span_id, service_name, start_time_unix_nano, end_time_unix_nano, duration_ns, UPPER(status_code), COALESCE(attributes_json, '')
                FROM {trace_src}
                WHERE trace_id = ?1
                ORDER BY start_time_unix_nano ASC
                "#
            );
            let mut span_stmt = conn.prepare(&span_sql)?;
            let mut span_nodes = Vec::new();
            let mut span_rows = span_stmt.query(params![trace_id])?;
            while let Some(r) = span_rows.next()? {
                let raw_s: String = r.get(2)?;
                let clean_s = redactor.redact_str(&raw_s);
                let attrs_json: String = r.get(7)?;
                if exclusions.is_service_excluded(&raw_s)
                    || exclusions.is_service_excluded(&clean_s)
                    || exclusions.is_attributes_excluded_from_slo(&attrs_json)
                {
                    continue;
                }
                span_nodes.push(TraceSpanNode {
                    span_id: r.get(0)?,
                    parent_span_id: r.get(1)?,
                    service_name: clean_s,
                    _start_time_unix_nano: r.get(3)?,
                    _end_time_unix_nano: r.get(4)?,
                    duration_ns: r.get::<_, i64>(5)?.max(0) as u64,
                    status_code: r.get(6)?,
                });
            }

            let (root_service, root_span_id, causal_chain, self_time_ratio) =
                traverse_causal_tree(&span_nodes, service_name);

            // Correlate with error logs from hot otel_logs (falling back to v_logs)
            let mut root_err_msg: Option<String> = None;
            if let Some(ref s_id) = root_span_id {
                let span_log_sql = format!(
                    r#"
                    SELECT body, COALESCE(attributes_json, '')
                    FROM {log_src}
                    WHERE trace_id = ?1 AND span_id = ?2
                      AND (severity_number >= 17 OR UPPER(severity_text) LIKE '%ERR%' OR UPPER(severity_text) LIKE '%FATAL%')
                    ORDER BY timestamp_unix_nano DESC
                    "#
                );
                if let Ok(mut estmt) = conn.prepare(&span_log_sql) {
                    if let Ok(mut erows) = estmt.query(params![trace_id, s_id]) {
                        while let Ok(Some(r)) = erows.next() {
                            let body: String = r.get(0).unwrap_or_default();
                            let attrs: String = r.get(1).unwrap_or_default();
                            if !exclusions.is_attributes_excluded_from_slo(&attrs) {
                                root_err_msg = Some(body);
                                break;
                            }
                        }
                    }
                }
            }
            if root_err_msg.is_none() {
                let svc_log_sql = format!(
                    r#"
                    SELECT body, COALESCE(attributes_json, '')
                    FROM {log_src}
                    WHERE trace_id = ?1 AND service_name = ?2
                      AND (severity_number >= 17 OR UPPER(severity_text) LIKE '%ERR%' OR UPPER(severity_text) LIKE '%FATAL%')
                    ORDER BY timestamp_unix_nano DESC
                    "#
                );
                if let Ok(mut estmt) = conn.prepare(&svc_log_sql) {
                    if let Ok(mut erows) = estmt.query(params![trace_id, root_service]) {
                        while let Ok(Some(r)) = erows.next() {
                            let body: String = r.get(0).unwrap_or_default();
                            let attrs: String = r.get(1).unwrap_or_default();
                            if !exclusions.is_attributes_excluded_from_slo(&attrs) {
                                root_err_msg = Some(body);
                                break;
                            }
                        }
                    }
                }
            }

            let root_err_msg = root_err_msg.map(|m| redactor.redact_str(&m));

            let mut confidence = 0.50;
            if self_time_ratio > 0.50 {
                confidence += (self_time_ratio - 0.50) * 0.50;
            }
            if root_err_msg.is_some() {
                confidence += 0.25;
            }
            let confidence_score = confidence.clamp(0.50, 1.00);

            let severity = if mad_z > 5.0 || error_rate_pct > 20.0 || stats.error_count > 0 {
                "critical".to_string()
            } else {
                "warning".to_string()
            };
            let category = if stats.error_count > 0 || error_rate_pct > 5.0 {
                "error_rate_spike".to_string()
            } else {
                "latency_regression".to_string()
            };

            let slo_metric = redactor.redact_str(&if error_rate_pct > 0.0 {
                format!(
                    "error_rate={:.1}% (errors={})",
                    error_rate_pct, stats.error_count
                )
            } else {
                format!(
                    "p95={:.1}ms (mad_z={:.2}, baseline={:.1}ms)",
                    p95, mad_z, median
                )
            });

            let summary = redactor.redact_str(&format!(
                "Service '{}' degraded along [{}] with root cause in '{}' (confidence: {:.0}%).{}",
                service_name,
                causal_chain.join(" -> "),
                root_service,
                confidence_score * 100.0,
                root_err_msg
                    .as_deref()
                    .map(|e| format!(" Correlated error: {}", e))
                    .unwrap_or_default()
            ));

            let title = redactor.redact_str(&format!(
                "Causal Degradation on {}: Root Cause in {}",
                service_name, root_service
            ));

            let ai_diagnosis = Some(generate_statistical_diagnosis(
                service_name,
                &root_service,
                &causal_chain,
                root_err_msg.as_deref(),
                &slo_metric,
                confidence_score,
            ));

            let card = CausalProblemCard {
                problem_id: format!("PROB-CAUSAL-{}-{}", service_name, root_service),
                title,
                severity,
                status: "OPEN".into(),
                category,
                impacted_entity: service_name.clone(),
                slo_metric,
                root_cause_service: root_service.clone(),
                root_cause_trace_id: Some(trace_id.clone()),
                root_cause_span_id: root_span_id,
                causal_chain,
                confidence_score,
                root_cause_error_message: root_err_msg,
                artifact_digest: None,
                detected_at_ms,
                summary,
                burn_rate_bp,
                affected_services: vec![service_name.clone()],
                ai_diagnosis,
                maintenance_suppressed: None,
                maintenance_subsystem: None,
                maintenance_state: None,
            };

            let key = (root_service, Some(trace_id));
            match dedup_problems.entry(key) {
                std::collections::hash_map::Entry::Vacant(v) => {
                    v.insert(card);
                }
                std::collections::hash_map::Entry::Occupied(mut o) => {
                    let existing = o.get_mut();
                    if !existing.affected_services.contains(service_name) {
                        existing.affected_services.push(service_name.clone());
                    }
                    existing.confidence_score = existing.confidence_score.max(confidence_score);
                    existing.burn_rate_bp = existing.burn_rate_bp.max(burn_rate_bp);
                    if card.severity == "critical" {
                        existing.severity = "critical".to_string();
                    }
                    if card.causal_chain.len() > existing.causal_chain.len() {
                        existing.problem_id = card.problem_id;
                        existing.title = card.title;
                        existing.impacted_entity = card.impacted_entity;
                        existing.causal_chain = card.causal_chain;
                        existing.summary = card.summary;
                        existing.slo_metric = card.slo_metric;
                        existing.category = card.category;
                        existing.ai_diagnosis = card.ai_diagnosis;
                    }
                }
            }
        }
    }

    let mut problems: Vec<CausalProblemCard> = dedup_problems.into_values().collect();
    problems.sort_by(|a, b| {
        b.confidence_score
            .partial_cmp(&a.confidence_score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    Ok(problems)
}

/// Generates a deterministic statistical root-cause diagnosis.
pub fn generate_statistical_diagnosis(
    impacted_entity: &str,
    root_service: &str,
    causal_chain: &[String],
    root_err_msg: Option<&str>,
    slo_metric: &str,
    confidence_score: f64,
) -> String {
    format!(
        "Statistical Root-Cause Synthesis: Causal graph traversal isolated '{}' as the bottleneck originating across [{}] affecting '{}'. Metric: {}. Confidence: {:.0}%.{}",
        root_service,
        causal_chain.join(" -> "),
        impacted_entity,
        slo_metric,
        confidence_score * 100.0,
        root_err_msg
            .map(|e| format!(" Primary correlated error: '{}'.", e))
            .unwrap_or_else(|| " No contemporaneous error logs identified on root span.".to_string())
    )
}

/// Asynchronously synthesizes root-cause diagnosis via OpenAI-compatible endpoint with statistical fallback.
pub async fn synthesize_ai_diagnosis(
    impacted_entity: &str,
    root_service: &str,
    causal_chain: &[String],
    root_err_msg: Option<&str>,
    slo_metric: &str,
    confidence_score: f64,
) -> String {
    let fallback = generate_statistical_diagnosis(
        impacted_entity,
        root_service,
        causal_chain,
        root_err_msg,
        slo_metric,
        confidence_score,
    );

    let base_url = std::env::var("JERO_MANAGER_URL")
        .or_else(|_| std::env::var("OPENAI_API_BASE"))
        .ok();

    let Some(url) = base_url.filter(|u| !u.trim().is_empty()) else {
        return fallback;
    };

    let prompt = format!(
        "Diagnose root cause for service '{impacted_entity}' degraded along call chain [{}] caused by '{root_service}'. Metric: {slo_metric}. Error: {}",
        causal_chain.join(" -> "),
        root_err_msg.unwrap_or("None")
    );

    if let Ok(res) = call_chat_completion(&url, &prompt).await {
        if !res.trim().is_empty() {
            return res;
        }
    }

    fallback
}

async fn call_chat_completion(base_url: &str, prompt: &str) -> Result<String, String> {
    let clean_url = base_url.trim_end_matches('/');
    let target = format!("{clean_url}/v1/chat/completions");
    let is_https = target.starts_with("https://");
    let trimmed = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
        .unwrap_or(&target);

    let slash_pos = trimmed.find('/');
    let (authority, path) = match slash_pos {
        Some(pos) => (&trimmed[..pos], &trimmed[pos..]),
        None => (trimmed, "/v1/chat/completions"),
    };

    let mut parts = authority.split(':');
    let host = parts.next().unwrap_or("127.0.0.1");
    let default_port = if is_https { 443 } else { 80 };
    let port = parts
        .next()
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(default_port);

    let stream = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        tokio::net::TcpStream::connect((host, port)),
    )
    .await
    .map_err(|e| format!("Connect timeout: {e}"))?
    .map_err(|e| format!("Connect error: {e}"))?;

    let mut sender = if is_https {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::ring::default_provider().install_default();
        }
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        if let Some(ca_path) = crate::config::non_empty_env_first(&[
            "MU_OBSERVABLE_HUB_TLS_CA",
            "MU_OBSERVABLE_HUB_CA_CERT",
            "MU_OBSERVABLE_TLS_CA",
            "MUOBSERVE_TLS_CA",
            "MUOBSERVE_CA_CERT",
            "SSL_CERT_FILE",
        ]) {
            if let Ok(ca_file) = std::fs::File::open(&ca_path) {
                use rustls::pki_types::pem::PemObject;
                let mut reader = std::io::BufReader::new(ca_file);
                for cert in rustls_pki_types::CertificateDer::pem_reader_iter(&mut reader).flatten()
                {
                    let _ = root_store.add(cert);
                }
            }
        }

        let client_cfg = rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(client_cfg));
        let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|e| format!("Invalid DNS name '{host}': {e}"))?;
        let tls_stream = connector
            .connect(server_name, stream)
            .await
            .map_err(|e| format!("TLS connect failed: {e}"))?;
        let io = hyper_util::rt::TokioIo::new(tls_stream);
        let (sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| format!("Handshake error: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
    } else {
        let io = hyper_util::rt::TokioIo::new(stream);
        let (sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| format!("Handshake error: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
    };

    let payload = serde_json::json!({
        "model": "jero",
        "messages": [
            {"role": "system", "content": "You are an APM SRE root-cause diagnostics assistant."},
            {"role": "user", "content": prompt}
        ],
        "max_tokens": 150
    });
    let body_bytes = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;

    let req = hyper::Request::builder()
        .method("POST")
        .uri(path)
        .header(hyper::header::HOST, format!("{host}:{port}"))
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(http_body_util::Full::new(bytes::Bytes::from(body_bytes)))
        .map_err(|e| e.to_string())?;

    let resp = tokio::time::timeout(
        std::time::Duration::from_millis(1500),
        sender.send_request(req),
    )
    .await
    .map_err(|e| format!("Request timeout: {e}"))?
    .map_err(|e| format!("Send error: {e}"))?;

    use http_body_util::BodyExt;
    let resp_bytes = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes();
    let resp_json: serde_json::Value =
        serde_json::from_slice(&resp_bytes).map_err(|e| e.to_string())?;
    let content = resp_json["choices"][0]["message"]["content"]
        .as_str()
        .ok_or_else(|| "Missing content in chat response".to_string())?;

    Ok(content.to_string())
}

fn traverse_causal_tree(
    spans: &[TraceSpanNode],
    impacted_service: &str,
) -> (String, Option<String>, Vec<String>, f64) {
    if spans.is_empty() {
        return (
            impacted_service.to_string(),
            None,
            vec![impacted_service.to_string()],
            1.0,
        );
    }

    let mut span_map = HashMap::new();
    let mut children_map: HashMap<usize, Vec<usize>> = HashMap::new();
    for (i, s) in spans.iter().enumerate() {
        span_map.insert(s.span_id.as_str(), i);
    }
    for (i, s) in spans.iter().enumerate() {
        if let Some(ref pid) = s.parent_span_id {
            if let Some(&p_idx) = span_map.get(pid.as_str()) {
                children_map.entry(p_idx).or_default().push(i);
            }
        }
    }

    // Compute self-time = duration - sum(children duration)
    let mut self_times = vec![0u64; spans.len()];
    for (i, s) in spans.iter().enumerate() {
        let child_sum: u64 = children_map
            .get(&i)
            .map(|kids| kids.iter().map(|&k| spans[k].duration_ns).sum())
            .unwrap_or(0);
        self_times[i] = s.duration_ns.saturating_sub(child_sum);
    }

    // Find starting entrypoint: first span matching impacted_service, or span 0
    let start_idx = spans
        .iter()
        .position(|s| s.service_name == impacted_service)
        .unwrap_or(0);

    let mut curr_idx = start_idx;
    let mut causal_chain = vec![spans[curr_idx].service_name.clone()];
    let mut visited = HashSet::new();
    visited.insert(curr_idx);

    // Walk call tree down along error or dominant latency path
    while let Some(kids) = children_map.get(&curr_idx) {
        if kids.is_empty() {
            break;
        }

        // First priority: child with ERROR status
        let error_kid = kids
            .iter()
            .find(|&&k| spans[k].status_code == "ERROR" && !visited.contains(&k));
        if let Some(&ek) = error_kid {
            visited.insert(ek);
            if spans[ek].service_name != spans[curr_idx].service_name {
                causal_chain.push(spans[ek].service_name.clone());
            }
            curr_idx = ek;
            continue;
        }

        // Second priority: child with significant duration (> 40% of parent duration)
        let max_kid = kids
            .iter()
            .filter(|&&k| !visited.contains(&k))
            .max_by_key(|&&k| spans[k].duration_ns);

        if let Some(&mk) = max_kid {
            let parent_dur = spans[curr_idx].duration_ns.max(1);
            if spans[mk].duration_ns * 10 >= parent_dur * 4 {
                // Child consumed significant chunk of time, descend
                visited.insert(mk);
                if spans[mk].service_name != spans[curr_idx].service_name {
                    causal_chain.push(spans[mk].service_name.clone());
                }
                curr_idx = mk;
                continue;
            }
        }

        // Bottleneck remains in curr_idx
        break;
    }

    let root_span = &spans[curr_idx];
    let self_time = self_times[curr_idx];
    let self_time_ratio = (self_time as f64) / (root_span.duration_ns.max(1) as f64);

    (
        root_span.service_name.clone(),
        Some(root_span.span_id.clone()),
        causal_chain,
        self_time_ratio,
    )
}

fn compute_median_and_mad(samples: &[f64]) -> (f64, f64) {
    if samples.is_empty() {
        return (0.0, 0.0);
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mid = sorted.len() / 2;
    let median = if sorted.len() % 2 == 1 {
        sorted[mid]
    } else {
        (sorted[mid - 1] + sorted[mid]) / 2.0
    };

    let mut devs: Vec<f64> = sorted.iter().map(|v| (v - median).abs()).collect();
    devs.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mad = devs[devs.len() / 2];
    (median, mad)
}

fn compute_percentile(samples: &[f64], pct: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let idx = (((sorted.len() as f64) * pct).ceil() as usize).saturating_sub(1);
    sorted[idx.min(sorted.len() - 1)]
}

#[cfg(test)]
mod tests {
    use super::*;
    use mu_observable_ipc::{OtelLogEntry, OtelSpanEntry};

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_causal_root_cause_analysis_multi_hop_waterfall() {
        let store = HotDuckDbStore::open_in_memory().expect("open store");
        let now = 1_700_000_000_000_000_000i64;
        let trace_id = "trace-causal-test-01";

        // Entrypoint: Gateway (duration 5.0s, child 4.8s)
        let s1 = OtelSpanEntry {
            trace_id: trace_id.into(),
            span_id: "span-gw-1".into(),
            parent_span_id: None,
            service_name: "mu-ingress".into(),
            node_id: "node-a".into(),
            span_name: "GET /api/checkout".into(),
            span_kind: "SERVER".into(),
            start_time_unix_nano: now,
            end_time_unix_nano: now + 5_000_000_000,
            duration_ns: 5_000_000_000,
            status_code: "ERROR".into(),
            status_message: Some("Downstream failure".into()),
            attributes_json: "{}".into(),
        };

        // Hop 2: Checkout Service (duration 4.8s, child 4.6s)
        let s2 = OtelSpanEntry {
            trace_id: trace_id.into(),
            span_id: "span-chk-2".into(),
            parent_span_id: Some("span-gw-1".into()),
            service_name: "checkout-service".into(),
            node_id: "node-a".into(),
            span_name: "POST /internal/charge".into(),
            span_kind: "INTERNAL".into(),
            start_time_unix_nano: now + 100_000_000,
            end_time_unix_nano: now + 4_900_000_000,
            duration_ns: 4_800_000_000,
            status_code: "ERROR".into(),
            status_message: Some("Database query failed".into()),
            attributes_json: "{}".into(),
        };

        // Hop 3: Payment DB (duration 4.6s, self-time 4.6s, ERROR)
        let s3 = OtelSpanEntry {
            trace_id: trace_id.into(),
            span_id: "span-db-3".into(),
            parent_span_id: Some("span-chk-2".into()),
            service_name: "payment-db".into(),
            node_id: "node-b".into(),
            span_name: "SELECT payment_state".into(),
            span_kind: "CLIENT".into(),
            start_time_unix_nano: now + 200_000_000,
            end_time_unix_nano: now + 4_800_000_000,
            duration_ns: 4_600_000_000,
            status_code: "ERROR".into(),
            status_message: Some("Connection reset by peer".into()),
            attributes_json: "{}".into(),
        };

        // Correlated error log on payment-db
        let log = OtelLogEntry {
            timestamp_unix_nano: now + 4_700_000_000,
            trace_id: trace_id.into(),
            span_id: "span-db-3".into(),
            severity_number: 17,
            severity_text: "ERROR".into(),
            body: "FATAL: Connection pool exhausted, query timed out after 4600ms".into(),
            service_name: "payment-db".into(),
            node_id: "node-b".into(),
            job_id: None,
            stage_id: None,
            attributes_json: "{}".into(),
        };

        store
            .insert_spans_batch(&[s1, s2, s3])
            .expect("insert spans");
        store.insert_logs_batch(&[log]).expect("insert logs");

        let problems = compute_causal_problems(&store, 300, Some(now + 6_000_000_000))
            .expect("compute causal problems");

        assert_eq!(
            problems.len(),
            1,
            "expected multi-hop cascade to deduplicate into 1 card"
        );
        let prob = &problems[0];
        assert_eq!(prob.impacted_entity, "mu-ingress");
        assert_eq!(prob.root_cause_service, "payment-db");
        assert_eq!(prob.root_cause_span_id.as_deref(), Some("span-db-3"));
        assert!(prob.causal_chain.contains(&"payment-db".to_string()));
        assert!(prob.confidence_score >= 0.75);
        assert!(prob.burn_rate_bp > 0);
        assert!(prob.ai_diagnosis.is_some());
        assert!(prob.affected_services.contains(&"mu-ingress".to_string()));
        assert!(prob
            .affected_services
            .contains(&"checkout-service".to_string()));
        assert!(prob
            .root_cause_error_message
            .as_ref()
            .unwrap()
            .contains("Connection pool exhausted"));
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_zero_mad_latency_spike_detection() {
        let store = HotDuckDbStore::open_in_memory().expect("open store");
        let now = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);

        // 18 requests with uniform 2.0ms latency (MAD = 0)
        let mut spans = Vec::new();
        for i in 0..18 {
            spans.push(OtelSpanEntry {
                trace_id: format!("trace-base-{i}"),
                span_id: format!("span-base-{i}"),
                parent_span_id: None,
                service_name: "uniform-svc".into(),
                node_id: "node-a".into(),
                span_name: "handle".into(),
                span_kind: "SERVER".into(),
                start_time_unix_nano: now + i * 100_000_000,
                end_time_unix_nano: now + i * 100_000_000 + 2_000_000,
                duration_ns: 2_000_000, // 2ms
                status_code: "OK".into(),
                status_message: None,
                attributes_json: "{}".into(),
            });
        }
        // 2 requests with 500x latency spike (1000ms = 1s) to exceed 95th percentile
        for j in 18..20 {
            spans.push(OtelSpanEntry {
                trace_id: format!("trace-spike-{j}"),
                span_id: format!("span-spike-{j}"),
                parent_span_id: None,
                service_name: "uniform-svc".into(),
                node_id: "node-a".into(),
                span_name: "handle".into(),
                span_kind: "SERVER".into(),
                start_time_unix_nano: now + j * 100_000_000,
                end_time_unix_nano: now + j * 100_000_000 + 1_000_000_000,
                duration_ns: 1_000_000_000, // 1000ms
                status_code: "OK".into(),
                status_message: None,
                attributes_json: "{}".into(),
            });
        }

        store.insert_spans_batch(&spans).expect("insert spans");
        let problems = compute_causal_problems(&store, 300, Some(now + 25 * 100_000_000))
            .expect("compute causal problems");

        assert_eq!(
            problems.len(),
            1,
            "expected zero-MAD latency spike to be detected as anomaly"
        );
        let prob = &problems[0];
        assert_eq!(prob.impacted_entity, "uniform-svc");
        assert_eq!(prob.category, "latency_regression");
        assert!(prob.burn_rate_bp >= 100);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_zero_error_latency_anomaly_respects_100ms_p95_floor() {
        let store = HotDuckDbStore::open_in_memory().expect("open store");
        let now = 1_700_000_000_000_000_000i64;
        let mut spans = Vec::new();

        // Sub-100ms service: 18 baseline spans at 15.0ms and 2 spikes at 56.7ms (zero errors).
        // MAD Z-score is > 3.0, but p95 (56.7ms) is below MIN_CAUSAL_LATENCY_ANOMALY_MS (100.0ms).
        for i in 0..20 {
            let dur_ns = if i < 18 { 15_000_000 } else { 56_700_000 };
            spans.push(OtelSpanEntry {
                trace_id: format!("trace-sub100-{i}"),
                span_id: format!("span-sub100-{i}"),
                parent_span_id: None,
                service_name: "sub100-svc".into(),
                node_id: "node-a".into(),
                span_name: "GET /cache".into(),
                span_kind: "SERVER".into(),
                start_time_unix_nano: now + i * 100_000_000,
                end_time_unix_nano: now + i * 100_000_000 + dur_ns,
                duration_ns: dur_ns as u64,
                status_code: "OK".into(),
                status_message: None,
                attributes_json: "{}".into(),
            });
        }

        // Above-100ms service: 18 baseline spans at 15.0ms and 2 spikes at 450.0ms (zero errors).
        for i in 0..20 {
            let dur_ns = if i < 18 { 15_000_000 } else { 450_000_000 };
            spans.push(OtelSpanEntry {
                trace_id: format!("trace-over100-{i}"),
                span_id: format!("span-over100-{i}"),
                parent_span_id: None,
                service_name: "over100-svc".into(),
                node_id: "node-a".into(),
                span_name: "GET /query".into(),
                span_kind: "SERVER".into(),
                start_time_unix_nano: now + i * 100_000_000,
                end_time_unix_nano: now + i * 100_000_000 + dur_ns,
                duration_ns: dur_ns as u64,
                status_code: "OK".into(),
                status_message: None,
                attributes_json: "{}".into(),
            });
        }

        store.insert_spans_batch(&spans).expect("insert spans");
        let problems = compute_causal_problems(&store, 300, Some(now + 25 * 100_000_000))
            .expect("compute causal problems");

        assert!(
            !problems
                .iter()
                .any(|p| p.impacted_entity == "sub100-svc"
                    && p.problem_id.starts_with("PROB-CAUSAL-")),
            "zero-error sub-100ms variance must not emit a PROB-CAUSAL-* card: {problems:?}"
        );
        let over = problems
            .iter()
            .find(|p| p.impacted_entity == "over100-svc")
            .expect("expected PROB-CAUSAL-* card for >=100ms zero-error MAD spike");
        assert!(over.problem_id.starts_with("PROB-CAUSAL-"));
        assert_eq!(over.category, "latency_regression");
        assert_eq!(problems.len(), 1);
    }
}
