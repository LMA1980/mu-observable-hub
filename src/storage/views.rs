use std::path::Path;

use duckdb::Connection;

use crate::error::MuObserveError;

const VIEW_SPECS: &[(&str, &str, &str, &str)] = &[
    (
        "v_logs",
        "otel_logs",
        "logs",
        "timestamp_unix_nano, trace_id, span_id, severity_number, severity_text, service_name, node_id, body, attributes_json, job_id, stage_id, COALESCE(line_no, 0::UINTEGER) AS line_no, COALESCE(stream, 1::UTINYINT) AS stream, COALESCE(NULLIF(dedup_hash, 0::UBIGINT), hash(timestamp_unix_nano, COALESCE(service_name, ''), COALESCE(trace_id, ''), COALESCE(span_id, ''), COALESCE(body, ''), COALESCE(line_no, 0::UINTEGER))::UBIGINT) AS dedup_hash",
    ),
    (
        "v_traces",
        "otel_spans",
        "spans",
        "trace_id, span_id, parent_span_id, service_name, node_id, span_name, span_kind, start_time_unix_nano, end_time_unix_nano, duration_ns, status_code, status_message, attributes_json",
    ),
    (
        "v_metrics",
        "otel_metrics",
        "metrics",
        "timestamp_unix_nano, service_name, node_id, metric_name, metric_unit, value_f64, arch, cpu_cluster, vlen_bits, memlock_used_bytes, memlock_limit_bytes, trace_id, span_id, attributes_json",
    ),
    (
        "v_tests",
        "test_case_runs",
        "tests",
        "job_id, repo_key, branch_key, commit_sha, crate_name, test_binary, test_name, status, duration_ms, failure_summary, timestamp_unix_nano, node_id, arch",
    ),
    (
        "v_benchmarks",
        "benchmark_runs",
        "benchmarks",
        "job_id, repo_key, branch_key, commit_sha, crate_name, bench_name, ns_per_iter, std_dev_ns, mad_ns, p50_ns, p95_ns, p99_ns, throughput_value, throughput_unit, arch, cpu_cluster, vlen_bits, timestamp_unix_nano, node_id",
    ),
    (
        "v_jobs_history",
        "jobs_history",
        "jobs_history",
        "job_id, event_type, repo_name, repo_key, clone_url, commit_sha, ref_name, branch_key, sender, queued_at_us, updated_at_us, status_state, exit_code, duration_secs, quality_score, letter_grade, coverage_pct, benchmark_summary, tests_passed, tests_total, advisories_count, clippy_warnings, record_json",
    ),
    (
        "v_ux_qoe_events",
        "ux_qoe_events",
        "ux_qoe",
        "timestamp_unix_nano, session_id, trace_id, span_id, service_name, release_digest, node_id, route_template, event_kind, value_f64, count, stall_duration_ms, lcp_ms, inp_ms, cls_score, ttft_ms, tpot_ms, mos_score, lpips_score, media_modality, attributes_json",
    ),
    (
        "v_logbert_anomalies",
        "logbert_anomalies",
        "logbert_anomalies",
        "timestamp_unix_nano, node_id, subsystem, source_stream, window_size, sequence_len, anomaly_score, threshold, consecutive_hits, log_keys_json, summary, trace_id, span_id",
    ),
    (
        "v_cad_dfm_events",
        "cad_dfm_verifications",
        "cad_dfm",
        "timestamp_unix_nano, trace_id, span_id, service_name, node_id, artifact_id, revision_tag, passed, manifold_ok, zero_warnings, min_wall_mm, max_overhang_deg, hinge_clearance_mm, thread_clearance_mm, failure_mode, duration_ms, attributes_json",
    ),
    (
        "v_media_provenance_events",
        "media_provenance_audits",
        "media_provenance",
        "timestamp_unix_nano, trace_id, span_id, service_name, node_id, artifact_digest, modality, verifier, passed, bit_error_rate, spoof_score, manifest_valid, failure_reason, duration_ms, attributes_json",
    ),
];

const ANALYTICAL_VIEWS_SQL: &str = r#"
CREATE OR REPLACE VIEW v_ux_qoe_sessions AS
SELECT
    service_name,
    release_digest,
    route_template,
    COUNT(*)::BIGINT AS sample_count,
    quantile_cont(lcp_ms, 0.50) AS p50_lcp_ms,
    quantile_cont(lcp_ms, 0.95) AS p95_lcp_ms,
    quantile_cont(lcp_ms, 0.99) AS p99_lcp_ms,
    quantile_cont(inp_ms, 0.50) AS p50_inp_ms,
    quantile_cont(inp_ms, 0.95) AS p95_inp_ms,
    quantile_cont(inp_ms, 0.99) AS p99_inp_ms,
    quantile_cont(cls_score, 0.50) AS p50_cls_score,
    quantile_cont(cls_score, 0.95) AS p95_cls_score,
    quantile_cont(cls_score, 0.99) AS p99_cls_score,
    COALESCE(SUM(CASE WHEN event_kind = 'rage_click' THEN count ELSE 0 END), 0)::BIGINT AS rage_click_count,
    COALESCE(SUM(CASE WHEN event_kind = 'dead_click' THEN count ELSE 0 END), 0)::BIGINT AS dead_click_count,
    CASE WHEN COUNT(*) > 0 THEN
        COALESCE(SUM(CASE WHEN event_kind = 'rage_click' THEN 1 ELSE 0 END), 0)::DOUBLE / COUNT(*)::DOUBLE
    ELSE 0.0 END AS rage_click_rate,
    AVG(mos_score) AS avg_mos_score,
    AVG(lpips_score) AS avg_lpips_score
FROM v_ux_qoe_events
GROUP BY service_name, release_digest, route_template;

CREATE OR REPLACE VIEW v_streaming_jitter AS
SELECT
    service_name,
    release_digest,
    COALESCE(media_modality, 'unknown') AS media_modality,
    COUNT(*)::BIGINT AS sample_count,
    quantile_cont(ttft_ms, 0.50) AS p50_ttft_ms,
    quantile_cont(ttft_ms, 0.95) AS p95_ttft_ms,
    quantile_cont(ttft_ms, 0.99) AS p99_ttft_ms,
    quantile_cont(tpot_ms, 0.50) AS p50_tpot_ms,
    quantile_cont(tpot_ms, 0.95) AS p95_tpot_ms,
    quantile_cont(tpot_ms, 0.99) AS p99_tpot_ms,
    COALESCE(SUM(CASE WHEN event_kind = 'audio_underrun' THEN count ELSE 0 END), 0)::BIGINT AS audio_underrun_count,
    COALESCE(SUM(CASE WHEN event_kind = 'video_underrun' THEN count ELSE 0 END), 0)::BIGINT AS video_underrun_count,
    CASE WHEN COUNT(*) > 0 THEN
        COALESCE(SUM(CASE WHEN event_kind IN ('audio_underrun', 'video_underrun') OR COALESCE(stall_duration_ms, 0.0) > 0.0 THEN 1 ELSE 0 END), 0)::DOUBLE / COUNT(*)::DOUBLE
    ELSE 0.0 END AS stall_ratio,
    COALESCE(SUM(COALESCE(stall_duration_ms, 0.0)), 0.0) AS total_stall_ms
FROM v_ux_qoe_events
GROUP BY service_name, release_digest, COALESCE(media_modality, 'unknown');

CREATE OR REPLACE VIEW v_cad_dfm_verifications AS
SELECT
    artifact_id,
    revision_tag,
    service_name,
    COUNT(*)::BIGINT AS total_runs,
    COALESCE(SUM(CASE WHEN passed THEN 1 ELSE 0 END), 0)::BIGINT AS pass_count,
    COALESCE(SUM(CASE WHEN NOT passed THEN 1 ELSE 0 END), 0)::BIGINT AS fail_count,
    CASE WHEN COUNT(*) > 0 THEN
        COALESCE(SUM(CASE WHEN passed THEN 1 ELSE 0 END), 0)::DOUBLE / COUNT(*)::DOUBLE
    ELSE 0.0 END AS pass_rate,
    CASE WHEN COUNT(*) > 0 THEN
        COALESCE(SUM(CASE WHEN manifold_ok THEN 1 ELSE 0 END), 0)::DOUBLE / COUNT(*)::DOUBLE
    ELSE 0.0 END AS manifold_pass_rate,
    CASE WHEN COUNT(*) > 0 THEN
        COALESCE(SUM(CASE WHEN zero_warnings THEN 1 ELSE 0 END), 0)::DOUBLE / COUNT(*)::DOUBLE
    ELSE 0.0 END AS zero_warning_rate,
    MIN(min_wall_mm) AS min_wall_mm_observed,
    MAX(max_overhang_deg) AS max_overhang_deg_observed,
    MIN(hinge_clearance_mm) AS min_hinge_clearance_mm,
    MIN(thread_clearance_mm) AS min_thread_clearance_mm,
    mode(failure_mode) AS common_failure_mode,
    AVG(duration_ms) AS avg_duration_ms
FROM v_cad_dfm_events
GROUP BY artifact_id, revision_tag, service_name;

CREATE OR REPLACE VIEW v_media_provenance_audits AS
SELECT
    verifier,
    modality,
    service_name,
    COUNT(*)::BIGINT AS total_audits,
    COALESCE(SUM(CASE WHEN passed THEN 1 ELSE 0 END), 0)::BIGINT AS pass_count,
    COALESCE(SUM(CASE WHEN NOT passed THEN 1 ELSE 0 END), 0)::BIGINT AS fail_count,
    CASE WHEN COUNT(*) > 0 THEN
        COALESCE(SUM(CASE WHEN passed THEN 1 ELSE 0 END), 0)::DOUBLE / COUNT(*)::DOUBLE
    ELSE 0.0 END AS pass_rate,
    CASE WHEN COUNT(*) > 0 THEN
        COALESCE(SUM(CASE WHEN manifest_valid THEN 1 ELSE 0 END), 0)::DOUBLE / COUNT(*)::DOUBLE
    ELSE 0.0 END AS manifest_valid_rate,
    AVG(bit_error_rate) AS avg_bit_error_rate,
    AVG(spoof_score) AS avg_spoof_score,
    AVG(duration_ms) AS avg_duration_ms
FROM v_media_provenance_events
GROUP BY verifier, modality, service_name;
"#;

/// Registers or refreshes the unified DuckDB analytical views (`v_logs`, `v_traces`, `v_metrics`,
/// `v_tests`, `v_benchmarks`, `v_jobs_history`) combining `hot.duckdb` tables with cold
/// Hive-partitioned Zstd Parquet files under `parquet_root/signal=<signal>/**/*.parquet`.
pub fn register_unified_views(
    conn: &Connection,
    parquet_root: Option<&Path>,
) -> Result<(), MuObserveError> {
    for &(view_name, hot_table, signal_name, cols) in VIEW_SPECS {
        let cold_files = parquet_root
            .map(|root| collect_parquet_files(&root.join(format!("signal={signal_name}"))))
            .unwrap_or_default();

        let sql = if cold_files.is_empty() {
            format!("CREATE OR REPLACE VIEW {view_name} AS SELECT {cols} FROM {hot_table};")
        } else {
            let root = parquet_root.expect("parquet_root present when cold_files non-empty");
            let signal_dir = root.join(format!("signal={signal_name}"));
            let glob_pattern = format!(
                "{}/**/*.parquet",
                escape_sql_literal(&signal_dir.to_string_lossy())
            );
            format!(
                "CREATE OR REPLACE VIEW {view_name} AS \
                 SELECT {cols} FROM ( \
                     SELECT * FROM {hot_table} \
                     UNION ALL BY NAME \
                     SELECT * FROM read_parquet('{glob_pattern}', hive_partitioning = true, union_by_name = true) \
                 );"
            )
        };
        conn.execute_batch(&sql)?;
    }
    conn.execute_batch(ANALYTICAL_VIEWS_SQL)?;
    Ok(())
}

fn collect_parquet_files(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    if !dir.exists() {
        return out;
    }
    let mut stack = vec![dir.to_path_buf()];
    while let Some(curr) = stack.pop() {
        if let Ok(entries) = std::fs::read_dir(&curr) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().and_then(|e| e.to_str()) == Some("parquet") {
                    out.push(path);
                }
            }
        }
    }
    out
}

pub(crate) fn escape_sql_literal(input: &str) -> String {
    input.replace('\'', "''")
}
