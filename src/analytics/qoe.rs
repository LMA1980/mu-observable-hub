//! UX friction trace correlation (`analyze_ux_friction`) and perceptual QoE canary SLO gating
//! (`evaluate_qoe_slo`) for Milestone 12 (`#23`, `#26`, `#27`).

use std::collections::HashMap;

use duckdb::params;
use mu_observable_ipc::{QoeSloAssertionRequest, QoeSloAssertionResponse};
use serde::{Deserialize, Serialize};

use crate::analytics::slo::{compute_percentile, evaluate_canary_slo};
use crate::error::MuObserveError;
use crate::storage::hot_duckdb::HotDuckDbStore;

/// Hard upper bound on returned UX friction hotspots per query.
pub const MAX_UX_FRICTION_HOTSPOTS: usize = 100;

/// Hard upper bound on the UX friction lookback window (7 days in seconds).
pub const MAX_UX_FRICTION_WINDOW_SECS: u64 = 7 * 86_400;

/// A single ranked UX friction hotspot correlated with backend W3C spans and error logs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UxFrictionHotspot {
    pub route_template: String,
    pub trace_id: Option<String>,
    pub event_count: u32,
    pub rage_click_count: u32,
    pub dead_click_count: u32,
    pub stall_count: u32,
    pub p95_inp_ms: f64,
    pub p95_cls_score: f64,
    pub friction_score: f64,
    pub backend_max_span_ms: Option<f64>,
    pub backend_slowest_operation: Option<String>,
    pub backend_error_log_count: u32,
}

/// Structured report emitted by `analyze_ux_friction`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UxFrictionReport {
    pub service_name: String,
    pub window_secs: u64,
    pub total_events: u32,
    pub hotspot_count: usize,
    pub hotspots: Vec<UxFrictionHotspot>,
}

struct HotspotAgg {
    route_template: String,
    trace_id: Option<String>,
    event_count: u32,
    rage_clicks: u32,
    dead_clicks: u32,
    stalls: u32,
    inp_samples: Vec<f64>,
    cls_samples: Vec<f64>,
}

/// Ranks frontend UX friction spikes (rage-clicks, dead-clicks, INP/CLS spikes, streaming stalls)
/// and joins each hotspot by W3C `trace_id` to slow backend spans (`v_traces`) and error log bursts (`v_logs`).
pub fn analyze_ux_friction(
    store: &HotDuckDbStore,
    service_name: Option<&str>,
    window_secs: u64,
    max_hotspots: usize,
    now_unix_nano: Option<i64>,
) -> Result<UxFrictionReport, MuObserveError> {
    let bounded_window_secs = window_secs.clamp(1, MAX_UX_FRICTION_WINDOW_SECS);
    let bounded_limit = max_hotspots.clamp(1, MAX_UX_FRICTION_HOTSPOTS);
    let svc_filter = service_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let conn = store.lock_conn()?;
    let anchor_ts: i64 = match now_unix_nano {
        Some(ts) => ts,
        None => conn
            .query_row(
                "SELECT COALESCE(MAX(timestamp_unix_nano), 0) FROM v_ux_qoe_events WHERE (?1 IS NULL OR service_name = ?1)",
                params![svc_filter],
                |r| r.get(0),
            )
            .unwrap_or(0),
    };
    let cutoff_ts =
        anchor_ts.saturating_sub((bounded_window_secs as i64).saturating_mul(1_000_000_000));

    let mut stmt = conn.prepare(
        r#"
        SELECT route_template, trace_id, event_kind, count, inp_ms, cls_score, stall_duration_ms
        FROM v_ux_qoe_events
        WHERE (?1 IS NULL OR service_name = ?1)
          AND timestamp_unix_nano >= ?2
        "#,
    )?;
    let rows = stmt.query_map(params![svc_filter, cutoff_ts], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Option<String>>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, Option<f64>>(4)?,
            r.get::<_, Option<f64>>(5)?,
            r.get::<_, Option<f64>>(6)?,
        ))
    })?;

    let mut groups: HashMap<(String, Option<String>), HotspotAgg> = HashMap::new();
    let mut total_events = 0u32;
    for row in rows {
        let (route, trace_id, event_kind, count_raw, inp_ms, cls_score, stall_ms) = row?;
        let count = u32::try_from(count_raw.max(0)).unwrap_or(u32::MAX).max(1);
        total_events = total_events.saturating_add(1);
        let trace_norm = trace_id.filter(|t| !t.trim().is_empty());
        let key = (route.clone(), trace_norm.clone());
        let agg = groups.entry(key).or_insert_with(|| HotspotAgg {
            route_template: route,
            trace_id: trace_norm,
            event_count: 0,
            rage_clicks: 0,
            dead_clicks: 0,
            stalls: 0,
            inp_samples: Vec::new(),
            cls_samples: Vec::new(),
        });
        agg.event_count = agg.event_count.saturating_add(1);
        match event_kind.as_str() {
            "rage_click" => agg.rage_clicks = agg.rage_clicks.saturating_add(count),
            "dead_click" => agg.dead_clicks = agg.dead_clicks.saturating_add(count),
            "audio_underrun" | "video_underrun" => agg.stalls = agg.stalls.saturating_add(count),
            _ => {
                if stall_ms.is_some_and(|ms| ms > 0.0) {
                    agg.stalls = agg.stalls.saturating_add(1);
                }
            }
        }
        if let Some(inp) = inp_ms {
            if inp.is_finite() && inp >= 0.0 {
                agg.inp_samples.push(inp);
            }
        }
        if let Some(cls) = cls_score {
            if cls.is_finite() && cls >= 0.0 {
                agg.cls_samples.push(cls);
            }
        }
    }

    let mut hotspots = Vec::with_capacity(groups.len());
    for (_, mut agg) in groups {
        let p95_inp_ms = compute_percentile(&mut agg.inp_samples, 0.95);
        let p95_cls_score = compute_percentile(&mut agg.cls_samples, 0.95);

        let (backend_max_span_ms, backend_slowest_operation, backend_error_log_count) =
            if let Some(ref tid) = agg.trace_id {
                let span_info: Option<(i64, String)> = conn
                    .query_row(
                        "SELECT duration_ns, span_name FROM v_traces WHERE trace_id = ?1 ORDER BY duration_ns DESC LIMIT 1",
                        params![tid],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .ok();
                let err_count: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM v_logs WHERE trace_id = ?1 AND (severity_number >= 17 OR UPPER(severity_text) IN ('ERROR', 'FATAL', 'CRITICAL'))",
                        params![tid],
                        |r| r.get(0),
                    )
                    .unwrap_or(0);
                (
                    span_info.as_ref().map(|(ns, _)| (*ns as f64) / 1_000_000.0),
                    span_info.map(|(_, op)| op),
                    u32::try_from(err_count.max(0)).unwrap_or(u32::MAX),
                )
            } else {
                (None, None, 0)
            };

        let friction_score = (agg.rage_clicks as f64) * 3.0
            + (agg.dead_clicks as f64) * 2.0
            + (agg.stalls as f64) * 4.0
            + (p95_inp_ms / 100.0)
            + (p95_cls_score * 10.0)
            + (backend_error_log_count as f64) * 2.5;

        hotspots.push(UxFrictionHotspot {
            route_template: agg.route_template,
            trace_id: agg.trace_id,
            event_count: agg.event_count,
            rage_click_count: agg.rage_clicks,
            dead_click_count: agg.dead_clicks,
            stall_count: agg.stalls,
            p95_inp_ms,
            p95_cls_score,
            friction_score,
            backend_max_span_ms,
            backend_slowest_operation,
            backend_error_log_count,
        });
    }

    hotspots.sort_by(|a, b| {
        b.friction_score
            .partial_cmp(&a.friction_score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.route_template.cmp(&b.route_template))
    });
    hotspots.truncate(bounded_limit);

    Ok(UxFrictionReport {
        service_name: svc_filter.unwrap_or_else(|| "*".to_string()),
        window_secs: bounded_window_secs,
        total_events,
        hotspot_count: hotspots.len(),
        hotspots,
    })
}

/// Evaluates core canary SLOs plus optional perceptual QoE assertions (`min_mos`, `max_lpips`,
/// `max_p95_inp_ms`, `max_stall_ratio`, `min_sample_count`), failing closed when samples are
/// insufficient or any threshold regresses.
pub fn evaluate_qoe_slo(
    store: &HotDuckDbStore,
    req: &QoeSloAssertionRequest,
    now_unix_nano: Option<i64>,
) -> Result<QoeSloAssertionResponse, MuObserveError> {
    let mut base = evaluate_canary_slo(store, &req.base, now_unix_nano)?;
    if !req.qoe.has_any_threshold() {
        return Ok(QoeSloAssertionResponse {
            base,
            sample_count: 0,
            observed_mos: None,
            observed_lpips: None,
            observed_p95_inp_ms: None,
            observed_stall_ratio: None,
            qoe_breaches: Vec::new(),
        });
    }

    let conn = store.lock_conn()?;
    let anchor_ts: i64 = match now_unix_nano {
        Some(ts) => ts,
        None => conn
            .query_row(
                "SELECT COALESCE(MAX(timestamp_unix_nano), 0) FROM v_ux_qoe_events WHERE service_name = ?1",
                params![req.base.service_name],
                |r| r.get(0),
            )
            .unwrap_or(0),
    };
    let bake_secs = req.base.bake_window_secs.max(1);
    let cutoff_ts = anchor_ts.saturating_sub((bake_secs as i64).saturating_mul(1_000_000_000));
    let node_filter = if req.base.node_id.trim().is_empty() {
        None
    } else {
        Some(req.base.node_id.trim().to_string())
    };
    let digest_filter = if req.base.candidate_digest.trim().is_empty()
        || req.base.candidate_digest.eq_ignore_ascii_case("HEAD")
    {
        None
    } else {
        Some(req.base.candidate_digest.trim().to_string())
    };

    let mut stmt = conn.prepare(
        r#"
        SELECT event_kind, inp_ms, mos_score, lpips_score, stall_duration_ms
        FROM v_ux_qoe_events
        WHERE service_name = ?1
          AND (?2 IS NULL OR node_id = ?2)
          AND (?3 IS NULL OR release_digest = ?3)
          AND timestamp_unix_nano >= ?4
        "#,
    )?;
    let rows = stmt.query_map(
        params![req.base.service_name, node_filter, digest_filter, cutoff_ts],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<f64>>(1)?,
                r.get::<_, Option<f64>>(2)?,
                r.get::<_, Option<f64>>(3)?,
                r.get::<_, Option<f64>>(4)?,
            ))
        },
    )?;

    let mut sample_count = 0u32;
    let mut stall_events = 0u32;
    let mut inp_samples = Vec::new();
    let mut mos_samples = Vec::new();
    let mut lpips_samples = Vec::new();

    for row in rows {
        let (kind, inp, mos, lpips, stall_ms) = row?;
        sample_count = sample_count.saturating_add(1);
        if matches!(kind.as_str(), "audio_underrun" | "video_underrun")
            || stall_ms.is_some_and(|ms| ms > 0.0)
        {
            stall_events = stall_events.saturating_add(1);
        }
        if let Some(v) = inp.filter(|v| v.is_finite() && *v >= 0.0) {
            inp_samples.push(v);
        }
        if let Some(v) = mos.filter(|v| v.is_finite()) {
            mos_samples.push(v);
        }
        if let Some(v) = lpips.filter(|v| v.is_finite()) {
            lpips_samples.push(v);
        }
    }

    let observed_mos = if mos_samples.is_empty() {
        None
    } else {
        Some(mos_samples.iter().sum::<f64>() / (mos_samples.len() as f64))
    };
    let observed_lpips = if lpips_samples.is_empty() {
        None
    } else {
        Some(lpips_samples.iter().sum::<f64>() / (lpips_samples.len() as f64))
    };
    let observed_p95_inp_ms = if inp_samples.is_empty() {
        None
    } else {
        Some(compute_percentile(&mut inp_samples, 0.95))
    };
    let observed_stall_ratio = if sample_count == 0 {
        None
    } else {
        Some((stall_events as f64) / (sample_count as f64))
    };

    let min_required = req.qoe.min_sample_count.max(1);
    let mut qoe_breaches = Vec::new();
    if sample_count < min_required {
        qoe_breaches.push(format!(
            "insufficient_qoe_samples ({sample_count} < {min_required})"
        ));
    } else {
        if let Some(min_mos) = req.qoe.min_mos {
            match observed_mos {
                Some(obs) if obs < min_mos => {
                    qoe_breaches.push(format!("observed_mos ({obs:.3} < {min_mos:.3})"))
                }
                None => qoe_breaches.push("observed_mos (missing samples)".to_string()),
                _ => {}
            }
        }
        if let Some(max_lpips) = req.qoe.max_lpips {
            match observed_lpips {
                Some(obs) if obs > max_lpips => {
                    qoe_breaches.push(format!("observed_lpips ({obs:.3} > {max_lpips:.3})"))
                }
                None => qoe_breaches.push("observed_lpips (missing samples)".to_string()),
                _ => {}
            }
        }
        if let Some(max_p95_inp) = req.qoe.max_p95_inp_ms {
            match observed_p95_inp_ms {
                Some(obs) if obs > max_p95_inp => {
                    qoe_breaches.push(format!("observed_p95_inp_ms ({obs:.2} > {max_p95_inp:.2})"))
                }
                None => qoe_breaches.push("observed_p95_inp_ms (missing samples)".to_string()),
                _ => {}
            }
        }
        if let Some(max_stall) = req.qoe.max_stall_ratio {
            match observed_stall_ratio {
                Some(obs) if obs > max_stall => {
                    qoe_breaches.push(format!("observed_stall_ratio ({obs:.4} > {max_stall:.4})"))
                }
                None => qoe_breaches.push("observed_stall_ratio (missing samples)".to_string()),
                _ => {}
            }
        }
    }

    if !qoe_breaches.is_empty() {
        base.healthy = false;
        base.taint_recommended = true;
        base.reason = format!(
            "{} | QoE breaches: {}",
            base.reason,
            qoe_breaches.join(", ")
        );
    }

    Ok(QoeSloAssertionResponse {
        base,
        sample_count,
        observed_mos,
        observed_lpips,
        observed_p95_inp_ms,
        observed_stall_ratio,
        qoe_breaches,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sql_guard::execute_guarded_sql;
    use mu_observable_ipc::{
        CadDfmVerificationEntry, CanarySloAssertionRequest, MediaProvenanceAuditEntry,
        OtelLogEntry, OtelSpanEntry, QoeCanaryThresholds, UxEventKind, UxQoeEventEntry,
    };
    use std::time::Duration;

    #[allow(clippy::too_many_arguments)]
    fn ux_event(
        ts: i64,
        trace_id: &str,
        route: &str,
        kind: UxEventKind,
        inp: Option<f64>,
        cls: Option<f64>,
        mos: Option<f64>,
        lpips: Option<f64>,
        stall_ms: Option<f64>,
    ) -> UxQoeEventEntry {
        UxQoeEventEntry {
            timestamp_unix_nano: ts,
            session_id: "sess-1".to_string(),
            trace_id: Some(trace_id.to_string()),
            span_id: Some("00f067aa0ba902b7".to_string()),
            service_name: "mu-console".to_string(),
            release_digest: "sha256:cand1".to_string(),
            node_id: "node-a".to_string(),
            route_template: route.to_string(),
            event_kind: kind,
            value_f64: inp.unwrap_or(1.0),
            count: 1,
            stall_duration_ms: stall_ms,
            lcp_ms: Some(1200.0),
            inp_ms: inp,
            cls_score: cls,
            ttft_ms: Some(180.0),
            tpot_ms: Some(25.0),
            mos_score: mos,
            lpips_score: lpips,
            media_modality: Some("audio".to_string()),
            attributes_json: "{}".to_string(),
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_m12_duckdb_views_and_guarded_sql() {
        let store = HotDuckDbStore::open_in_memory().expect("open in memory");
        let ts = 1_700_000_100_000_000_000i64;
        store
            .insert_ux_qoe_batch(&[
                ux_event(
                    ts,
                    "t1",
                    "/jobs/:id",
                    UxEventKind::WebVitalInp,
                    Some(120.0),
                    Some(0.05),
                    Some(4.3),
                    Some(0.08),
                    None,
                ),
                ux_event(
                    ts + 1_000,
                    "t1",
                    "/jobs/:id",
                    UxEventKind::RageClick,
                    Some(310.0),
                    Some(0.18),
                    Some(3.9),
                    Some(0.12),
                    None,
                ),
                ux_event(
                    ts + 2_000,
                    "t2",
                    "/media/:id",
                    UxEventKind::AudioUnderrun,
                    Some(90.0),
                    Some(0.02),
                    Some(4.1),
                    Some(0.10),
                    Some(45.0),
                ),
            ])
            .expect("insert ux qoe");
        store
            .insert_cad_dfm_batch(&[
                CadDfmVerificationEntry {
                    timestamp_unix_nano: ts,
                    trace_id: "dfm-1".into(),
                    span_id: "s1".into(),
                    service_name: "mu-bench".into(),
                    node_id: "node-a".into(),
                    artifact_id: "rail".into(),
                    revision_tag: "v01".into(),
                    passed: false,
                    manifold_ok: true,
                    zero_warnings: true,
                    min_wall_mm: Some(0.9),
                    max_overhang_deg: Some(50.0),
                    hinge_clearance_mm: Some(0.2),
                    thread_clearance_mm: Some(0.2),
                    failure_mode: Some("thin_wall".into()),
                    duration_ms: 40.0,
                    attributes_json: "{}".into(),
                },
                CadDfmVerificationEntry {
                    timestamp_unix_nano: ts + 1_000,
                    trace_id: "dfm-2".into(),
                    span_id: "s2".into(),
                    service_name: "mu-bench".into(),
                    node_id: "node-a".into(),
                    artifact_id: "rail".into(),
                    revision_tag: "v01".into(),
                    passed: true,
                    manifold_ok: true,
                    zero_warnings: true,
                    min_wall_mm: Some(1.6),
                    max_overhang_deg: Some(35.0),
                    hinge_clearance_mm: Some(0.35),
                    thread_clearance_mm: Some(0.3),
                    failure_mode: None,
                    duration_ms: 30.0,
                    attributes_json: "{}".into(),
                },
            ])
            .expect("insert dfm");
        store
            .insert_media_provenance_batch(&[
                MediaProvenanceAuditEntry {
                    timestamp_unix_nano: ts,
                    trace_id: "prov-1".into(),
                    span_id: "p1".into(),
                    service_name: "jero-manager".into(),
                    node_id: "worker-riscv64".into(),
                    artifact_digest: "sha256:aa".into(),
                    modality: "audio".into(),
                    verifier: "audioseal".into(),
                    passed: true,
                    bit_error_rate: Some(0.01),
                    spoof_score: Some(0.02),
                    manifest_valid: true,
                    failure_reason: None,
                    duration_ms: 15.0,
                    attributes_json: "{}".into(),
                },
                MediaProvenanceAuditEntry {
                    timestamp_unix_nano: ts + 1_000,
                    trace_id: "prov-2".into(),
                    span_id: "p2".into(),
                    service_name: "jero-manager".into(),
                    node_id: "worker-riscv64".into(),
                    artifact_digest: "sha256:bb".into(),
                    modality: "audio".into(),
                    verifier: "audioseal".into(),
                    passed: false,
                    bit_error_rate: Some(0.45),
                    spoof_score: Some(0.85),
                    manifest_valid: false,
                    failure_reason: Some("watermark_mismatch".into()),
                    duration_ms: 18.0,
                    attributes_json: "{}".into(),
                },
            ])
            .expect("insert provenance");

        for sql in [
            "SELECT service_name, sample_count, rage_click_count, p95_inp_ms FROM v_ux_qoe_sessions ORDER BY route_template",
            "SELECT media_modality, audio_underrun_count, stall_ratio FROM v_streaming_jitter",
            "SELECT artifact_id, total_runs, pass_rate, common_failure_mode FROM v_cad_dfm_verifications",
            "SELECT verifier, total_audits, pass_rate, manifest_valid_rate FROM v_media_provenance_audits",
        ] {
            let res = execute_guarded_sql(&store, sql, 100, Duration::from_secs(5))
                .expect("guarded view query");
            assert!(!res.rows.is_empty(), "expected rows for: {sql}");
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_analyze_ux_friction_correlates_backend_trace_and_errors() {
        let store = HotDuckDbStore::open_in_memory().expect("open in memory");
        let ts = 1_700_000_200_000_000_000i64;
        store
            .insert_ux_qoe_batch(&[
                ux_event(
                    ts,
                    "trace-hot",
                    "/jobs/:id",
                    UxEventKind::RageClick,
                    Some(420.0),
                    Some(0.25),
                    None,
                    None,
                    None,
                ),
                ux_event(
                    ts + 1_000,
                    "trace-cold",
                    "/home",
                    UxEventKind::WebVitalInp,
                    Some(40.0),
                    Some(0.01),
                    None,
                    None,
                    None,
                ),
            ])
            .expect("insert ux qoe");
        store
            .insert_spans_batch(&[OtelSpanEntry {
                trace_id: "trace-hot".into(),
                span_id: "span-be".into(),
                parent_span_id: None,
                service_name: "mu-ci-controller".into(),
                node_id: "node-a".into(),
                span_name: "GET /api/jobs".into(),
                span_kind: "SERVER".into(),
                start_time_unix_nano: ts,
                end_time_unix_nano: ts + 850_000_000,
                duration_ns: 850_000_000,
                status_code: "ERROR".into(),
                status_message: None,
                attributes_json: "{}".into(),
            }])
            .expect("insert span");
        store
            .insert_logs(&[OtelLogEntry {
                timestamp_unix_nano: ts,
                trace_id: "trace-hot".into(),
                span_id: "span-be".into(),
                severity_number: 17,
                severity_text: "ERROR".into(),
                service_name: "mu-ci-controller".into(),
                node_id: "node-a".into(),
                body: "database timeout".into(),
                attributes_json: "{}".into(),
                job_id: None,
                stage_id: None,
            }])
            .expect("insert log");

        let report = analyze_ux_friction(
            &store,
            Some("mu-console"),
            3600,
            10,
            Some(ts + 5_000_000_000),
        )
        .expect("analyze_ux_friction");
        assert_eq!(report.hotspots.len(), 2);
        let top = &report.hotspots[0];
        assert_eq!(top.route_template, "/jobs/:id");
        assert_eq!(top.trace_id.as_deref(), Some("trace-hot"));
        assert_eq!(
            top.backend_slowest_operation.as_deref(),
            Some("GET /api/jobs")
        );
        assert_eq!(top.backend_error_log_count, 1);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_evaluate_qoe_slo_fails_closed_on_insufficient_samples_and_regressions() {
        let store = HotDuckDbStore::open_in_memory().expect("open in memory");
        let ts = 1_700_000_300_000_000_000i64;
        let base = CanarySloAssertionRequest {
            request_id: "slo-test".into(),
            service_name: "mu-console".into(),
            candidate_digest: "sha256:cand1".into(),
            node_id: "node-a".into(),
            bake_window_secs: 300,
            max_error_logs: 0,
            max_p99_latency_ms: 250.0,
        };
        let qoe = QoeCanaryThresholds {
            min_mos: Some(4.0),
            max_lpips: Some(0.15),
            max_p95_inp_ms: Some(200.0),
            max_stall_ratio: Some(0.05),
            min_sample_count: 2,
        };

        // 1. Insufficient samples -> fail closed
        let empty = evaluate_qoe_slo(
            &store,
            &QoeSloAssertionRequest {
                base: base.clone(),
                qoe: qoe.clone(),
            },
            Some(ts),
        )
        .expect("empty qoe slo");
        assert!(!empty.base.healthy);
        assert!(empty.base.taint_recommended);
        assert!(empty
            .qoe_breaches
            .iter()
            .any(|b| b.contains("insufficient_qoe_samples")));

        // 2. Regressed MOS & LPIPS -> fail closed
        store
            .insert_ux_qoe_batch(&[
                ux_event(
                    ts - 1_000_000,
                    "t1",
                    "/media/:id",
                    UxEventKind::WebVitalInp,
                    Some(320.0),
                    Some(0.02),
                    Some(3.2),
                    Some(0.28),
                    Some(50.0),
                ),
                ux_event(
                    ts - 500_000,
                    "t2",
                    "/media/:id",
                    UxEventKind::WebVitalInp,
                    Some(150.0),
                    Some(0.02),
                    Some(3.4),
                    Some(0.22),
                    None,
                ),
            ])
            .expect("insert regressed qoe");
        let regressed = evaluate_qoe_slo(
            &store,
            &QoeSloAssertionRequest {
                base: base.clone(),
                qoe: qoe.clone(),
            },
            Some(ts),
        )
        .expect("regressed qoe slo");
        assert!(!regressed.base.healthy);
        assert!(regressed.base.taint_recommended);
        assert!(regressed.qoe_breaches.len() >= 3);

        // 3. No QoE thresholds -> backward-compatible core SLO passes
        let core_only = evaluate_qoe_slo(
            &store,
            &QoeSloAssertionRequest {
                base,
                qoe: QoeCanaryThresholds::default(),
            },
            Some(ts),
        )
        .expect("core only slo");
        assert!(core_only.base.healthy);
        assert!(!core_only.base.taint_recommended);
    }
}
